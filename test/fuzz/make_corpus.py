#!/usr/bin/env python3
"""Generate the seed corpus for the fuzz targets.

The seeds are generated rather than committed as blobs so that every one of them
is readable next to the reason it is there.  Regenerating is idempotent: the
same file names with the same contents, so re-running never churns the tree.

Every shape here is taken from traffic the project already produces:

  RESP     test/unit/test_resp_parser.cpp, test/integration/test_cache*.sh,
           test/benchmark/bench_cache_resp.sh
  WS       test/unit/test_ws_parser.cpp, test/load/lib/wsharness.py
  HTTP     test/load/lib/httpharness.py, test/integration/test_proxy_*.sh
  HTTPRESP test/load/lib/backend.py and the responses the proxy integration
           tests' backends return; see the section header further down
  CACHE    test/unit/test_cache_store.cpp — operation sequences rather than
           protocol messages; see the section header further down

plus, for each protocol, the boundary cases that a peer reaches by doing
nothing more clever than stopping mid-message.  A corpus of only valid traffic
teaches a mutator nothing about the error paths, and the error paths are where
this project's defects live.

WHAT ELSE IS TRACKED, AND WHAT IS NOT
-------------------------------------
Two kinds of file live in test/fuzz/corpus/ and no third kind:

  * the seeds this script generates, named "<label>-<digest>"; and
  * a discovery kept because it reaches a coverage edge no generated seed
    reaches ("found-<digest>", or "lf-<sha1 prefix>" when a coverage-guided
    libFuzzer run picked it), or a crash case somebody reduced by hand.

Everything libFuzzer finds during a run goes to bin/fuzz-corpus/ instead, which
is gitignored and is what CI carries between runs through actions/cache.  It
used not to: run_fuzz.sh passed this directory to libFuzzer, libFuzzer writes
its discoveries into the first corpus directory on its command line, and a few
nights of that left 7158 unreadable files (30 MB) in the repository — 6746 of
them in corpus/cache alone, against 37 seeds.  A corpus in the repository that
nobody can read is not a corpus.

KEPT_BUDGET below is the second half of that fix.  run_fuzz.sh no longer lets
libFuzzer write here at all; this check catches it if some future runner does
anyway, by failing when a set holds more hand-kept files than it is supposed to.

Usage:  python3 test/fuzz/make_corpus.py [output-root]
        (default output root: the directory this script lives in, /corpus)
"""

import hashlib
import hmac
import json
import os
import struct
import sys

# ─────────────────────────────── RESP ────────────────────────────────────────


def resp_array(*args: bytes) -> bytes:
    out = b"*%d\r\n" % len(args)
    for a in args:
        out += b"$%d\r\n%s\r\n" % (len(a), a)
    return out


def resp_seeds():
    s = {}

    # Valid traffic: exactly what the cache integration tests and the RESP
    # benchmark put on the wire.
    s["set"] = resp_array(b"SET", b"key", b"value")
    s["get"] = resp_array(b"GET", b"key")
    s["del"] = resp_array(b"DEL", b"key")
    s["ping"] = resp_array(b"PING")
    s["incr"] = resp_array(b"INCR", b"counter")
    s["setex"] = resp_array(b"SETEX", b"key", b"60", b"value")
    s["mget"] = resp_array(b"MGET", b"a", b"b", b"c")
    s["subscribe"] = resp_array(b"SUBSCRIBE", b"channel")
    s["publish"] = resp_array(b"PUBLISH", b"channel", b"payload")
    s["hset"] = resp_array(b"HSET", b"hash", b"field", b"value")
    s["pipelined"] = resp_array(b"PING") + resp_array(b"GET", b"key") + resp_array(b"SET", b"k", b"v")

    # The inline (non-RESP) format the parser auto-detects on any first byte
    # that is not '*'.  The load harness in test/load/lib/probe.py speaks this.
    s["inline_set"] = b"set key value\r\n"
    s["inline_get"] = b"get key\r\n"
    s["inline_quoted"] = b'set key "value with spaces"\r\n'
    s["inline_multi"] = b"set a 1\r\nget a\r\ndel a\r\n"

    # Boundaries a peer reaches by stopping early.
    s["trunc_header"] = b"*3\r\n$3\r\nSET\r\n$3\r\nke"
    s["trunc_count"] = b"*3"
    s["trunc_bulk_hdr"] = b"*1\r\n$"
    s["empty"] = b""
    s["cr_only"] = b"\r"
    s["crlf_only"] = b"\r\n"

    # Boundaries a peer reaches on purpose.
    s["neg_count"] = b"*-1\r\n"
    s["zero_count"] = b"*0\r\n"
    s["huge_count"] = b"*999999\r\n$1\r\na\r\n"
    s["count_at_limit"] = b"*1024\r\n" + b"$1\r\na\r\n" * 1024
    s["count_over_limit"] = b"*1025\r\n$1\r\na\r\n"
    s["neg_bulk"] = b"*1\r\n$-1\r\n"
    s["huge_bulk"] = b"*1\r\n$999999999\r\nx\r\n"
    s["bulk_at_limit"] = b"*1\r\n$524288\r\n" + b"x" * 16 + b"\r\n"   # header lies; body short
    s["bulk_lies_short"] = b"*1\r\n$100\r\nshort\r\n"
    s["not_dollar"] = b"*1\r\nX\r\n"          # error in one parser, incomplete in the other
    s["leading_plus"] = b"*+1\r\n$1\r\na\r\n"
    s["space_count"] = b"* 1\r\n$1\r\na\r\n"
    s["nul_in_bulk"] = b"*2\r\n$3\r\nSET\r\n$3\r\na\x00b\r\n"
    s["nine_args"] = resp_array(*[b"a" * 9 for _ in range(9)])   # both fast paths
    s["ten_args"] = resp_array(*[b"a" * 10 for _ in range(10)])  # both slow paths
    s["empty_bulk"] = b"*2\r\n$0\r\n\r\n$0\r\n\r\n"
    s["binary_key"] = b"*3\r\n$3\r\nSET\r\n$4\r\n\xff\xfe\x00\x01\r\n$1\r\nv\r\n"
    s["no_crlf_ever"] = b"*1\r\n$5\r\nhello"
    s["bare_lf"] = b"*1\n$4\nPING\n"

    return s


# ──────────────────────────────── WebSocket ──────────────────────────────────


def ws_frame(opcode=0x1, payload=b"", fin=True, mask=None, force_len=None):
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    n = len(payload) if force_len is None else force_len
    out = bytearray([b0])
    mb = 0x80 if mask is not None else 0x00
    if n < 126:
        out.append(mb | n)
    elif n < 65536:
        out.append(mb | 126)
        out += struct.pack("!H", n)
    else:
        out.append(mb | 127)
        out += struct.pack("!Q", n)
    if mask is not None:
        out += mask
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(out) + payload


def ws_seeds():
    s = {}
    m = b"\x37\xfa\x21\x3d"   # the mask key from test_ws_parser.cpp

    # Valid traffic: what wsharness.py and test_websocket_data.sh send.
    s["text_hello"] = ws_frame(0x1, b"Hello")
    s["text_masked"] = ws_frame(0x1, b"Hello", mask=m)
    s["text_empty"] = ws_frame(0x1, b"")
    s["marker_masked"] = ws_frame(0x1, b"7-42", mask=m)      # harness marker shape
    s["binary"] = ws_frame(0x2, bytes(range(256)))
    s["ping"] = ws_frame(0x9, b"pingdata")
    s["pong"] = ws_frame(0xA, b"pongdata")
    s["close"] = ws_frame(0x8, b"\x03\xe8")
    s["frag_start"] = ws_frame(0x1, b"part one", fin=False)
    s["frag_cont"] = ws_frame(0x0, b"part two", fin=True)
    s["two_frames"] = ws_frame(0x1, b"one", mask=m) + ws_frame(0x1, b"two", mask=m)
    s["len126"] = ws_frame(0x1, b"A" * 200)                  # 16-bit length field
    s["len126_masked"] = ws_frame(0x1, b"A" * 200, mask=m)
    s["len127"] = ws_frame(0x1, b"A" * 70000)                # 64-bit length field

    # Unmask tail coverage: the SIMD paths handle 32/16/8/4 byte blocks and then
    # a byte loop, so lengths either side of each block size matter.
    for n in (1, 3, 4, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65):
        s["unmask_%d" % n] = ws_frame(0x1, bytes((i * 7) & 0xFF for i in range(n)), mask=m)

    # Boundaries a peer reaches by stopping early.
    s["trunc_hdr1"] = b"\x81"
    s["trunc_ext16"] = b"\x81\x7e\x01"
    s["trunc_ext64"] = b"\x81\x7f\x00\x00\x00"
    s["trunc_mask"] = b"\x81\x85\x37\xfa"
    s["trunc_payload"] = ws_frame(0x1, b"Hello", mask=m)[:-2]
    s["empty"] = b""

    # Boundaries a peer reaches on purpose.
    s["len_lies_big"] = ws_frame(0x1, b"short", force_len=65535)
    s["len_over_max"] = b"\x81\x7f" + struct.pack("!Q", 17 * 1024 * 1024)
    s["len_max_u64"] = b"\x81\x7f" + b"\xff" * 8
    s["control_too_big"] = b"\x89\x7e\x01\x00" + b"x" * 256      # ping with 256 bytes
    s["control_fragmented"] = b"\x09\x05hello"                   # ping without FIN
    s["reserved_opcode"] = ws_frame(0x3, b"reserved")
    s["reserved_bits"] = bytes([0xF1, 0x05]) + b"hello"          # RSV1..3 set
    s["mask_zero"] = ws_frame(0x1, b"Hello", mask=b"\x00\x00\x00\x00")

    # The handshake key path: this input is also fed to ws_accept_key, and 92 is
    # the stack/heap boundary in ws_protocol.h.
    s["key_rfc"] = b"dGhlIHNhbXBsZSBub25jZQ=="
    s["key_92"] = b"K" * 92
    s["key_93"] = b"K" * 93
    s["key_200"] = b"K" * 200

    return s


# ─────────────────────────────────── HTTP ────────────────────────────────────


def http_seeds():
    s = {}

    # Valid traffic: httpharness.py drives exactly this, and the proxy
    # integration tests send the same with different prefixes.
    s["get_keepalive"] = (b"GET /pxh/3-17 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                          b"Connection: keep-alive\r\n\r\n")
    s["get_close"] = b"GET /px/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    s["get_bare_prefix"] = b"GET /px HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
    s["post_body"] = (b"POST /px/submit HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                      b"Content-Length: 11\r\n\r\nhello world")
    s["ws_upgrade"] = (b"GET /pxw/ HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
                       b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                       b"Sec-WebSocket-Version: 13\r\n\r\n")
    s["hop_by_hop"] = (b"GET /px/ HTTP/1.1\r\nHost: 127.0.0.1\r\nKeep-Alive: timeout=5\r\n"
                       b"TE: trailers\r\nTrailer: Expires\r\nProxy-Authorization: Basic eA==\r\n"
                       b"Upgrade: h2c\r\nConnection: keep-alive\r\n\r\n")
    s["pipelined"] = (b"GET /px/a HTTP/1.1\r\nHost: h\r\n\r\n"
                      b"GET /px/b HTTP/1.1\r\nHost: h\r\n\r\n")
    s["chunked"] = (b"POST /px/ HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")

    # A request with NO headers at all.  Every other valid seed above carries at
    # least a Host, and that is exactly why this shape went untested: when the
    # request line is followed straight by the blank line, the first "\r\n" in
    # the buffer IS the start of the first "\r\n\r\n", so the two offsets
    # parse_http_request_line derives from them are equal.  Perfectly legal
    # HTTP/1.1 (and the common shape for HTTP/1.0), 18 bytes, and the smallest
    # input that reaches the header-block arithmetic with a zero-length block.
    s["no_headers"] = b"GET / HTTP/1.1\r\n\r\n"
    s["no_headers_10"] = b"GET / HTTP/1.0\r\n\r\n"

    # Boundaries a peer reaches by stopping early.
    s["line_only"] = b"GET /px/ HTTP/1.1\r\n"
    s["no_terminator"] = b"GET /px/ HTTP/1.1\r\nHost: 127.0.0.1\r\n"
    s["partial_line"] = b"GET /px"
    s["empty"] = b""
    s["crlf_only"] = b"\r\n\r\n"

    # Request-line shapes.
    s["no_version"] = b"GET /px/\r\n\r\n"
    s["extra_spaces"] = b"GET  /px/  HTTP/1.1\r\nHost: h\r\n\r\n"
    s["space_in_version"] = b"GET /px/ HTTP/1.1 extra\r\nHost: h\r\n\r\n"
    s["no_space"] = b"GET\r\n\r\n"
    s["absolute_uri"] = b"GET http://elsewhere/px/ HTTP/1.1\r\nHost: h\r\n\r\n"
    s["long_path"] = b"GET /px/" + b"a" * 8000 + b" HTTP/1.1\r\nHost: h\r\n\r\n"
    s["nul_in_path"] = b"GET /px/a\x00b HTTP/1.1\r\nHost: h\r\n\r\n"

    # Connection as a LIST, which is what it is (RFC 9110 Section 7.6.1).
    # rewrite_http_request decided "did the client ask to close" with a
    # two-character prefix test on the field value, and 45 seeds went past it
    # without ever putting the token anywhere but first.  Both directions:
    # conn_close_in_list carries the token and must be seen; conn_close_lookalike
    # carries no token at all and must NOT be, though it does start "cl".
    s["conn_close_in_list"] = (b"GET /px/ HTTP/1.1\r\nHost: h\r\n"
                               b"Connection: keep-alive, close\r\n\r\n")
    s["conn_close_lookalike"] = (b"GET /px/ HTTP/1.1\r\nHost: h\r\n"
                                 b"Connection: clientinfo\r\n\r\n")
    s["conn_close_tab_ows"] = (b"GET /px/ HTTP/1.1\r\nHost: h\r\n"
                               b"Connection:\tclose\r\n\r\n")

    # Smuggling shapes — the reason the oracle in fuzz_http_request.cpp exists.
    s["cl_te_crlf"] = (b"POST /px/ HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n"
                       b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    s["cl_te_bare_lf"] = (b"POST /px/ HTTP/1.1\r\nHost: h\r\nContent-Length: 6\n"
                          b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    s["cl_te_lf_first"] = (b"POST /px/ HTTP/1.1\nHost: h\nContent-Length: 6\n"
                           b"Transfer-Encoding: chunked\n\n0\r\n\r\n")
    s["cl_te_case"] = (b"POST /px/ HTTP/1.1\r\nHost: h\r\ncOnTeNt-LeNgTh: 6\r\n"
                       b"TrAnSfEr-EnCoDiNg: chunked\r\n\r\n")
    s["cl_te_spaced"] = (b"POST /px/ HTTP/1.1\r\nHost: h\r\nContent-Length : 6\r\n"
                         b"Transfer-Encoding: chunked\r\n\r\n")
    s["cl_twice"] = (b"POST /px/ HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n"
                     b"Content-Length: 7\r\n\r\n")
    s["te_obfuscated"] = (b"POST /px/ HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n"
                          b"Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n")
    s["header_no_colon"] = b"GET /px/ HTTP/1.1\r\nHost 127.0.0.1\r\nContent-Length: 5\r\n\r\n"
    s["header_15_chars"] = b"GET /px/ HTTP/1.1\r\nCcccccc-cccccc:\r\n\r\n"
    s["obs_fold"] = (b"POST /px/ HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n"
                     b" Transfer-Encoding: chunked\r\n\r\n")
    s["no_host"] = b"GET /px/ HTTP/1.1\r\nContent-Length: 0\r\n\r\n"
    s["host_twice"] = b"GET /px/ HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"

    # Pipelined smuggling: a clean request first, the payload behind it.
    #
    # Every shape above puts the bad framing in the *first* message, which is
    # the only one parse_http_request_line ever looks at.  These put it second,
    # which used to be enough on its own: rewrite_http_request appended
    # everything past the header terminator verbatim and cleared the buffer, so
    # the second request went to the backend without passing one single check.
    # No malformed byte anywhere in the first request is needed, and the peer
    # chooses what the second one says.
    _CLEAN = b"GET /px/a HTTP/1.1\r\nHost: h\r\n\r\n"
    s["pipelined_cl_te"] = _CLEAN + (
        b"POST /px/b HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    s["pipelined_cl_twice"] = _CLEAN + (
        b"POST /px/b HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n"
        b"Content-Length: 7\r\n\r\nsmuggl")
    s["pipelined_bare_lf"] = _CLEAN + (
        b"POST /px/b HTTP/1.1\r\nHost: h\r\nContent-Length: 6\n"
        b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    s["pipelined_obs_fold"] = _CLEAN + (
        b"POST /px/b HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n"
        b" Transfer-Encoding: chunked\r\n\r\n")
    s["pipelined_spaced_colon"] = _CLEAN + (
        b"POST /px/b HTTP/1.1\r\nHost: h\r\nContent-Length : 6\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n")

    # A request with no headers at all, and a request behind it.  Found by
    # fuzz_http_request once the oracle started walking every message: the first
    # "\r\n\r\n" in this buffer IS the request line's own CRLF and the blank
    # line, so the header block is empty — and rewrite_http_request, which
    # searched the bytes behind the request line for another "\r\n\r\n", walked
    # past the empty block and emitted the *next* request's fields as this
    # one's.  The same mistake check_no_smuggling made about the same shape.
    s["pipelined_after_no_headers"] = (
        b"POST /px/ HTTP/1.1\r\n\r\n"
        b"POST /px/b HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")

    # The same trick behind a *declared* body: the smuggled request starts one
    # byte past where Content-Length says the first one ends, so a proxy that
    # forwards the whole buffer hands it over and a proxy that forwards eleven
    # bytes does not.
    s["pipelined_after_body"] = (
        b"POST /px/a HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\n\r\nhello world"
        b"POST /px/b HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")

    # A chunked request with bytes behind it.  The proxy never de-chunks, so it
    # cannot say where this body ends and forwards it as an opaque stream — and
    # the oracle stops walking here for the same reason.  The seed is kept
    # because that is the one shape where the two must agree to stop, and a
    # future attempt to bound a chunked body has to keep this input clean.
    s["pipelined_after_chunked"] = (
        b"POST /px/a HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"5\r\nhello\r\n0\r\n\r\n"
        b"POST /px/b HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")

    # Content-Length that is not a whole decimal.  from_chars would have stopped
    # at the 'x' and reported 6, putting the boundary six bytes into a body the
    # backend frames some other way.
    s["cl_not_decimal"] = b"POST /px/ HTTP/1.1\r\nHost: h\r\nContent-Length: 6x\r\n\r\nhello!"

    return s


# ──────────────────────────── HTTP responses ─────────────────────────────────
#
# fuzz_http_response reads its input as the byte stream a backend sends back,
# and derives the read boundaries itself — so these seeds are whole responses,
# and every one of them gets fed as one read, as two, and a byte at a time.
#
# What the target checks is the pooling decision, so the seeds are chosen for
# what they imply about where the response ends: the shapes a working backend
# produces, the shapes that make the end unknowable, and the ones where a
# lenient backend and this proxy would put it in different places.


def hresp(status, headers, body=b"", eol=b"\r\n"):
    out = b"HTTP/1.1 " + status + eol
    for h in headers:
        out += h + eol
    return out + eol + body


def httpresp_seeds():
    s = {}

    # ── what the proxy integration tests and the load harness actually see ──
    s["ok_body"] = hresp(b"200 OK", [b"Content-Length: 5", b"Content-Type: text/plain"], b"hello")
    s["ok_empty"] = hresp(b"200 OK", [b"Content-Length: 0"])
    s["ok_close"] = hresp(b"200 OK", [b"Content-Length: 2", b"Connection: close"], b"hi")
    s["ok_keepalive"] = hresp(b"200 OK", [b"Content-Length: 2", b"Connection: keep-alive"], b"hi")
    s["no_content"] = hresp(b"204 No Content", [])
    s["not_modified"] = hresp(b"304 Not Modified", [b"ETag: \"x\""])
    s["chunked"] = hresp(b"200 OK", [b"Transfer-Encoding: chunked"], b"5\r\nhello\r\n0\r\n\r\n")
    s["continue_then_ok"] = (hresp(b"100 Continue", []) +
                             hresp(b"200 OK", [b"Content-Length: 2"], b"ok"))
    s["error_502"] = hresp(b"502 Bad Gateway", [b"Content-Length: 11"], b"bad gateway")
    s["big_headers"] = hresp(b"200 OK", [b"X-Pad: " + b"p" * 4000, b"Content-Length: 1"], b"z")

    # ── no boundary at all: HTTP/1.0-style close-delimited ──
    # Nothing says where this ends short of EOF, so the socket is never at a
    # message boundary and must never be pooled.
    s["close_delimited"] = hresp(b"200 OK", [b"Content-Type: text/plain"], b"body with no length")

    # ── the two defects that were found by reading, kept as regressions ──
    # A bare LF between the two framing headers: one line to a CRLF-only
    # splitter (name Content-Length, value "6"), two lines to a backend.
    s["cl_lf_te"] = (b"HTTP/1.1 200 OK\r\nContent-Length: 6\nTransfer-Encoding: chunked\r\n\r\n"
                     b"5\r\nhello\r\n0\r\n\r\n")
    # A header block long enough that a 64 KB read cannot hold it is not what
    # splits one in practice — the backend flushing twice is.  The target
    # supplies that; this seed just makes the block big enough to be worth
    # splitting in several places.
    s["split_bait"] = hresp(b"200 OK",
                            [b"Content-Length: 4", b"X-A: " + b"a" * 200, b"X-B: " + b"b" * 200],
                            b"body")

    # ── Content-Length that two recipients read differently ──
    s["cl_te_chunked"] = hresp(b"200 OK", [b"Content-Length: 6", b"Transfer-Encoding: chunked"],
                               b"0\r\n\r\n")
    s["cl_te_identity"] = hresp(b"200 OK", [b"Content-Length: 4", b"Transfer-Encoding: identity"],
                                b"bodyandmore")
    s["cl_te_gzip"] = hresp(b"200 OK", [b"Content-Length: 4", b"Transfer-Encoding: gzip"],
                            b"bodyandmore")
    s["te_tab_value"] = hresp(b"200 OK", [b"Content-Length: 4", b"Transfer-Encoding:\tchunked"],
                              b"bodyandmore")
    s["cl_twice_same"] = hresp(b"200 OK", [b"Content-Length: 3", b"Content-Length: 3"], b"abc")
    s["cl_twice_diff"] = hresp(b"200 OK", [b"Content-Length: 3", b"Content-Length: 9"], b"abcdefghi")
    s["cl_trailing_junk"] = hresp(b"200 OK", [b"Content-Length: 3x"], b"abcdefghi")
    s["cl_leading_plus"] = hresp(b"200 OK", [b"Content-Length: +3"], b"abc")
    s["cl_hex"] = hresp(b"200 OK", [b"Content-Length: 0x10"], b"abc")
    s["cl_huge"] = hresp(b"200 OK", [b"Content-Length: 99999999999999999999999"], b"abc")
    s["cl_space_before_colon"] = hresp(b"200 OK", [b"Content-Length : 9", b"Content-Length: 3"],
                                       b"abcdefghi")
    s["obs_fold_te"] = (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Any: v\r\n"
                        b"\tTransfer-Encoding: chunked\r\n\r\nbodyandmore")

    # ── Connection: close the parser can miss ──
    # The value is matched on its first two characters, so a list that does not
    # start with the close token reads as keep-alive.
    s["close_second_in_list"] = hresp(b"200 OK", [b"Content-Length: 2", b"Connection: keep-alive, close"], b"hi")
    s["close_upper"] = hresp(b"200 OK", [b"Content-Length: 2", b"Connection: CLOSE"], b"hi")

    # ── status lines ──
    s["status_no_reason"] = hresp(b"200", [b"Content-Length: 1"], b"x")
    s["status_short_code"] = hresp(b"2 OK", [b"Content-Length: 1"], b"x")
    s["status_no_space"] = b"HTTP/1.1\r\nContent-Length: 1\r\n\r\nx"
    s["status_leading_space"] = b" HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"
    s["status_1xx_only"] = hresp(b"103 Early Hints", [b"Link: </s.css>; rel=preload"])
    s["status_199"] = hresp(b"199 Weird", []) + hresp(b"200 OK", [b"Content-Length: 1"], b"x")

    # ── the 1xx rescan, found by this target on 2026-07-31 ──
    #
    # The scan clears response_bytes_seen when it parses an interim 1xx, so the
    # next read is treated as the head of a response again.  It is not, when the
    # backend flushed the 1xx together with the first lines of the real
    # response: the rest of that header block arrives in the following read and
    # is parsed as a whole response, and everything before the read boundary —
    # here the Transfer-Encoding — is never seen.  The socket is then declared
    # poolable after five body bytes of a chunked stream.
    #
    # The trailing byte is not part of the response.  fuzz_http_response takes
    # one of its read boundaries from the input's last byte (see cut list 2
    # there), and 70 is the offset just past "Transfer-Encoding: chunked\r\n" —
    # so this seed carries the read split that exposes it, rather than relying
    # on the mutator to rediscover it.
    s["interim_1xx_split"] = (b"HTTP/1.1 100 Continue\r\n\r\n"
                              b"HTTP/1.1 200 OK\r\n"
                              b"Transfer-Encoding: chunked\r\n"
                              b"Content-Length: 5\r\n\r\n"
                              b"5\r\nHELLO\r\n0\r\n\r\n"
                              b"\x46")
    # The same defect as the fuzzer first reduced it: with the real status line
    # cut away, a bare CR inside the fragment is never measured by the
    # CRLF-framing check either, because that check ran over the block the 1xx
    # ended and not over this one.
    s["interim_1xx_bare_cr"] = (b"HTTP/1.1 100 Continue\r\n\r\n"
                                b"HTTP/1.1 200 OK\r0Content-Length: 2\r\n\r\nok")

    # ── a second response behind the first: what a pooled socket must not carry ──
    s["pipelined"] = (hresp(b"200 OK", [b"Content-Length: 2"], b"hi") +
                      hresp(b"200 OK", [b"Content-Length: 2"], b"by"))
    s["body_longer_than_cl"] = hresp(b"200 OK", [b"Content-Length: 2"], b"hi-and-then-some")
    s["body_shorter_than_cl"] = hresp(b"200 OK", [b"Content-Length: 20"], b"short")

    # ── boundaries a backend reaches by stopping early or being odd ──
    s["headers_only"] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
    s["no_terminator"] = b"HTTP/1.1 200 OK\r\n"
    s["partial_status"] = b"HTTP/1."
    s["empty"] = b""
    s["crlf_only"] = b"\r\n\r\n"
    s["all_lf"] = b"HTTP/1.1 200 OK\nContent-Length: 2\n\nhi"
    s["bare_cr"] = b"HTTP/1.1 200 OK\rContent-Length: 2\r\n\r\nhi"
    s["header_no_colon"] = hresp(b"200 OK", [b"Content-Length: 2", b"GARBAGE"], b"hi")
    s["nul_in_header"] = hresp(b"200 OK", [b"Content-Length: 2", b"X-N: a\x00b"], b"hi")

    return s


# ───────────────────────────── cache_store programs ──────────────────────────
#
# fuzz_cache_ops does not take a protocol message.  It reads its input as a
# program: four bytes per operation — opcode, key, and two argument bytes — and
# runs it against a real cache_store, checking the store's invariants after
# every step.  So these seeds are programs, and each one is here because it is a
# shape a historical defect needed:
#
#   * a drained collection followed by a rewrite      (the orphaned LRU node)
#   * a limit switched on over data that already exists (the empty LRU)
#   * a write big enough to evict the key it is writing (self-eviction)
#   * keys and values either side of the 15-byte small-string limit
#     (the accounting that read 11x low)
#   * a refused write on a key that carries a TTL
#
# The tables below MUST stay in step with the ones in fuzz_cache_ops.cpp; the
# target reduces every byte modulo its table, so a mismatch does not corrupt
# anything, it just makes these seeds mean something other than what they say.

_OPS = [
    "SET", "SETNX", "GETSET", "APPEND", "INCR",
    "GET", "GETPTR", "EXPGET",
    "DEL",
    "EXPIRE", "PEXPIRE", "PERSIST", "TTL",
    "LPUSH", "RPUSH", "LPOP", "RPOP", "LINDEX",
    "SADD", "SREM", "SISMEMBER",
    "HSET", "HGET", "HDEL",
    "MAXMEM", "EVICTION", "SWEEP", "SAVELOAD", "SCAN", "KEYS",
    "ZADD", "ZREM", "ZINCRBY",
    "COPY", "RENAME", "SMOVE", "LMOVE",
    "LTRIM", "LSET", "LREM", "LINSERT",
]
_OP = {name: i for i, name in enumerate(_OPS)}

# Key table index -> the key's length, for readability at the call sites below.
K_EMPTY, K1, K2, K7, K14, K15, K16, K17, K26, K31, K32, K63 = range(12)

# Value-length selector: [0, 1, 5, 15, 16, 17, 32, 64, 100, 192]
V0, V1, V5, V15, V16, V17, V32, V64, V100, V192 = range(10)

# Member/field selector, 8 entries.
M0, M1, M2, M3, M4, M5, M6, M7 = range(8)

# Memory-limit selector: [0, 400, 800, 1600, 4000, 10000, 40000, 200000]
L_NONE, L400, L800, L1600, L4000, L10000, L40000, L200000 = range(8)

# Eviction selector: a % 3
E_NONE, E_LRU, E_RANDOM = 0, 1, 2

# TTL selector: the low bit of `a` picks "already elapsed" over "an hour out".
T_LONG, T_ELAPSED = 0, 1


# ───────────────────────────── proxy tunnel ─────────────────────────────────
#
# Seeds for fuzz_proxy_tunnel.  These pin the case rather than hoping a mutator
# reaches it: the target's directed half builds a 101 on every input, and what
# these vary is the byte stream that arrives BEHIND the switch — which is where
# the property lives.  A seed here that merely spelled a valid 101 would be
# teaching the mutator the one thing the target already guarantees.
#
# The first byte is read by the target as a style selector (contradictory
# framing headers on the 101, and whether the 101 itself straddles a chunk
# boundary), so each seed leads with the shape it means to pin.
def proxytunnel_seeds():
    s = {}

    STYLE_PLAIN, STYLE_CLEN, STYLE_TE = 0, 1, 2
    STYLE_SPLIT = 8

    # The coincidence the scanner's comment names: tunnel payload that spells a
    # complete, well-formed response.  Without the early return this is read as
    # a finished message and the socket is filed in the pool.
    s["payload_is_a_response"] = bytes([STYLE_PLAIN]) + \
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"

    # The same, with a length that would make the "response" look pooled-ready
    # at a boundary the peer chose.
    s["payload_response_with_body"] = bytes([STYLE_PLAIN]) + \
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"

    # A 101 that contradicts itself, then payload.  The switch must win over the
    # framing headers, not be reconciled with them.
    s["clen_on_the_101"] = bytes([STYLE_CLEN]) + b"\x81\x05hello"
    s["chunked_on_the_101"] = bytes([STYLE_TE]) + b"0\r\n\r\n"

    # The 101 split across a read boundary, which is the shape that leaves an
    # ordinary response `unknown`.
    s["split_101"] = bytes([STYLE_SPLIT]) + b"\x81\x03abc"

    # Real WebSocket traffic behind the switch: a masked client frame and a
    # server close frame.  The frame header is the "two bytes of coincidence"
    # that normally hide the defect, so a seed that has one is the realistic
    # negative case.
    s["masked_text_frame"] = bytes([STYLE_PLAIN]) + \
        b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58"
    s["close_frame"] = bytes([STYLE_PLAIN]) + b"\x88\x02\x03\xe8"

    # Payload that is a status line and nothing else, and payload that is only a
    # blank line — the two halves of a header block, each arriving alone.
    s["payload_status_line_only"] = bytes([STYLE_PLAIN]) + b"HTTP/1.1 204 No Content\r\n"
    s["payload_blank_line_only"] = bytes([STYLE_PLAIN]) + b"\r\n\r\n"

    # Payload spelling a SECOND 101, and one spelling a 100-continue: both are
    # states the scanner treats specially when it is still reading HTTP.
    s["payload_another_101"] = bytes([STYLE_PLAIN]) + \
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n"
    s["payload_continue"] = bytes([STYLE_PLAIN]) + b"HTTP/1.1 100 Continue\r\n\r\n"

    # Empty, and one byte: the target must hold with nothing behind the switch.
    s["nothing_behind_it"] = bytes([STYLE_PLAIN])
    s["one_byte"] = bytes([STYLE_PLAIN]) + b"\x00"

    return s


def op(name, key=0, a=0, b=0):
    return bytes([_OP[name], key & 0xFF, a & 0xFF, b & 0xFF])


def prog(*steps):
    return b"".join(steps)


def cache_seeds():
    s = {}

    # ── the plain shapes, so the mutator has somewhere to start ──
    s["set_get"] = prog(op("SET", K7, V5, 4), op("GET", K7), op("DEL", K7))
    s["set_get_del_all_types"] = prog(
        op("SET", K7, V5, 4), op("RPUSH", K14, V5, 4), op("SADD", K15, M1),
        op("HSET", K16, M1, V5), op("KEYS"), op("SCAN"),
        op("DEL", K7), op("DEL", K14), op("DEL", K15), op("DEL", K16),
    )
    s["type_conflicts"] = prog(
        op("SET", K7, V5, 4), op("RPUSH", K7, V5, 4), op("SADD", K7, M1),
        op("HSET", K7, M1, V5), op("APPEND", K7, V5, 4), op("INCR", K7, 1),
    )

    # ── the small-string boundary the accounting turns on ──
    # 15 bytes live inside the string object; 16 buy a heap block, and the key
    # exists three times over once an LRU is running.
    s["sso_boundary"] = prog(
        op("MAXMEM", a=L40000), op("EVICTION", a=E_LRU),
        op("SET", K15, V15, 4), op("SET", K16, V16, 4),
        op("SET", K17, V17, 4), op("SET", K26, V100, 4),
        op("SET", K63, V192, 4), op("SET", K_EMPTY, V0, 4),
        op("GETPTR", K15), op("GETPTR", K16), op("GETPTR", K63),
        op("DEL", K15), op("DEL", K16), op("DEL", K17),
        op("DEL", K26), op("DEL", K63), op("DEL", K_EMPTY),
    )

    # ── the orphaned-LRU-node shape, straight out of the unit test ──
    # Draining a list deletes the key; the key then comes back.  If the drain
    # leaves its m_lru_order node behind, eviction walks the stale one.
    s["drain_then_rewrite"] = prog(
        op("MAXMEM", a=L800), op("EVICTION", a=E_LRU),
        op("RPUSH", K1, V1, 4), op("LPOP", K1),
        op("SET", K1, V64, 4), op("SET", K2, V64, 4),
        op("GETPTR", K1),
        op("SET", K7, V64, 4),
    )
    s["drain_set_and_hash"] = prog(
        op("MAXMEM", a=L800), op("EVICTION", a=E_LRU),
        op("SADD", K1, M0), op("SREM", K1, M0),
        op("HSET", K2, M0, V1), op("HDEL", K2, M0),
        op("SET", K1, V64, 4), op("SET", K2, V64, 4), op("SET", K7, V64, 4),
    )

    # ── a limit switched on over data that is already resident ──
    # touch_lru does nothing while there is no limit, so these keys are absent
    # from the eviction order until rebuild_lru puts them there.
    s["limit_enabled_late"] = prog(
        op("SET", K16, V100, 4), op("SET", K17, V100, 4), op("SET", K26, V100, 4),
        op("MAXMEM", a=L1600), op("EVICTION", a=E_LRU),
        op("SET", K31, V100, 4), op("SET", K32, V100, 4),
    )
    s["limit_toggled_off_and_on"] = prog(
        op("MAXMEM", a=L10000), op("EVICTION", a=E_LRU),
        op("SET", K16, V100, 4),
        op("MAXMEM", a=L_NONE), op("SET", K17, V100, 4),
        op("MAXMEM", a=L1600), op("SET", K26, V100, 4),
    )
    s["limit_lowered_under_data"] = prog(
        op("MAXMEM", a=L40000), op("EVICTION", a=E_LRU),
        op("SET", K16, V192, 4), op("SET", K17, V192, 4), op("SET", K26, V192, 4),
        op("MAXMEM", a=L400),
        op("SET", K31, V1, 4),
    )

    # ── eviction pressure ──
    s["evict_lru_pressure"] = prog(
        op("MAXMEM", a=L800), op("EVICTION", a=E_LRU),
        *[op("SET", k, V100, 4) for k in (K1, K2, K7, K14, K15, K16, K17)],
    )
    s["evict_random_pressure"] = prog(
        op("MAXMEM", a=L800), op("EVICTION", a=E_RANDOM),
        *[op("SET", k, V100, 4) for k in (K1, K2, K7, K14, K15, K16, K17)],
    )
    s["evict_none_refuses"] = prog(
        op("MAXMEM", a=L400), op("EVICTION", a=E_NONE),
        op("SET", K16, V192, 4), op("SET", K17, V192, 4),
        op("APPEND", K16, V192, 4), op("SADD", K26, M6), op("HSET", K31, M6, V192),
    )

    # ── a write large enough to evict the key it is writing ──
    # The limit is 400 on purpose: one 100-byte value under a 7-byte key costs
    # 332 of it, so the *second* write to that same key has to make room and the
    # only candidate is the key being written.
    s["self_evict_append"] = prog(
        op("MAXMEM", a=L400), op("EVICTION", a=E_LRU),
        op("SET", K7, V100, 4), op("EXPIRE", K7, T_LONG),
        op("APPEND", K7, V100, 5),
    )
    s["self_evict_set"] = prog(
        op("MAXMEM", a=L400), op("EVICTION", a=E_LRU),
        op("SET", K7, V100, 4), op("SET", K7, V192, 5), op("GET", K7),
    )
    s["self_evict_sadd"] = prog(
        op("MAXMEM", a=L400), op("EVICTION", a=E_LRU),
        op("SADD", K7, M2), op("SADD", K7, M6),
    )
    s["self_evict_rpush"] = prog(
        op("MAXMEM", a=L400), op("EVICTION", a=E_LRU),
        op("RPUSH", K7, V100, 4), op("RPUSH", K7, V192, 5),
    )
    s["self_evict_lpush"] = prog(
        op("MAXMEM", a=L400), op("EVICTION", a=E_LRU),
        op("LPUSH", K7, V100, 4), op("LPUSH", K7, V192, 5),
    )
    s["self_evict_hset"] = prog(
        op("MAXMEM", a=L400), op("EVICTION", a=E_LRU),
        op("HSET", K7, M2, V100), op("HSET", K7, M6, V192),
    )

    # ── a move whose destination needs room, with its source first in the LRU ──
    # Eviction took the source, so LMOVE answered nil with the element in neither list.
    s["lmove_evicts_source"] = prog(
        op("MAXMEM", a=L800), op("EVICTION", a=E_LRU),
        op("RPUSH", K7, V64, 4), op("RPUSH", K7, V64, 5), op("SET", K14, V64, 6),
        op("LMOVE", K7, 0, K16),
    )
    s["smove_evicts_source"] = prog(
        op("MAXMEM", a=L800), op("EVICTION", a=E_LRU),
        op("SADD", K7, M2), op("SADD", K7, M6), op("SET", K14, V64, 6),
        op("SMOVE", K7, M2, K16),
    )

    # ── a refused write on a key that carries a TTL ──
    s["refused_write_with_ttl"] = prog(
        op("HSET", K7, M0, V5), op("EXPIRE", K7, T_LONG),
        op("SET", K7, V5, 4), op("TTL", K7),
        op("MAXMEM", a=L400), op("EVICTION", a=E_NONE),
        op("SET", K16, V64, 4), op("EXPIRE", K16, T_LONG),
        op("SET", K16, V192, 4), op("TTL", K16),
    )

    # ── TTLs ──
    s["ttl_long_then_persist"] = prog(
        op("SET", K7, V5, 4), op("EXPIRE", K7, T_LONG), op("TTL", K7),
        op("PERSIST", K7), op("TTL", K7), op("PEXPIRE", K7, T_LONG), op("TTL", K7),
    )
    s["ttl_elapsed_then_sweep"] = prog(
        op("SET", K7, V5, 4), op("RPUSH", K14, V5, 4),
        op("SADD", K15, M1), op("HSET", K16, M1, V5),
        op("EXPIRE", K7, T_ELAPSED), op("EXPIRE", K14, T_ELAPSED),
        op("EXPIRE", K15, T_ELAPSED), op("EXPIRE", K16, T_ELAPSED),
        op("SWEEP"),
    )
    s["ttl_elapsed_then_read"] = prog(
        op("SET", K7, V5, 4), op("EXPIRE", K7, T_ELAPSED),
        op("GET", K7), op("EXPGET", K7), op("GET", K7),
    )
    s["ttl_overwritten_by_set"] = prog(
        op("SET", K7, V5, 4), op("EXPIRE", K7, T_LONG),
        op("SET", K7, V5, 5), op("TTL", K7),
    )

    # ── save / load ──
    s["saveload_empty"] = prog(op("SAVELOAD"))
    s["saveload_all_types"] = prog(
        op("SET", K7, V17, 4), op("RPUSH", K14, V17, 4), op("RPUSH", K14, V32, 5),
        op("SADD", K15, M2), op("SADD", K15, M3),
        op("HSET", K16, M2, V17), op("HSET", K16, M3, V32),
        op("EXPIRE", K7, T_LONG),
        op("SAVELOAD"),
    )
    s["saveload_under_limit"] = prog(
        op("MAXMEM", a=L10000), op("EVICTION", a=E_LRU),
        op("SET", K26, V100, 4), op("SET", K31, V100, 4), op("RPUSH", K32, V100, 4),
        op("SAVELOAD"),
    )

    # ── counters and string extras ──
    s["incr_roundtrip"] = prog(
        op("INCR", K7, 1), op("INCR", K7, 1), op("INCR", K7, 0xFF),   # +1 +1 -1
        op("SET", K7, V5, 3), op("INCR", K7, 5),                       # "99999" + 5
        op("SET", K7, V5, 4), op("INCR", K7, 5),                       # "VVVVV" is not a number
    )
    s["append_growth"] = prog(*([op("SET", K7, V1, 4)] + [op("APPEND", K7, V100, 5)] * 6))
    s["getset_setnx"] = prog(
        op("SETNX", K7, V5, 4), op("SETNX", K7, V5, 5),
        op("GETSET", K7, V17, 5), op("GETSET", K16, V17, 5),
    )

    # ── list and set edges ──
    s["list_both_ends"] = prog(
        op("RPUSH", K7, V5, 4), op("LPUSH", K7, V5, 5), op("RPUSH", K7, V5, 6),
        op("LINDEX", K7, 0), op("LINDEX", K7, 0xFF), op("LINDEX", K7, 100),
        op("RPOP", K7), op("LPOP", K7), op("LPOP", K7), op("LPOP", K7),
    )
    s["set_membership"] = prog(
        op("SADD", K7, M0), op("SADD", K7, M0), op("SISMEMBER", K7, M0),
        op("SREM", K7, M0), op("SISMEMBER", K7, M0), op("SREM", K7, M0),
    )
    s["hash_fields"] = prog(
        op("HSET", K7, M0, V5), op("HSET", K7, M0, V192), op("HGET", K7, M0),
        op("HDEL", K7, M0), op("HGET", K7, M0), op("HDEL", K7, M0),
    )

    # ── the empty key, which nothing else in the tree exercises ──
    s["empty_key"] = prog(
        op("SET", K_EMPTY, V5, 4), op("GET", K_EMPTY), op("EXPIRE", K_EMPTY, T_LONG),
        op("APPEND", K_EMPTY, V5, 5), op("TTL", K_EMPTY), op("DEL", K_EMPTY),
    )

    # ── degenerate inputs ──
    s["empty"] = b""
    s["short"] = b"\x00\x00\x00"          # under one whole operation
    s["one_op"] = op("SCAN")
    s["all_opcodes"] = prog(*[op(name, K7, 1, 1) for name in _OPS])

    return s


# ──────────────────────── server / client op programs ────────────────────────
#
# fuzz_server_ops and fuzz_client_ops take a program, not a message: four bytes
# per operation — opcode, and three argument bytes — run against a real runtime
# on a real io_uring loop, with the lifetime invariants checked after every step.
# So these seeds are programs, and each one is here because it is an *ordering*
# a historical defect needed:
#
#   * a stop with a read still in the ring, then a start in the same breath
#     (the reused request that armed twice, and the duplicated timer chains)
#   * a client that resets mid-response          (the descriptor reissued under
#                                                 a queued splice)
#   * a runtime destroyed while a timer it armed is still counting down
#     (the instance that was never freed)
#   * a disconnect issued from inside the callback that is reading the message
#     (the struct returned to the pool with a write still armed)
#   * an upstream pointed at a dead port, then stopped while backing off
#     (the reconnect timer nothing withdrew)
#
# The three leading bytes of an input are read as configuration *as well as* as
# the first step, so the first operation of every program below is chosen for
# what its bytes also say: bit 7 of byte 0 is UDP mode, bit 7 of byte 1 is the
# tick timer, and byte 2 selects what the callbacks do.
#
# The tables below MUST stay in step with the enums in fuzz_server_ops.cpp and
# fuzz_client_ops.cpp; the targets reduce every byte modulo their table, so a
# mismatch does not corrupt anything, it just makes these seeds mean something
# other than what they say.

_SRV_OPS = [
    "START", "STOP", "DESTROY",
    "PUMP",
    "CONNECT", "SEND", "RECV", "FIN", "ABORT",
    "BROADCAST", "SEND_TO", "DISCONNECT",
    "PIPE", "UNPIPE",
    "GROUP",
    "CONFIG",
    "STATS",
    "UPSTREAM",
    "CACHE",
]
_SRV = {n: i for i, n in enumerate(_SRV_OPS)}

# Server payload selector.
(P_EMPTY, P_LINE, P_FRAGMENT, P_TWO_LINES, P_CRLF, P_BIG_LINE, P_HUGE,
 P_HTTP_ROOT, P_HTTP_BLOB, P_HTTP_KA, P_HTTP_TRAV, P_HTTP_PART,
 P_WS_UPGRADE, P_WS_TEXT, P_WS_CLOSE, P_WS_FRAG,
 P_RESP_PING, P_AUTH_OK, P_AUTH_BAD,
 P_CACHE_ONE, P_CACHE_TWO, P_CACHE_BURST,
 P_CACHE_BARE, P_CACHE_MIXED) = range(24)

# Server CONFIG knobs: `a % 8`.
(C_MAXCONN, C_IDLE, C_DRAIN, C_RATE, C_MODE, C_CB, C_HTTPCACHE, C_UDP) = range(8)

# Callback behaviours, the value C_CB takes.
(CB_INERT, CB_BROADCAST, CB_ANSWER, CB_DISCONNECT,
 CB_ANSWER_DISCONNECT, CB_ON_DISCONNECT) = range(6)

_CLI_OPS = [
    "START", "STOP", "DESTROY", "PUMP",
    "LISTEN_UP", "LISTEN_DOWN",
    "ACCEPT", "PSEND", "PRECV", "PFIN", "PABORT",
    "SEND", "CONFIG", "STATS",
]
_CLI = {n: i for i, n in enumerate(_CLI_OPS)}

# Client payload selector.
(Q_EMPTY, Q_LINE, Q_FRAGMENT, Q_TWO_LINES, Q_CRLF, Q_BIG_LINE, Q_HUGE,
 Q_BINARY) = range(8)

# Client CONFIG knobs: `a % 5`.
(D_RECONNECT, D_MODE, D_CB, D_RATE, D_IDLE) = range(5)


def sop(name, a=0, b=0, c=0):
    return bytes([_SRV[name], a & 0xFF, b & 0xFF, c & 0xFF])


def cop(name, a=0, b=0, c=0):
    return bytes([_CLI[name], a & 0xFF, b & 0xFF, c & 0xFF])


def server_seeds():
    s = {}

    # ── the plain shapes, so the mutator has somewhere to start ──
    s["accept_line_close"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_LINE), sop("PUMP", 3),
        sop("RECV", 0), sop("ABORT", 0), sop("PUMP", 3), sop("STOP"))

    s["many_clients"] = prog(
        sop("START"),
        sop("CONNECT", 0), sop("CONNECT", 1), sop("CONNECT", 2), sop("CONNECT", 3),
        sop("PUMP", 3),
        sop("SEND", 0, P_LINE), sop("SEND", 1, P_TWO_LINES), sop("SEND", 2, P_FRAGMENT),
        sop("PUMP", 3), sop("BROADCAST", 0, P_LINE), sop("PUMP", 3),
        sop("ABORT", 0), sop("ABORT", 1), sop("PUMP", 3), sop("STOP"))

    # ── the orderings ──

    # A stop with a read still armed, then a start in the same breath.  This is
    # what `restart` does, and it is where the second accept chain and the second
    # idle-sweep chain came from.
    s["stop_start_with_read_armed"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_FRAGMENT),
        sop("STOP"), sop("START"),
        sop("CONNECT", 1), sop("PUMP", 3), sop("STOP"))

    # No pump at all between the stop and the start: every completion the run
    # produced is still in the ring when the next run arms over the top of it.
    s["restart_without_draining"] = prog(
        sop("START"), sop("CONNECT", 0), sop("SEND", 0, P_LINE),
        sop("STOP"), sop("START"), sop("STOP"), sop("START"), sop("STOP"))

    # A client that resets in the middle of a response.  The descriptor is closed
    # with a write still queued, and the next accept is what would take the
    # number.
    s["reset_mid_response"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_LINE), sop("BROADCAST", 0, P_BIG_LINE),
        sop("ABORT", 0), sop("CONNECT", 1), sop("PUMP", 3),
        sop("CONNECT", 2), sop("PUMP", 3), sop("STOP"))

    # The splice path: a non-HTML file goes file → shared pipe → socket, and the
    # client vanishes while it is in flight.
    s["splice_then_reset"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_HTTP_BLOB), sop("PUMP", 1),
        sop("ABORT", 0), sop("PUMP", 3),
        sop("CONNECT", 1), sop("SEND", 1, P_HTTP_BLOB), sop("PUMP", 3), sop("STOP"))

    # Two connections asking for the shared pipe at once: one gets the splice,
    # the other falls back to the malloc-and-read path.
    s["splice_contention"] = prog(
        sop("START"), sop("CONNECT", 0), sop("CONNECT", 1), sop("PUMP", 3),
        sop("SEND", 0, P_HTTP_BLOB), sop("SEND", 1, P_HTTP_BLOB),
        sop("PUMP", 3), sop("RECV", 0), sop("RECV", 1), sop("PUMP", 3), sop("STOP"))

    # The async-file path, and a keep-alive request that reuses the connection.
    s["http_file_keepalive"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_HTTP_KA), sop("PUMP", 3), sop("RECV", 0),
        sop("SEND", 0, P_HTTP_KA), sop("PUMP", 3), sop("RECV", 0),
        sop("SEND", 0, P_HTTP_TRAV), sop("PUMP", 3), sop("STOP"))

    # Half a request line and then nothing, then a reset.
    s["http_partial_then_reset"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_HTTP_PART), sop("PUMP", 3), sop("ABORT", 0),
        sop("PUMP", 3), sop("STOP"))

    # The disconnect is issued from inside the callback that is reading the
    # message — the struct is closed by the handler that is still using it.
    s["disconnect_from_callback"] = prog(
        sop("CONFIG", C_CB, CB_DISCONNECT), sop("START"),
        sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_TWO_LINES), sop("PUMP", 3),
        sop("CONNECT", 1), sop("SEND", 1, P_LINE), sop("PUMP", 3), sop("STOP"))

    # A write queued from the disconnect callback, which is the case close_conn()
    # re-examines what is in flight for.
    s["write_from_disconnect_callback"] = prog(
        sop("CONFIG", C_CB, CB_ON_DISCONNECT), sop("START"),
        sop("CONNECT", 0), sop("CONNECT", 1), sop("PUMP", 3),
        sop("SEND", 0, P_LINE), sop("PUMP", 3),
        sop("ABORT", 0), sop("PUMP", 3), sop("STOP"))

    # WebSocket: upgrade, a frame, a fragment nobody continues, then a reset.
    s["ws_upgrade_frames"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_WS_UPGRADE), sop("PUMP", 3), sop("RECV", 0),
        sop("SEND", 0, P_WS_TEXT), sop("PUMP", 3),
        sop("SEND", 0, P_WS_FRAG), sop("PUMP", 3),
        sop("SEND", 0, P_WS_CLOSE), sop("PUMP", 3), sop("STOP"))

    # Past the 1 MB partial cap with no framing in sight.
    s["huge_partial"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_HUGE), sop("PUMP", 3),
        sop("SEND", 0, P_HUGE), sop("PUMP", 3), sop("STOP"))

    # A FIN that leaves the write side open, with a response still owed.
    s["half_close_with_response_owed"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_LINE), sop("FIN", 0),
        sop("BROADCAST", 0, P_BIG_LINE), sop("PUMP", 3), sop("STOP"))

    # More clients than the limit allows: the accept path closes them itself.
    s["over_max_connections"] = prog(
        sop("CONFIG", C_MAXCONN, 2), sop("START"),
        sop("CONNECT", 0), sop("CONNECT", 1), sop("CONNECT", 2),
        sop("CONNECT", 3), sop("CONNECT", 4), sop("PUMP", 3),
        sop("SEND", 0, P_LINE), sop("PUMP", 3), sop("STOP"))

    # Zero-copy forwarding between two clients, and one of them leaving while it
    # is paired.
    s["pipe_pair_then_abort"] = prog(
        sop("START"), sop("CONNECT", 0), sop("CONNECT", 1), sop("PUMP", 3),
        sop("PIPE", 0, 1), sop("SEND", 0, P_LINE), sop("PUMP", 3),
        sop("ABORT", 1), sop("PUMP", 3), sop("SEND", 0, P_LINE),
        sop("PUMP", 3), sop("STOP"))

    # An upstream pointed at a port nothing listens on: the dial fails and the
    # runtime arms a reconnect timer, which the stop then has to withdraw.
    s["upstream_reconnect_timer"] = prog(
        sop("UPSTREAM"), sop("START"), sop("PUMP", 3),
        sop("STOP"), sop("START"), sop("PUMP", 3), sop("STOP"))

    # Destroyed with everything still in flight.
    s["destroy_mid_traffic"] = prog(
        sop("START"), sop("CONNECT", 0), sop("CONNECT", 1), sop("PUMP", 3),
        sop("SEND", 0, P_BIG_LINE), sop("SEND", 1, P_HTTP_BLOB),
        sop("DESTROY"), sop("START"), sop("CONNECT", 0), sop("PUMP", 3), sop("STOP"))

    # The idle-sweep timer is armed at start and withdrawn at stop; arming it
    # over several runs is what used to give the server a chain per restart.
    s["idle_sweep_across_restarts"] = prog(
        sop("CONFIG", C_IDLE, 1), sop("START"), sop("STOP"),
        sop("START"), sop("STOP"), sop("START"), sop("PUMP", 3), sop("STOP"))

    s["drain_on_stop"] = prog(
        sop("CONFIG", C_DRAIN, 1), sop("START"),
        sop("CONNECT", 0), sop("PUMP", 3), sop("SEND", 0, P_LINE),
        sop("BROADCAST", 0, P_BIG_LINE), sop("STOP"), sop("PUMP", 3))

    s["master_auth"] = prog(
        sop("CONFIG", C_MODE, 3), sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_AUTH_BAD), sop("PUMP", 3),
        sop("SEND", 0, P_AUTH_OK), sop("PUMP", 3),
        sop("BROADCAST", 0, P_LINE), sop("PUMP", 3), sop("STOP"))

    s["groups"] = prog(
        sop("START"), sop("CONNECT", 0), sop("CONNECT", 1), sop("PUMP", 3),
        sop("GROUP", 0, 0, 0), sop("GROUP", 1, 0, 0), sop("GROUP", 0, 0, 2),
        sop("PUMP", 3), sop("ABORT", 0), sop("PUMP", 3), sop("GROUP", 0, 0, 2),
        sop("PUMP", 3), sop("STOP"))

    s["rate_limited"] = prog(
        sop("CONFIG", C_RATE, 1), sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_TWO_LINES), sop("SEND", 0, P_TWO_LINES),
        sop("SEND", 0, P_TWO_LINES), sop("PUMP", 3), sop("STOP"))

    s["stats_while_churning"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3), sop("STATS"),
        sop("ABORT", 0), sop("STATS"), sop("PUMP", 3), sop("STATS"), sop("STOP"))

    # ── UDP: bit 7 of the first byte of the input selects it, so the first step
    #    carries it.  The recvmsg holds its own reference to the socket, so a
    #    stop does not end it, and a restart binds a second socket to the same
    #    port under SO_REUSEPORT. ──
    udp_start = bytes([_SRV["START"] | 0x80, 0, 0, 0])
    s["udp_datagrams"] = prog(
        udp_start, sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_LINE), sop("PUMP", 3),
        sop("SEND", 0, P_TWO_LINES), sop("PUMP", 3),
        sop("BROADCAST", 0, P_LINE), sop("PUMP", 3), sop("STOP"))
    s["udp_restart"] = prog(
        udp_start, sop("CONNECT", 0), sop("SEND", 0, P_LINE),
        sop("STOP"), sop("START"), sop("SEND", 0, P_LINE),
        sop("PUMP", 3), sop("STOP"))

    # ── the tick timer: bit 7 of the second byte.  It is a self-deleting
    #    io_handler with a timer of its own, and a start makes a new one whether
    #    or not the previous one has died. ──
    tick_start = bytes([_SRV["START"], 0x80, 0, 0])
    s["tick_across_restarts"] = prog(
        tick_start, sop("STOP"), sop("START"), sop("STOP"),
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3), sop("STOP"))

    # ── cache requests: the window between a question and its answer ──
    #
    # `server --cache` posts the client's command to the daemon's request
    # channel and answers when the reply comes back, a turn of the loop later.
    # Everything below is an ordering that puts something in that window.

    # The plain shape, so the mutator has somewhere to start.
    s["cache_ask_and_read"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_CACHE_TWO), sop("PUMP", 3),
        sop("RECV", 0), sop("PUMP", 3), sop("STOP"))

    # The client resets between the question and the answer.  Its descriptor
    # goes straight back to the kernel and the next connect takes it, so the
    # reply is delivered into the window where the number means somebody else.
    s["cache_abort_before_reply"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_CACHE_ONE),
        sop("ABORT", 0),
        sop("CONNECT", 1), sop("PUMP", 3),
        sop("SEND", 1, P_CACHE_ONE), sop("PUMP", 3), sop("RECV", 1),
        sop("PUMP", 3), sop("STOP"))

    # A half-close: nothing of this connection's is in the ring while the reply
    # is queued, so the close has to be held until the answer is written.
    s["cache_half_close"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_CACHE_TWO), sop("FIN", 0), sop("PUMP", 3),
        sop("RECV", 0), sop("PUMP", 3), sop("STOP"))

    # Past the per-connection cap in one write, which is the only path that
    # closes a connection for asking too much.
    s["cache_burst_past_cap"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_CACHE_BURST), sop("PUMP", 3),
        sop("RECV", 0), sop("PUMP", 3), sop("STOP"))

    # The sink withdrawn with requests already queued against its name, which is
    # what a `stop` on the cache does.  They must be answered, not served
    # through a table entry the manager has taken back.
    s["cache_sink_withdrawn_mid_flight"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_CACHE_TWO),
        sop("CACHE", 1, 0, 0),
        sop("PUMP", 3), sop("RECV", 0),
        sop("CACHE", 1, 1, 0), sop("PUMP", 3), sop("STOP"))

    # The runtime stopped and destroyed with requests in the queue: the origin
    # is revoked and the storage it names is freed, in that order or not at all.
    s["cache_destroy_with_requests_queued"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_CACHE_BURST),
        sop("STOP"), sop("DESTROY"),
        sop("START"), sop("CONNECT", 1), sop("PUMP", 3), sop("STOP"))

    # The sink reaching back into the server from inside the request it is
    # serving — broadcasting, disconnecting, and now and then stopping the very
    # runtime that asked.  Mode 4 of the stub; see fuzz_server_ops.cpp.
    s["cache_sink_reenters_the_server"] = prog(
        sop("CACHE", 1, 1, 4),
        sop("START"), sop("CONNECT", 0), sop("CONNECT", 1), sop("PUMP", 3),
        sop("SEND", 0, P_CACHE_TWO), sop("SEND", 1, P_CACHE_MIXED),
        sop("PUMP", 3), sop("RECV", 0), sop("RECV", 1),
        sop("PUMP", 3), sop("STOP"))

    # The auto-store: ordinary messages become a batched `set` per read, and a
    # cache command behind them has to see its own writes.
    s["cache_autostore_then_ask"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_TWO_LINES), sop("SEND", 0, P_BIG_LINE),
        sop("SEND", 0, P_CACHE_ONE), sop("PUMP", 3),
        sop("RECV", 0), sop("PUMP", 3), sop("STOP"))

    # The link taken away and put back while traffic is going through it.
    s["cache_link_toggled"] = prog(
        sop("START"), sop("CONNECT", 0), sop("PUMP", 3),
        sop("SEND", 0, P_CACHE_ONE), sop("CACHE", 0, 1, 0), sop("PUMP", 3),
        sop("SEND", 0, P_CACHE_ONE), sop("CACHE", 1, 1, 3), sop("PUMP", 3),
        sop("SEND", 0, P_CACHE_BARE), sop("PUMP", 3), sop("STOP"))

    return s


def client_seeds():
    s = {}

    # ── the plain shapes ──
    s["connect_read_close"] = prog(
        cop("LISTEN_UP"), cop("START"), cop("PUMP", 3), cop("ACCEPT", 0),
        cop("PSEND", 0, Q_LINE), cop("PUMP", 3),
        cop("SEND", 0, Q_LINE), cop("PUMP", 3), cop("PRECV", 0),
        cop("PABORT", 0), cop("PUMP", 3), cop("STOP"))

    # ── the orderings ──

    # One read request and one write request, reused across reconnects: a stop
    # with either still in the ring, then a start in the same breath.
    s["stop_start_with_read_armed"] = prog(
        cop("LISTEN_UP"), cop("START"), cop("PUMP", 3), cop("ACCEPT", 0),
        cop("PSEND", 0, Q_FRAGMENT),
        cop("STOP"), cop("START"), cop("PUMP", 3), cop("ACCEPT", 1),
        cop("PSEND", 1, Q_LINE), cop("PUMP", 3), cop("STOP"))

    # No pump between them at all.
    s["restart_without_draining"] = prog(
        cop("LISTEN_UP"), cop("START"), cop("STOP"), cop("START"),
        cop("STOP"), cop("START"), cop("STOP"))

    # The peer resets the connection while a write is queued behind a big one.
    s["reset_mid_write"] = prog(
        cop("LISTEN_UP"), cop("START"), cop("PUMP", 3), cop("ACCEPT", 0),
        cop("SEND", 0, Q_BIG_LINE), cop("SEND", 0, Q_BIG_LINE),
        cop("PABORT", 0), cop("PUMP", 3), cop("SEND", 0, Q_LINE),
        cop("PUMP", 3), cop("STOP"))

    # Nothing is listening, so the dial is refused and a reconnect timer is
    # armed.  That timer hangs off no descriptor: only teardown's withdrawal
    # ends it, and until it reports the instance cannot be freed.
    s["refused_then_stop"] = prog(
        cop("START"), cop("PUMP", 3), cop("STOP"))

    s["refused_then_destroy"] = prog(
        cop("START"), cop("PUMP", 3), cop("DESTROY"),
        cop("START"), cop("PUMP", 3), cop("STOP"))

    # Connected, then the listener goes away and the peer resets: the runtime
    # loses the socket and arms the reconnect timer, and is then destroyed with
    # it still counting down.
    s["lose_connection_then_destroy"] = prog(
        cop("LISTEN_UP"), cop("START"), cop("PUMP", 3), cop("ACCEPT", 0),
        cop("PSEND", 0, Q_LINE), cop("PUMP", 3),
        cop("LISTEN_DOWN"), cop("PABORT", 0), cop("PUMP", 3),
        cop("DESTROY"), cop("PUMP", 3))

    # A FIN from the peer with the write side still open, and a send after it.
    s["peer_half_close"] = prog(
        cop("LISTEN_UP"), cop("START"), cop("PUMP", 3), cop("ACCEPT", 0),
        cop("PFIN", 0), cop("SEND", 0, Q_LINE), cop("PUMP", 3),
        cop("SEND", 0, Q_LINE), cop("PUMP", 3), cop("STOP"))

    # Past MAX_PARTIAL_SIZE with no newline in it.
    s["huge_partial"] = prog(
        cop("LISTEN_UP"), cop("START"), cop("PUMP", 3), cop("ACCEPT", 0),
        cop("PSEND", 0, Q_HUGE), cop("PUMP", 3),
        cop("PSEND", 0, Q_HUGE), cop("PUMP", 3), cop("STOP"))

    # The runtime answers from inside the handler that delivered the message,
    # which arms a write on a socket that handler may be about to lose.
    s["echo_from_callback"] = prog(
        cop("CONFIG", D_CB, 2), cop("LISTEN_UP"), cop("START"), cop("PUMP", 3),
        cop("ACCEPT", 0), cop("PSEND", 0, Q_TWO_LINES), cop("PUMP", 3),
        cop("PABORT", 0), cop("PUMP", 3), cop("STOP"))

    # Sending from the disconnect callback: a send on a socket just lost.
    s["send_from_disconnect_callback"] = prog(
        cop("CONFIG", D_CB, 3), cop("LISTEN_UP"), cop("START"), cop("PUMP", 3),
        cop("ACCEPT", 0), cop("PSEND", 0, Q_LINE), cop("PUMP", 3),
        cop("PABORT", 0), cop("PUMP", 3), cop("STOP"))

    # Reconnect switched off: a dial that fails leaves the instance `failed`,
    # and it has already armed I/O by then.
    s["reconnect_disabled"] = prog(
        cop("CONFIG", D_RECONNECT, 0), cop("START"), cop("PUMP", 3),
        cop("STOP"), cop("START"), cop("PUMP", 3), cop("STOP"))

    # The listener comes and goes underneath a running client.
    s["listener_flapping"] = prog(
        cop("LISTEN_UP"), cop("START"), cop("PUMP", 3), cop("ACCEPT", 0),
        cop("LISTEN_DOWN"), cop("PABORT", 0), cop("PUMP", 3),
        cop("LISTEN_UP"), cop("PUMP", 3), cop("ACCEPT", 1),
        cop("PSEND", 1, Q_LINE), cop("PUMP", 3), cop("STOP"))

    # Write queue: several sends with nothing draining them.
    s["queue_then_stop"] = prog(
        cop("LISTEN_UP"), cop("START"), cop("PUMP", 3), cop("ACCEPT", 0),
        cop("SEND", 0, Q_BIG_LINE), cop("SEND", 0, Q_BIG_LINE),
        cop("SEND", 0, Q_BIG_LINE), cop("SEND", 0, Q_BIG_LINE),
        cop("STOP"), cop("PUMP", 3))

    s["send_only_mode"] = prog(
        cop("CONFIG", D_MODE, 2), cop("LISTEN_UP"), cop("START"), cop("PUMP", 3),
        cop("ACCEPT", 0), cop("SEND", 0, Q_LINE), cop("PUMP", 3),
        cop("PSEND", 0, Q_LINE), cop("PUMP", 3), cop("STOP"))

    # `edit --mode` has no "cannot change while running" guard, so a client
    # started send-only can be switched to receiving underneath itself.  Every
    # read this runtime submits comes from a completion, and send-only mode
    # never armed one, so nothing starts it reading.
    s["mode_out_then_in_while_connected"] = prog(
        cop("CONFIG", D_MODE, 2), cop("LISTEN_UP"), cop("START"), cop("PUMP", 3),
        cop("ACCEPT", 0), cop("SEND", 0, Q_LINE), cop("PUMP", 3),
        cop("CONFIG", D_MODE, 1), cop("PUMP", 3),
        cop("PSEND", 0, Q_LINE), cop("PUMP", 3), cop("STOP"))

    s["stats_while_churning"] = prog(
        cop("LISTEN_UP"), cop("START"), cop("PUMP", 3), cop("ACCEPT", 0),
        cop("STATS"), cop("PABORT", 0), cop("STATS"), cop("PUMP", 3),
        cop("STATS"), cop("STOP"))

    # The tick timer: bit 7 of the second byte of the input.
    tick_listen = bytes([_CLI["LISTEN_UP"], 0x80, 0, 0])
    s["tick_across_restarts"] = prog(
        tick_listen, cop("START"), cop("STOP"), cop("START"),
        cop("PUMP", 3), cop("ACCEPT", 0), cop("STOP"))

    return s


# ──────────────────────────── proxy op programs ──────────────────────────────
#
# fuzz_proxy_ops is the third operation-sequence target and the only one with
# peers on both sides: harness clients dialling the proxy's listener and harness
# listeners the proxy dials as its backends.  Four bytes per operation, run
# against a real proxy_instance on a real io_uring loop, with three invariants
# checked after every step on top of the four the other two share — no client
# closed without an answer, no backend socket pooled off a message boundary, no
# response delivered to a client that did not ask for it.
#
# So these seeds are programs, and each one is here because it is an *ordering*
# a defect in this file needed:
#
#   * a response the backend never finished, and a client that aborts on top of
#     it                              (the socket pooled mid-answer, 443c5fc)
#   * a socket answered, pooled, and then closed by the backend before the next
#     request borrows it                                          (7dc9ec8)
#   * a backend that accepts and never answers, and one whose handshake never
#     completes, both given up on by the deadline sweep            (17ad1f1)
#   * a group whose membership changes with a request in flight, and a group
#     entry standing beside a plain backend                (abdb2b4, 17ad1f1)
#   * a request pipelined behind one that is still being answered     (d6e548b)
#   * a filter that answers and a filter that forwards                (318be51)
#
# The three leading bytes of an input are read as configuration *as well as* as
# the first step, exactly as in the server and client programs: bits 0-2 of byte
# 0 pick the backend shape, bit 3 TCP mode, bit 4 the Lua filter chain; byte 1
# is the group's membership mask and byte 2 the proxy-hook mode.  px_head()
# below picks the remaining bits so that the operation those bytes also spell is
# a harmless one.
#
# The tables MUST stay in step with the enums in fuzz_proxy_ops.cpp; the target
# reduces every byte modulo its table, so a mismatch does not corrupt anything,
# it just makes these seeds mean something other than what they say.

_PX_OPS = [
    "START", "STOP", "DESTROY",
    "PUMP",
    "CONNECT", "REQUEST", "RECV", "FIN", "ABORT", "CLOSE_CLIENT",
    "BE_LISTEN", "BE_ACCEPT", "BE_RECV", "BE_RESPOND", "BE_FIN", "BE_ABORT",
    "BE_SERVE",
    "MEMBERSHIP",
    "CONFIG",
    "DEADLINE",
    "AGE",
    "STATS",
]
_PX = {n: i for i, n in enumerate(_PX_OPS)}
_PX_N = len(_PX_OPS)

# What a client sends.
(Q_WHOLE, Q_HALF, Q_PIPELINED, Q_CONN_CLOSE, Q_BODY, Q_BODY_SPLIT, Q_DENY,
 Q_NO_PREFIX, Q_SMUGGLE, Q_BARE_LF, Q_HUGE_HEADER, Q_EXPECT_100, Q_RAW) = range(13)

# What a backend answers.  Which of these leave the stream at a message
# boundary and which do not is the fact invariant B is stated over.
(A_OK, A_HEAD_ONLY, A_HEAD_SPLIT, A_CHUNKED, A_CHUNKED_OPEN, A_204, A_304,
 A_CONN_CLOSE, A_NO_LENGTH, A_100_OK, A_1XX_ONLY, A_BARE_LF, A_CL_TE,
 A_GARBAGE, A_OK_TAIL, A_TWO, A_UNSOLICITED) = range(17)

# OP_CONFIG knobs: `a % 8`.
(K_STRATEGY, K_RETRY, K_CIRCUIT, K_BACKEND_TIMEOUT, K_MAXCONN, K_IDLE,
 K_HOOKS, K_HEALTH) = range(8)

# Backend shapes, chosen by bits 0-2 of the first byte.
(SH_ONE, SH_TWO, SH_GROUP, SH_ONE_AND_GROUP, SH_DEAD_AND_ONE, SH_THREE) = range(6)

# OP_BE_LISTEN modes.
(L_DOWN, L_UP, L_STALLED) = range(3)


def xop(name, a=0, b=0, c=0):
    return bytes([_PX[name], a & 0xFF, b & 0xFF, c & 0xFF])


def px_head(shape=0, tcp=False, lua=False, group=0, hook=0,
            tls_front=False, tls_back=False):
    """The first four bytes: configuration, and one harmless operation.

    Bits 0-4 of byte 0 are the configuration and are not free; bits 5-7 only
    move which operation `byte % len(ops)` lands on, so they are chosen to land
    on something that does nothing before the runtime is started.  DESTROY is
    the one to avoid — it would rebuild the instance from its own argument bytes
    and throw the configuration away.

    The two TLS bits are in byte 1 for exactly that reason: byte 0 has no free
    bits left, and byte 1 is the chosen operation's first argument, where a
    couple of high bits change nothing."""
    base = (shape & 0x07) | (0x08 if tcp else 0) | (0x10 if lua else 0)
    arg1 = (group & 0x07) | (0x08 if tls_front else 0) | (0x10 if tls_back else 0)
    for want in (_PX["PUMP"], _PX["STATS"], _PX["AGE"], _PX["START"]):
        for k in range(8):
            if (base + 32 * k) % _PX_N == want:
                return bytes([base + 32 * k, arg1, hook & 0xFF, 0])
    for k in range(8):
        if (base + 32 * k) % _PX_N != _PX["DESTROY"]:
            return bytes([base + 32 * k, arg1, hook & 0xFF, 0])
    raise AssertionError("no head byte encodes this configuration")


def proxy_seeds():
    s = {}

    # ── the plain shapes, so the mutator has somewhere to start ──
    s["exchange"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3),
        xop("RECV", 0), xop("STOP"))

    s["keepalive_two_requests"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3), xop("BE_SERVE", 0, A_OK),
        xop("PUMP", 3), xop("RECV", 0),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3), xop("BE_SERVE", 0, A_OK),
        xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["pipelined"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_PIPELINED), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    # ── the pool, and the message boundary it is supposed to sit on ──

    # The backend promises a body and stops; the client aborts on top of it.
    # Every teardown path then reaches the pool gate with half an answer on the
    # socket, which is what 443c5fc's tenth case looked like.
    s["abort_mid_response"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_ACCEPT", 0), xop("BE_RECV", 0),
        xop("BE_RESPOND", 0, A_HEAD_ONLY), xop("PUMP", 3),
        xop("ABORT", 0), xop("PUMP", 3),
        xop("CONNECT", 1), xop("REQUEST", 1, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 1), xop("STOP"))

    # A complete answer with the head of another behind it, in one read.  The
    # response is framed and finished; the *socket* is not where the next
    # request can start from.
    s["response_with_a_tail"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK_TAIL), xop("PUMP", 3), xop("RECV", 0),
        xop("CONNECT", 1), xop("REQUEST", 1, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3),
        xop("RECV", 1), xop("RECV", 0), xop("STOP"))

    s["two_answers_to_one_request"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_TWO), xop("PUMP", 3), xop("RECV", 0),
        xop("CONNECT", 1), xop("REQUEST", 1, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 1), xop("STOP"))

    # The pooled socket speaks after the exchange is over, and the next request
    # borrows it.  This is invariant C in five operations.
    s["pooled_socket_speaks_unbidden"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("BE_RESPOND", 0, A_UNSOLICITED), xop("PUMP", 3),
        xop("CONNECT", 1), xop("REQUEST", 1, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3),
        xop("RECV", 1), xop("RECV", 0), xop("STOP"))

    s["chunked_never_terminated"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_CHUNKED_OPEN), xop("PUMP", 3), xop("RECV", 0),
        xop("ABORT", 0), xop("PUMP", 3),
        xop("CONNECT", 1), xop("REQUEST", 1, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 1), xop("STOP"))

    s["framing_two_recipients_could_differ_on"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_BARE_LF), xop("PUMP", 3), xop("RECV", 0),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_CL_TE), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    # ── a pooled connection the backend had already closed (7dc9ec8) ──
    s["pooled_socket_closed_by_backend"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("BE_ABORT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["pooled_socket_half_closed"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("BE_FIN", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["pool_aged_out"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("AGE"), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    # ── the deadline sweep (17ad1f1) ──

    # A backlog nothing is accepted from: the handshake never completes, which
    # is the case the sweep has to withdraw by hand rather than hand to
    # try_retry.
    s["stalled_backend_504"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("BE_LISTEN", 0, L_STALLED), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("DEADLINE"), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["accepts_and_never_answers"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_ACCEPT", 0), xop("BE_RECV", 0), xop("PUMP", 3),
        xop("DEADLINE"), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["half_request_408"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_HALF), xop("PUMP", 3),
        xop("DEADLINE"), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["deadline_then_retry"] = prog(
        px_head(SH_TWO),
        xop("CONFIG", K_RETRY, 2), xop("START"),
        xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_ACCEPT", 0), xop("BE_RECV", 0), xop("PUMP", 3),
        xop("DEADLINE"), xop("PUMP", 3),
        xop("BE_SERVE", 1, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["client_aborts_during_the_connect"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("BE_LISTEN", 0, L_STALLED), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("ABORT", 0), xop("PUMP", 3),
        xop("DEADLINE"), xop("PUMP", 3), xop("STOP"))

    # ── groups (abdb2b4, 17ad1f1) ──
    s["group_exchange"] = prog(
        px_head(SH_GROUP, group=0x07),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("BE_SERVE", 1, A_OK), xop("BE_SERVE", 2, A_OK),
        xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    # The gateway that opened a fresh connection per request until the pool key
    # could express a group member.
    s["group_keepalive_pool"] = prog(
        px_head(SH_GROUP, group=0x03),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("BE_SERVE", 1, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("BE_SERVE", 1, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("STOP"))

    s["membership_changes_in_flight"] = prog(
        px_head(SH_GROUP, group=0x07),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("BE_SERVE", 1, A_OK), xop("BE_SERVE", 2, A_OK),
        xop("MEMBERSHIP", 0x01), xop("PUMP", 3), xop("RECV", 0),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("MEMBERSHIP", 0x04), xop("PUMP", 3), xop("STOP"))

    # A group entry beside a plain backend, with two of the three members
    # refusing: this is the shape where a member's failure used to be charged to
    # whatever occupied the group's index.
    s["group_beside_a_plain_backend"] = prog(
        px_head(SH_ONE_AND_GROUP, group=0x06),
        xop("CONFIG", K_CIRCUIT, 1), xop("START"),
        xop("BE_LISTEN", 1, L_DOWN), xop("BE_LISTEN", 2, L_DOWN),
        xop("CONNECT", 0), xop("PUMP", 3), xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("RECV", 0),
        xop("CONNECT", 1), xop("REQUEST", 1, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 1),
        xop("AGE"), xop("STOP"))

    s["every_member_gone"] = prog(
        px_head(SH_GROUP, group=0x07),
        xop("START"), xop("MEMBERSHIP", 0x00), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    # ── refusals, retries and the breaker ──
    s["backend_refuses_502"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("BE_LISTEN", 0, L_DOWN),
        xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["breaker_opens_then_half_opens"] = prog(
        px_head(SH_ONE),
        xop("CONFIG", K_CIRCUIT, 1), xop("START"), xop("BE_LISTEN", 0, L_DOWN),
        xop("CONNECT", 0), xop("PUMP", 3), xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("RECV", 0),
        xop("CONNECT", 1), xop("REQUEST", 1, Q_WHOLE), xop("PUMP", 3), xop("RECV", 1),
        xop("BE_LISTEN", 0, L_UP), xop("AGE"),
        xop("CONNECT", 2), xop("REQUEST", 2, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 2), xop("STOP"))

    s["dead_port_then_healthy"] = prog(
        px_head(SH_DEAD_AND_ONE),
        xop("CONFIG", K_RETRY, 1), xop("START"),
        xop("CONNECT", 0), xop("PUMP", 3), xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 1, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    # ── the filter chain (318be51) ──
    s["filter_answers_403"] = prog(
        px_head(SH_ONE, lua=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_DENY), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["filter_forwards_with_a_header"] = prog(
        px_head(SH_ONE, lua=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["filter_answers_then_the_next_request"] = prog(
        px_head(SH_ONE, lua=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_DENY), xop("PUMP", 3), xop("RECV", 0),
        xop("CONNECT", 1), xop("REQUEST", 1, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 1), xop("STOP"))

    # ── what the request path refuses ──
    s["smuggling_400"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_SMUGGLE), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["bare_lf_400"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_BARE_LF), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["header_too_large_431"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_HUGE_HEADER), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["wrong_prefix_404"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_NO_PREFIX), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    # Only the body a request declared may follow it; what is left is the next
    # request and has to go through the framing checks (d6e548b).
    s["body_then_pipelined_request"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_BODY_SPLIT), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["whole_body"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_BODY), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["expect_100_continue"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_EXPECT_100), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_100_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["interim_blocks_only"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_1XX_ONLY), xop("PUMP", 3), xop("RECV", 0),
        xop("DEADLINE"), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["backend_answers_garbage"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_GARBAGE), xop("PUMP", 3), xop("RECV", 0),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["backend_says_connection_close"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_CONN_CLOSE), xop("PUMP", 3), xop("RECV", 0),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["no_content_204"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_204), xop("PUMP", 3), xop("RECV", 0),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_304), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["client_says_connection_close"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_CONN_CLOSE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    # ── the orderings ──

    # A client that has said everything it has to say and is waiting to read.
    s["client_fin_after_a_whole_request"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("FIN", 0), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    # The same ordering with the one byte that changes the ending: the request
    # says `Connection: close`, so the keep-alive detach is refused for it.
    #
    # handle_client_read HOLDS a client that half-closes while its answer is
    # still owed, rather than throwing the answer away, and that hold has to be
    # ended by whatever delivers the answer.  Only the detach above ever did,
    # through reset_client_for_next_request -- and the detach is refused for a
    # `Connection: close` on either leg and for a spliced response, so those
    # three had no ending at all and the pair was held until the runtime
    # stopped.  925c116.
    #
    # The FIN has to fall between the backend reading the request and answering
    # it, which is why this accepts and reads by hand instead of using BE_SERVE:
    # the hold is only taken if the answer is genuinely still outstanding when
    # the client shuts its write side.
    s["half_close_before_answer"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_CONN_CLOSE), xop("PUMP", 3),
        xop("BE_ACCEPT", 0), xop("BE_RECV", 0),
        xop("FIN", 0), xop("PUMP", 3),
        xop("BE_RESPOND", 0, A_OK), xop("PUMP", 3), xop("STOP"))

    s["stop_start_with_a_request_in_flight"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 1),
        xop("STOP"), xop("START"), xop("PUMP", 3),
        xop("CONNECT", 1), xop("REQUEST", 1, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 1), xop("STOP"))

    s["restart_with_a_populated_pool"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3), xop("BE_SERVE", 0, A_OK),
        xop("PUMP", 3), xop("RECV", 0),
        xop("STOP"), xop("START"), xop("PUMP", 3), xop("STOP"))

    s["restart_without_draining"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("STOP"), xop("START"), xop("STOP"), xop("START"),
        xop("PUMP", 3), xop("STOP"))

    s["destroyed_mid_exchange"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 1),
        xop("DESTROY", SH_TWO), xop("START"), xop("PUMP", 3),
        xop("CONNECT", 0), xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["four_clients_at_once"] = prog(
        px_head(SH_ONE),
        xop("START"),
        xop("CONNECT", 0), xop("CONNECT", 1), xop("CONNECT", 2), xop("CONNECT", 3),
        xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("REQUEST", 1, Q_WHOLE),
        xop("REQUEST", 2, Q_WHOLE), xop("REQUEST", 3, Q_WHOLE),
        xop("PUMP", 3), xop("BE_SERVE", 0, A_OK), xop("PUMP", 3),
        xop("RECV", 0), xop("RECV", 1), xop("RECV", 2), xop("RECV", 3),
        xop("ABORT", 1), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("STOP"))

    s["three_backends_round_robin"] = prog(
        px_head(SH_THREE),
        xop("START"),
        xop("CONNECT", 0), xop("CONNECT", 1), xop("CONNECT", 2), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("REQUEST", 1, Q_WHOLE), xop("REQUEST", 2, Q_WHOLE),
        xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("BE_SERVE", 1, A_OK), xop("BE_SERVE", 2, A_OK),
        xop("PUMP", 3), xop("RECV", 0), xop("RECV", 1), xop("RECV", 2), xop("STOP"))

    s["max_connections"] = prog(
        px_head(SH_ONE),
        xop("CONFIG", K_MAXCONN, 1), xop("START"),
        xop("CONNECT", 0), xop("CONNECT", 1), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("REQUEST", 1, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3),
        xop("RECV", 0), xop("RECV", 1), xop("STOP"))

    s["lua_close_client"] = prog(
        px_head(SH_ONE),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("CLOSE_CLIENT", 0), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["hook_drops_the_request"] = prog(
        px_head(SH_ONE, hook=3),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["hook_rewrites"] = prog(
        px_head(SH_ONE, hook=2),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    # TCP mode connects at accept and forwards bytes, so the pumps have to be
    # blocking ones: there is no request to wait for, only a handshake.
    s["tcp_mode"] = prog(
        px_head(SH_ONE, tcp=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_RAW), xop("PUMP", 3), xop("PUMP", 3),
        xop("BE_ACCEPT", 0), xop("PUMP", 3), xop("BE_RECV", 0), xop("PUMP", 3),
        xop("BE_RESPOND", 0, A_OK),
        xop("PUMP", 3, 1), xop("PUMP", 3, 1), xop("RECV", 0),
        xop("ABORT", 0), xop("PUMP", 3), xop("STOP"))

    s["tcp_mode_backend_down"] = prog(
        px_head(SH_ONE, tcp=True),
        xop("START"), xop("BE_LISTEN", 0, L_DOWN), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_RAW), xop("PUMP", 3, 1), xop("RECV", 0), xop("STOP"))

    s["stats_and_health"] = prog(
        px_head(SH_TWO),
        xop("CONFIG", K_HEALTH, 1), xop("START"), xop("STATS"),
        xop("CONNECT", 0), xop("PUMP", 3), xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("BE_SERVE", 1, A_OK),
        xop("PUMP", 3), xop("RECV", 0), xop("STATS"), xop("STOP"))

    # ── TLS, on each leg independently (db237a9) ──
    #
    # The harness speaks OpenSSL directly at both ends; the certificate is
    # generated once into /dev/shm and is both what the proxy serves and what it
    # trusts.  A TLS backend connection is never pooled — see
    # backend_pool_eligible, which refuses one on purpose because the pool key is
    # an address and a session is not — so these seeds are about the handshake
    # and the record layer rather than about the pool.
    s["tls_on_the_listener"] = prog(
        px_head(SH_ONE, tls_front=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["tls_on_the_backend_leg"] = prog(
        px_head(SH_ONE, tls_back=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["tls_on_both_legs"] = prog(
        px_head(SH_ONE, tls_front=True, tls_back=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    # Two requests over a TLS backend leg.  The second finds the first one's
    # socket in the pool and does not handshake again — the session is pooled
    # with the descriptor, and the endpoint it is filed under is the same one
    # the certificate was verified against.
    s["tls_backend_is_pooled"] = prog(
        px_head(SH_ONE, tls_back=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    # Invariant C over the pooled TLS path, and the reason the probe in
    # acquire_pooled_backend has to decrypt rather than peek.  The backend
    # volunteers an answer on the socket after the exchange on it is over; the
    # next client borrows that socket.  What is waiting is a record, and a
    # record that is application data is indistinguishable from a session
    # ticket until it has been decrypted — so a probe that only asks the kernel
    # whether bytes are present either throws every pooled connection away or
    # hands this one to client 1.  Fires when the probe is removed.
    s["pooled_tls_socket_speaks_unbidden"] = prog(
        px_head(SH_ONE, tls_back=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("BE_RESPOND", 0, A_UNSOLICITED), xop("PUMP", 3),
        xop("CONNECT", 1), xop("REQUEST", 1, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3),
        xop("RECV", 1), xop("RECV", 0), xop("STOP"))

    # A pooled TLS socket that nobody comes back for in time.  The stale sweep
    # and the stale branch of the probe both have to give up the session as
    # well as the descriptor, and this is the path that says so — under ASan a
    # session left behind here is a leak, and one freed twice is worse.
    s["pooled_tls_socket_aged_out"] = prog(
        px_head(SH_ONE, tls_back=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("AGE", 90), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    # A pooled TLS socket to one member of a group, and a request routed to a
    # different member.  The endpoint is the whole of the identity check, so
    # this is where crossing it would show.
    s["tls_group_pool_two_members"] = prog(
        px_head(SH_GROUP, group=0x03, tls_back=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("BE_SERVE", 1, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("BE_SERVE", 1, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("BE_SERVE", 1, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("STOP"))

    s["tls_backend_handshake_never_finishes"] = prog(
        px_head(SH_ONE, tls_back=True),
        xop("START"), xop("BE_LISTEN", 0, L_STALLED), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("DEADLINE"), xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    s["tls_client_aborts_after_its_request"] = prog(
        px_head(SH_ONE, tls_front=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("ABORT", 0), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("STOP"))

    s["tls_group_over_both_legs"] = prog(
        px_head(SH_GROUP, group=0x03, tls_front=True, tls_back=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("BE_SERVE", 1, A_OK),
        xop("PUMP", 3), xop("RECV", 0),
        xop("MEMBERSHIP", 0x02), xop("PUMP", 3), xop("STOP"))

    s["tls_restart_reloads_the_certificate"] = prog(
        px_head(SH_ONE, tls_front=True),
        xop("START"), xop("CONNECT", 0), xop("PUMP", 3),
        xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 0),
        xop("STOP"), xop("START"), xop("PUMP", 3),
        xop("CONNECT", 1), xop("REQUEST", 1, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("PUMP", 3), xop("RECV", 1), xop("STOP"))

    s["strategies"] = prog(
        px_head(SH_THREE),
        xop("CONFIG", K_STRATEGY, 1), xop("START"),
        xop("CONNECT", 0), xop("PUMP", 3), xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("BE_SERVE", 1, A_OK), xop("BE_SERVE", 2, A_OK),
        xop("PUMP", 3), xop("RECV", 0),
        xop("CONFIG", K_STRATEGY, 2), xop("REQUEST", 0, Q_WHOLE), xop("PUMP", 3),
        xop("BE_SERVE", 0, A_OK), xop("BE_SERVE", 1, A_OK), xop("BE_SERVE", 2, A_OK),
        xop("PUMP", 3), xop("RECV", 0), xop("STOP"))

    return s

# ───────────────────────── event_loop completion programs ────────────────────
#
# fuzz_event_loop does not take a protocol message either.  It reads its input
# as a sequence of completions — six bytes per step: what to do, which owner or
# request, which descriptor, what result, which CQE flags, and one auxiliary
# byte — and feeds them to event_loop::dispatch_cqe(), checking the loop's own
# accounting after every one.  So these seeds are orders of arrival, and each
# one is here because it is the order a historical defect needed:
#
#   * a completion for an owner that deregistered after submitting it
#   * the same, carrying a provided buffer, which the loop has to return itself
#   * a multishot that reports with IORING_CQE_F_MORE and then without it
#   * close_fd() with a read still outstanding, then the read, then the cancel
#     acknowledgement it was waiting for
#   * a timeout withdrawn with IORING_OP_TIMEOUT_REMOVE: two completions, one
#     of which is counted and one of which is not
#   * a fixed-file index released while a submission still names it
#   * a handler that re-arms, closes its own descriptor, or deregisters itself
#     from inside its own on_cqe
#   * a splice, which names two descriptors and used to release only one
#
# The tables below MUST stay in step with the ones in fuzz_event_loop.cpp; the
# target reduces every byte modulo its own table, so a mismatch does not corrupt
# anything, it just makes these seeds mean something other than what they say.

_EL_OPS = [
    "ARM", "ARM_B",
    "CQE", "CQE_B", "CQE_C",
    "CQE_CANCEL", "CQE_NULL", "CQE_SIGNAL",
    "REGISTER", "DEREGISTER",
    "CLOSE_FD", "CANCEL_FD",
    "TIMEOUT_REMOVE", "POLL_REMOVE",
    "ALLOC_FIXED", "FREE_FIXED",
    "RETURN_CQE_BUF", "REUSE_FD", "QUERY",
]
_EL_OP = {name: i for i, name in enumerate(_EL_OPS)}

# submit_* helper selector, in the order of arm_kind in fuzz_event_loop.cpp.
_EL_KINDS = [
    "ACCEPT", "MSHOT_ACCEPT", "MSHOT_ACCEPT_DIRECT",
    "READ", "WRITE", "WRITEV", "RECVMSG", "SENDMSG",
    "TIMEOUT",
    "READ_PROVIDED", "RECV_MULTISHOT",
    "READ_FIXED", "WRITE_FIXED", "MSHOT_FIXED", "PROVIDED_FIXED", "SENDZC_FIXED",
    "SENDZC", "SPLICE", "FILE_READ", "CONNECT", "POLL",
    "READ_FIXED_BUF", "WRITE_FIXED_BUF",
]
_EL_KIND = {name: i for i, name in enumerate(_EL_KINDS)}

# Result selector, in the order of RES_TABLE.
_EL_RES = ["OK", "R1", "R15", "R64", "R4096", "R65535",
           "EAGAIN", "ECANCELED", "ENOBUFS", "ECONNRESET", "EPIPE", "EBADF",
           "EINVAL", "ENOENT", "EINTR", "EMFILE", "ETIME", "EFAULT", "MINUS1", "INTMIN"]
_EL_R = {name: i for i, name in enumerate(_EL_RES)}

# CQE flag bits, as the target decodes them.
EL_MORE, EL_BUF, EL_NONEMPTY, EL_NOTIF = 1, 2, 4, 8

# What the handler does from inside its own on_cqe, in the order of
# handler_action.  NOWNERS is 5, NFDS 6, NFIXED 5, NREQS 12, 8 buffers a group.
_EL_ACTIONS = ["NONE", "REARM", "CLOSE_FD", "DEREGISTER", "QUERY"]
_EL_A = {name: i for i, name in enumerate(_EL_ACTIONS)}
_EL_NACTIONS = len(_EL_ACTIONS)


def el_aux(action="NONE", bid=0):
    """One byte carrying both the handler action (mod 5) and a buffer id (mod 8)."""
    want_a = _EL_A[action]
    for v in range(256):
        if v % _EL_NACTIONS == want_a and v % 8 == (bid % 8):
            return v
    raise ValueError("no aux byte for %s/%d" % (action, bid))


def el_owner(owner):
    """The byte that selects an owner; None means a submission with no owner."""
    return 0 if owner is None else (owner % 5) + 1


def el_step(op, a=0, b=0, c=0, d=0, e=0):
    return bytes([_EL_OP[op], a & 0xFF, b & 0xFF, c & 0xFF, d & 0xFF, e & 0xFF])


def el_arm(req, kind, owner=0, fd=0):
    # `c` picks the owner and doubles as the fixed-slot index; `d` picks the
    # descriptor and doubles as the buffer group.  Same coupling the target has.
    return el_step("ARM", a=req, b=_EL_KIND[kind], c=el_owner(owner), d=fd)


def el_cqe(req, res="OK", flags=0, action="NONE", bid=0):
    return el_step("CQE", a=req, c=_EL_R[res], d=flags, e=el_aux(action, bid))


def eventloop_seeds():
    s = {}

    # ── the plain shapes, so the mutator has somewhere to start ──
    s["read_complete"] = el_arm(0, "READ", owner=0, fd=0) + el_cqe(0, "R64")
    s["read_eof"] = el_arm(0, "READ", owner=0, fd=0) + el_cqe(0, "OK")
    s["short_read"] = el_arm(0, "READ", owner=0, fd=0) + el_cqe(0, "R1")
    s["write_epipe"] = el_arm(1, "WRITE", owner=1, fd=1) + el_cqe(1, "EPIPE")

    # ── a completion for an owner that retired after submitting it ──
    s["stale_owner"] = (
        el_arm(0, "READ", owner=0, fd=0)
        + el_step("DEREGISTER", a=0)
        + el_cqe(0, "R64")
        + el_step("QUERY"))

    # The same, one slot recycled underneath it: the retired owner's slot goes
    # to a different handler before the completion lands.
    s["stale_owner_slot_recycled"] = (
        el_arm(0, "READ", owner=0, fd=0)
        + el_step("DEREGISTER", a=0)
        + el_step("REGISTER", a=1)
        + el_step("REGISTER", a=2)
        + el_cqe(0, "R64")
        + el_step("QUERY"))

    # ── the provided-buffer leak: a discarded completion carrying a buffer ──
    s["stale_owner_with_buffer"] = (
        el_arm(0, "READ_PROVIDED", owner=0, fd=0)
        + el_step("DEREGISTER", a=0)
        + el_cqe(0, "R64", flags=EL_BUF, bid=3))
    s["multishot_buffer_stream"] = (
        el_arm(0, "RECV_MULTISHOT", owner=0, fd=1)
        + el_cqe(0, "R64", flags=EL_MORE | EL_BUF, bid=1)
        + el_cqe(0, "R64", flags=EL_MORE | EL_BUF, bid=2)
        + el_step("DEREGISTER", a=0)
        + el_cqe(0, "ENOBUFS", flags=EL_BUF, bid=3))
    s["return_cqe_buf"] = (
        el_arm(0, "READ_PROVIDED", owner=0, fd=0)
        + el_step("RETURN_CQE_BUF", a=0, e=5)
        + el_cqe(0, "R64"))

    # ── multishot that stops without saying so ──
    s["multishot_more_then_final"] = (
        el_arm(2, "RECV_MULTISHOT", owner=1, fd=2)
        + el_cqe(2, "R64", flags=EL_MORE)
        + el_cqe(2, "R64", flags=EL_MORE)
        + el_cqe(2, "ECANCELED"))
    s["multishot_accept_stops"] = (
        el_arm(3, "MSHOT_ACCEPT", owner=0, fd=3)
        + el_cqe(3, "R4096", flags=EL_MORE)
        + el_cqe(3, "EINVAL"))

    # ── close_fd with something still armed, and the cancel it submits ──
    s["close_with_read_armed"] = (
        el_arm(0, "READ", owner=0, fd=0)
        + el_step("CLOSE_FD", a=0)
        + el_cqe(0, "ECANCELED")
        + el_step("CQE_CANCEL", a=0))
    s["close_from_handler"] = (
        el_arm(0, "READ", owner=0, fd=0)
        + el_cqe(0, "OK", action="CLOSE_FD"))
    s["close_two_readers"] = (
        el_arm(0, "READ", owner=0, fd=0)
        + el_arm(1, "WRITE", owner=0, fd=0)
        + el_step("CLOSE_FD", a=0)
        + el_cqe(0, "ECANCELED")
        + el_cqe(1, "ECANCELED")
        + el_step("CQE_CANCEL", a=0))
    s["cancel_then_close"] = (
        el_arm(0, "READ", owner=0, fd=1)
        + el_step("CANCEL_FD", a=1)
        + el_step("CLOSE_FD", a=1)
        + el_cqe(0, "ECANCELED")
        + el_step("CQE_CANCEL", a=1)
        + el_step("CQE_CANCEL", a=1))

    # ── a splice names two descriptors; only one used to be released ──
    s["splice_two_targets"] = (
        el_arm(4, "SPLICE", owner=2, fd=1)
        + el_step("CLOSE_FD", a=1)
        + el_cqe(4, "R4096")
        + el_step("CQE_CANCEL", a=1))

    # ── timeouts and the two completions a withdrawal produces ──
    s["timeout_fires"] = el_arm(5, "TIMEOUT", owner=3) + el_cqe(5, "ETIME")
    s["timeout_removed"] = (
        el_arm(5, "TIMEOUT", owner=3)
        + el_step("TIMEOUT_REMOVE", a=5)
        + el_step("CQE_NULL")                    # the withdrawal's own answer
        + el_cqe(5, "ECANCELED"))                # the timeout's, which is counted
    s["poll_removed"] = (
        el_arm(6, "POLL", owner=3, fd=2)
        + el_step("POLL_REMOVE", a=6)
        + el_step("CQE_NULL")
        + el_cqe(6, "ECANCELED"))

    # ── fixed-file indices, released while a submission still names them ──
    s["fixed_free_while_armed"] = (
        el_step("ALLOC_FIXED", a=0)
        + el_arm(7, "READ_FIXED", owner=0, fd=0)
        + el_step("FREE_FIXED", a=0)
        + el_cqe(7, "ECANCELED"))
    s["fixed_multishot_buffer"] = (
        el_step("ALLOC_FIXED", a=0)
        + el_arm(7, "MSHOT_FIXED", owner=0, fd=1)
        + el_cqe(7, "R64", flags=EL_MORE | EL_BUF, bid=1)
        + el_step("DEREGISTER", a=0)
        + el_cqe(7, "OK", flags=EL_BUF, bid=2)
        + el_step("FREE_FIXED", a=0))

    # ── handlers acting from inside their own on_cqe ──
    s["handler_rearms"] = (
        el_arm(0, "READ", owner=0, fd=0)
        + el_cqe(0, "R64", action="REARM")
        + el_cqe(0, "OK"))
    s["handler_deregisters"] = (
        el_arm(0, "READ", owner=0, fd=0)
        + el_arm(1, "WRITE", owner=0, fd=1)
        + el_cqe(0, "OK", action="DEREGISTER")
        + el_cqe(1, "R64"))
    s["handler_queries"] = (
        el_arm(0, "READ", owner=0, fd=0)
        + el_arm(1, "READ", owner=0, fd=0)
        + el_cqe(0, "R64", action="QUERY")
        + el_cqe(1, "R64", action="QUERY"))

    # ── a descriptor number given away and taken back underneath a submission ──
    s["number_reissued"] = (
        el_arm(0, "READ", owner=0, fd=0)
        + el_step("REUSE_FD", a=0)
        + el_cqe(0, "EBADF"))

    # ── a submission nobody owns, and the stop eventfd ──
    s["no_owner"] = el_arm(0, "READ", owner=None, fd=0) + el_cqe(0, "R64")
    s["stop_signal"] = el_step("CQE_SIGNAL")

    # ── coverage floors ──
    s["all_arm_kinds"] = b"".join(
        el_arm(i % 12, k, owner=i % 5, fd=i % 6) + el_cqe(i % 12, "OK")
        for i, k in enumerate(_EL_KINDS))
    s["all_results"] = b"".join(
        el_arm(0, "READ", owner=0, fd=0) + el_cqe(0, r) for r in _EL_RES)
    s["all_ops"] = b"".join(el_step(name, a=1, b=3, c=1, d=1, e=1) for name in _EL_OPS)
    s["one_step"] = el_step("QUERY")

    return s


# ─────────────────────────────── Raft wire ───────────────────────────────────
# socketley/shared/cluster/raft_codec.cpp, re-stated here so a seed is an independent
# statement of the format rather than a copy of whatever the encoder does.

RAFT_TYPES = ["pre_vote", "pre_vote_resp", "vote", "vote_resp", "append", "append_resp",
              "heartbeat", "heartbeat_resp", "snapshot", "read_index", "read_index_resp",
              "timeout_now"]


def rw_bytes(b):
    return struct.pack("<I", len(b)) + b


def rw_ids(ids):
    return struct.pack("<I", len(ids)) + b"".join(struct.pack("<Q", i) for i in ids)


def raft_msg(kind, frm=1, to=2, term=3, index=0, log_term=0, commit=0, reject=False,
             hint_index=0, hint_term=0, context=0, entries=(), snap=None):
    out = struct.pack("<BBB", 1, 1, RAFT_TYPES.index(kind))
    out += struct.pack("<QQQQQQ", frm, to, term, index, log_term, commit)
    out += struct.pack("<B", 1 if reject else 0)
    out += struct.pack("<QQQ", hint_index, hint_term, context)
    out += struct.pack("<I", len(entries))
    for (eterm, eindex, etype, data) in entries:
        out += struct.pack("<QQB", eterm, eindex, etype) + rw_bytes(data)
    if snap is None:
        out += b"\x00"
    else:
        (sindex, sterm, voters, learners, data) = snap
        out += b"\x01" + struct.pack("<QQ", sindex, sterm) + rw_ids(voters) + rw_ids(learners) + rw_bytes(data)
    return out


def raft_hello(node, name, addr):
    return struct.pack("<BBQ", 1, 2, node) + rw_bytes(name) + rw_bytes(addr)


def raft_join(node, name, addr, voter=True):
    return struct.pack("<BBQ", 1, 3, node) + rw_bytes(name) + rw_bytes(addr) + struct.pack("<B", 1 if voter else 0)


def raft_lease(grant, nonce, index=0, reports=()):
    out = struct.pack("<BBQQ", 1, 6 if grant else 5, nonce, index) + struct.pack("<I", len(reports))
    for (name, incarnation, epoch, offset, primary) in reports:
        out += rw_bytes(name) + struct.pack("<QQQB", incarnation, epoch, offset, 1 if primary else 0)
    return out


def raft_command(data):
    return struct.pack("<BB", 1, 4) + rw_bytes(data)


def raft_refuse(why):
    return struct.pack("<BB", 1, 7) + rw_bytes(why)


# socketley/shared/cluster/cluster_state.cpp: 'C', op, then the fields of that op.
def rw_args(args):
    return struct.pack("<I", len(args)) + b"".join(rw_bytes(a) for a in args)


def cl_create(name, typ, args, replicas):
    return b"C\x01" + rw_bytes(name) + rw_bytes(typ) + rw_args(args) + struct.pack("<I", replicas)


def cl_remove(name):
    return b"C\x02" + rw_bytes(name)


def cl_scale(name, replicas):
    return b"C\x03" + rw_bytes(name) + struct.pack("<I", replicas)


def cl_assign(name, node, on=True):
    return (b"C\x04" if on else b"C\x05") + rw_bytes(name) + struct.pack("<Q", node)


def cl_promote(name, node, incarnation, epoch):
    return b"C\x06" + rw_bytes(name) + struct.pack("<QQQ", node, incarnation, epoch)


# 'S', version 2, then per runtime: name, type, args, replicas, the nodes holding it, and the primary as node, incarnation, epoch.
def cl_state(specs):
    out = b"S\x02" + struct.pack("<I", len(specs))
    for spec in specs:
        (name, typ, args, replicas, owners) = spec[:5]
        lead = spec[5] if len(spec) > 5 else (0, 0, 0)
        out += rw_bytes(name) + rw_bytes(typ) + rw_args(args) + struct.pack("<I", replicas) + rw_ids(owners)
        out += struct.pack("<QQQ", *lead)
    return out


def ipc(payload):
    return b"\x00" + struct.pack("<I", len(payload)) + payload


def raftmsg_seeds():
    s = {}
    config = struct.pack("<QQQ", 1, 2, 3) + struct.pack("<QQ", 0, 4)
    msgs = {
        "prevote": raft_msg("pre_vote", term=5, index=10, log_term=4),
        "vote_transfer": raft_msg("vote", term=5, index=10, log_term=4, context=1),
        "vote_resp_reject": raft_msg("vote_resp", reject=True),
        "append_empty": raft_msg("append", index=7, log_term=2, commit=6, context=9),
        "append_three": raft_msg("append", index=7, log_term=2, commit=6, entries=[
            (3, 8, 1, b""), (3, 9, 0, b"payload"), (3, 10, 2, config)]),
        "append_resp_hint": raft_msg("append_resp", reject=True, index=9, hint_index=5, hint_term=2),
        "heartbeat": raft_msg("heartbeat", commit=12, context=4),
        "snapshot": raft_msg("snapshot", snap=(40, 3, [1, 2, 3], [4], b"book")),
        "read_index": raft_msg("read_index", context=77),
        "read_index_resp": raft_msg("read_index_resp", index=40, context=77),
        "timeout_now": raft_msg("timeout_now"),
        "hello": raft_hello(0x1122334455667788, b"node-a", b"127.0.0.1:19999"),
        "join_voter": raft_join(0x99, b"node-d", b"127.0.0.1:19998"),
        "join_learner": raft_join(0x99, b"node-d", b"127.0.0.1:19998", voter=False),
    }
    for label, payload in msgs.items():
        s["one_" + label] = b"\x00" + payload
    # Refusals: each must be rejected, and none may crash.
    s["bad_version"] = b"\x00" + b"\x02" + msgs["heartbeat"][1:]
    s["trailing_byte"] = b"\x00" + msgs["heartbeat"] + b"\x00"
    s["torn_append"] = b"\x00" + msgs["append_three"][:-5]
    s["snapshot_on_append"] = b"\x00" + raft_msg("append", snap=(1, 1, [1], [], b""))
    s["entries_out_of_order"] = b"\x00" + raft_msg("append", index=7, entries=[(3, 9, 0, b"")])
    s["huge_entry_count"] = b"\x00" + msgs["heartbeat"][:-5] + struct.pack("<I", 0xFFFFFFFF) + b"\x00"
    # A cluster command handed to the leader by a follower, and the cluster state machine's own bytes (mode 0x80, bit 1 for a snapshot).
    cmds = {
        "create": cl_create(b"api", b"server", [b"-p", b"8080", b"--listen", b"unix:/tmp/{node} a.sock"], 2),
        "remove": cl_remove(b"api"),
        "scale": cl_scale(b"api", 3),
        "assign": cl_assign(b"api", 0x1122334455667788),
        "unassign": cl_assign(b"api", 5, on=False),
    }
    for label, c in cmds.items():
        s["cmd_frame_" + label] = b"\x00" + raft_command(c)
        s["cluster_" + label] = b"\x80" + c
    s["cmd_frame_empty"] = b"\x00" + raft_command(b"")
    s["lease_req"] = b"\x00" + raft_lease(False, 7)
    s["lease_grant"] = b"\x00" + raft_lease(True, 7, 4242)
    s["lease_torn"] = b"\x00" + raft_lease(True, 7, 4242)[:-3]
    reports = [(b"db", 0xAABBCCDD11223344, 3, 9000, True), (b"cache-2", 5, 0, 0, False)]
    s["lease_req_reports"] = b"\x00" + raft_lease(False, 7, 0, reports)
    s["lease_req_reports_torn"] = b"\x00" + raft_lease(False, 7, 0, reports)[:-4]
    s["lease_grant_with_reports"] = b"\x00" + raft_lease(True, 7, 4242, reports)
    s["lease_report_no_incarnation"] = b"\x00" + raft_lease(False, 7, 0, [(b"db", 0, 1, 1, False)])
    s["lease_too_many_reports"] = b"\x00" + raft_lease(False, 7, 0, [(b"r%d" % i, 1, 1, 1, False) for i in range(65)])
    s["refuse"] = b"\x00" + raft_refuse(b"--raft-name b is already node 1122334455667788 at 127.0.0.1:19001")
    s["refuse_empty"] = b"\x00" + raft_refuse(b"")
    s["cluster_cache_no_port"] = b"\x80" + cl_create(b"db", b"cache", [b"--maxmemory", b"1M"], 1)
    s["cluster_cache"] = b"\x80" + cl_create(b"db", b"cache", [b"-p", b"630{node}"], 3)
    s["cluster_cache_replicate"] = b"\x80" + cl_create(b"db", b"cache", [b"-p", b"6300", b"--replicate", b"1.2.3.4:5"], 3)
    s["cmd_frame_promote"] = b"\x00" + raft_command(cl_promote(b"db", 5, 0xAABBCCDD11223344, 2))
    s["cluster_promote"] = b"\x80" + cl_promote(b"db", 5, 0xAABBCCDD11223344, 2)
    s["cluster_promote_epoch_zero"] = b"\x80" + cl_promote(b"db", 5, 1, 0)
    s["cluster_promote_node_zero"] = b"\x80" + cl_promote(b"db", 0, 1, 1)
    s["cluster_test_flag"] = b"\x80" + cl_create(b"api", b"server", [b"--test"], 1)
    s["cluster_zero_replicas"] = b"\x80" + cl_create(b"api", b"server", [], 0)
    s["cluster_torn_create"] = b"\x80" + cmds["create"][:-2]
    s["cluster_state"] = b"\x82" + cl_state([(b"api", b"server", [b"-p", b"8080"], 2, [5, 9]), (b"web", b"proxy", [], 1, [])])
    s["cluster_state_cache"] = b"\x82" + cl_state([(b"db", b"cache", [b"-p", b"6300"], 3, [5, 9, 11], (9, 0xAABBCCDD11223344, 4))])
    s["cluster_state_cache_no_primary"] = b"\x82" + cl_state([(b"db", b"cache", [b"-p", b"6300"], 3, [5, 9], (0, 0, 4))])
    s["cluster_state_primary_not_owner"] = b"\x82" + cl_state([(b"db", b"cache", [b"-p", b"6300"], 3, [5, 9], (7, 1, 1))])
    s["cluster_state_primary_no_incarnation"] = b"\x82" + cl_state([(b"db", b"cache", [b"-p", b"6300"], 3, [5, 9], (5, 0, 1))])
    s["cluster_state_server_with_primary"] = b"\x82" + cl_state([(b"api", b"server", [], 2, [5, 9], (5, 1, 1))])
    s["cluster_state_empty"] = b"\x82" + cl_state([])
    s["cluster_state_node_zero"] = b"\x82" + cl_state([(b"api", b"server", [], 2, [0])])
    s["cluster_state_dup_owner"] = b"\x82" + cl_state([(b"api", b"server", [], 2, [7, 7])])
    s["cluster_state_bad_name"] = b"\x82" + cl_state([(b"a b", b"server", [], 1, [])])
    s["cluster_state_torn"] = b"\x82" + cl_state([(b"api", b"server", [], 2, [5, 9])])[:-3]
    # Streams, as the host's read path splits them.
    s["stream_hello_then_append"] = b"\x01" + ipc(msgs["hello"]) + ipc(msgs["append_three"])
    s["stream_torn_second"] = b"\x01" + ipc(msgs["hello"]) + ipc(msgs["heartbeat"])[:-3]
    s["stream_oversize_length"] = b"\x01" + b"\x00" + struct.pack("<I", 0x7FFFFFFF)
    return s


# ─────────────────────────────────── driver ──────────────────────────────────


# How many files a set may hold that this script did not generate.  These are
# the curated discoveries described above, plus headroom for a reduced crash
# case.  The numbers are deliberately specific: a set that has grown past its
# budget has had a fuzz run write into it, and that is the failure this catches.
# "lf-<sha1 prefix>" files are inputs picked from coverage-guided libFuzzer runs for the edges they add (69702a427,
# 2f62dc0f7, 4e710b888); a further pick raises its set's number in the same commit.
KEPT_BUDGET = {
    "resp": 32,          # 23 kept: coverage edges the 40 generated seeds miss
    "ws": 8,             # 0 kept
    "http": 40,          # 33 kept, 31 of them lf-
    "httpresp": 8,       # 0 kept
    "cache": 320,        # 313 kept, 66 of them lf-: cache_store has far more reachable state than
                         # 39 hand-written programs can lay out
    "eventloop": 24,     # 0 kept
    "server": 8,         # 1 kept
    "client": 8,         # 2 kept
    "proxy": 104,        # 95 kept, 84 of them lf-, the rest the answer-ordering cases reduced by hand
    "proxytunnel": 8,    # 0 kept
    "raftmsg": 8,        # 2 kept
    "s3sigv4": 40,       # 34 kept, 32 of them lf-
    "bucketpolicy": 56,  # 50 kept, 44 of them lf-
    "dns": 56,           # 49 kept, all lf-
    "dnsresolver": 8,    # 0 kept
    "mqtt": 68,          # 60 kept, all lf-
    "mail": 120,         # 110 kept, 90 of them lf-; the rest a seed each for the cases the generator writes none
                         # for (ARC, SRS, MTA-STS, mbox, POP3, ManageSieve, the DAV and JMAP readers, sorting)
    "tunnelmux": 44,     # 38 kept, 35 of them lf-
    "sshcert": 8,        # 0 kept
    "httpcodecs": 44,    # 37 kept, all lf-
    "mailsessions": 72,  # 64 kept, 60 of them lf-
    "h2session": 52,     # 44 kept, 43 of them lf-
    "h2client": 24,      # 0 kept
    "statejson": 68,     # 60 kept, all lf-
    "editmerge": 68,     # 62 kept, 60 of them lf-
    "wsreassembly": 84,  # 78 kept, all lf-
    "respdispatch": 68,  # 60 kept, all lf-
    "sievebudget": 76,   # 71 kept, 69 of them lf-
    "decoders": 24,      # 18 kept, all lf-
    "kafka": 8,          # 0 kept
    "streamcluster": 8,  # 0 kept
    "decompress": 8,     # 0 kept
    "protobufwire": 8,   # 0 kept
    "searchtokenizer": 8,   # 0 kept
    "searchfilter": 8,   # 0 kept
    "searchquery": 8,   # 0 kept
    "searchsegment": 8,   # 0 kept
}


# ─────────────────────────────── S3 SigV4 ────────────────────────────────────
#
# Seeds for fuzz_s3_sigv4, with signatures that verify under the target's fixed key and clock, so that mutations
# start from requests and streams that reach the verifying branches rather than the first parse error.  The signer
# here restates test/unit/gen_s3_sigv4_cases.py's reference for canonical inputs (no path or query needing re-encoding).

_S3_AK = "AKIDFUZZ"
_S3_SK = "fuzz-secret-key"
_S3_DATE = "20260929T120000Z"
_S3_EMPTY = hashlib.sha256(b"").hexdigest()


def _s3_hm(k, m):
    return hmac.new(k, m if isinstance(m, bytes) else m.encode(), hashlib.sha256).digest()


def _s3_key(secret, region="us-east-1", date=_S3_DATE):
    k = _s3_hm(("AWS4" + secret).encode(), date[:8])
    return _s3_hm(_s3_hm(_s3_hm(k, region), "s3"), "aws4_request")


def _s3_sign(method, path, query, headers, signed, payload, region="us-east-1", secret=_S3_SK, drop=None, date=_S3_DATE):
    items = sorted(p.partition("=")[0::2] for p in query.split("&") if p and p.partition("=")[0] != drop)
    cq = "&".join("%s=%s" % (n, v) for n, v in items)
    ch = ""
    for n in signed:
        ch += "%s:%s\n" % (n, ",".join(" ".join(v.split()) for k, v in headers if k.lower() == n))
    creq = "\n".join([method, path, cq, ch, ";".join(signed), payload])
    sts = "\n".join(["AWS4-HMAC-SHA256", date, "%s/%s/s3/aws4_request" % (date[:8], region),
                     hashlib.sha256(creq.encode()).hexdigest()])
    return _s3_hm(_s3_key(secret, region, date), sts).hex()


def _s3_request(flags, method, path, query, payload_fallback, headers):
    lines = [method, path, query, payload_fallback] + ["%s:%s" % h for h in headers]
    return bytes([flags]) + "\n".join(lines).encode()


def _s3_header_request(method, path, query, extra=(), payload=_S3_EMPTY, region="us-east-1", ak=_S3_AK,
                       secret=_S3_SK, date=_S3_DATE, flags=0, sig=None):
    hdrs = [("Host", "storage.local:9000"), ("x-amz-date", date), ("x-amz-content-sha256", payload)] + list(extra)
    signed = sorted(set(h[0].lower() for h in hdrs))
    sig = sig or _s3_sign(method, path, query, hdrs, signed, payload, region, secret, date=date)
    auth = "AWS4-HMAC-SHA256 Credential=%s/%s/%s/s3/aws4_request, SignedHeaders=%s, Signature=%s" % (
        ak, date[:8], region, ";".join(signed), sig)
    return _s3_request(flags, method, path, query, "", hdrs + [("Authorization", auth)])


def _s3_presigned(method, path, extra_query="", expires=3600, region="us-east-1", date=_S3_DATE):
    base = ("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=%s%%2F%s%%2F%s%%2Fs3%%2Faws4_request&X-Amz-Date=%s"
            "&X-Amz-Expires=%d&X-Amz-SignedHeaders=host" % (_S3_AK, date[:8], region, date, expires))
    q = base + ("&" + extra_query if extra_query else "")
    hdrs = [("Host", "storage.local:9000")]
    sig = _s3_sign(method, path, q, hdrs, ["host"], "UNSIGNED-PAYLOAD", region, drop="X-Amz-Signature", date=date)
    return _s3_request(0, method, path, q + "&X-Amz-Signature=" + sig, "", hdrs)


def _s3_chunk(prev, data, key):
    sts = "\n".join(["AWS4-HMAC-SHA256-PAYLOAD", _S3_DATE, "%s/us-east-1/s3/aws4_request" % _S3_DATE[:8], prev,
                     _S3_EMPTY, hashlib.sha256(data).hexdigest()])
    return _s3_hm(key, sts).hex()


def _s3_stream(kind, pieces, trailers=(), step=3, tamper=None):
    key = bytes(0x11 + i for i in range(32))
    prev = "0" * 64
    wire = b""
    for p in list(pieces) + [b""]:
        if kind == 2:
            wire += b"%x\r\n" % len(p) + p + (b"\r\n" if p else b"")
            continue
        prev = _s3_chunk(prev, p, key)
        wire += b"%x;chunk-signature=%s\r\n" % (len(p), prev.encode()) + p + (b"\r\n" if p else b"")
    text = "".join("%s:%s\n" % t for t in trailers)
    lines = "".join("%s:%s\r\n" % t for t in trailers).encode()
    if kind == 1:
        ts = _s3_hm(key, "\n".join(["AWS4-HMAC-SHA256-TRAILER", _S3_DATE, "%s/us-east-1/s3/aws4_request" % _S3_DATE[:8],
                                    prev, hashlib.sha256(text.encode()).hexdigest()])).hex()
        wire += lines + b"x-amz-trailer-signature:%s\r\n\r\n" % ts.encode()
    elif kind == 2:
        wire += lines + b"\r\n"
    else:
        wire += b"\r\n"
    if tamper:
        wire = tamper(wire)
    return bytes([1, kind, step]) + wire


def s3sigv4_seeds():
    crc = ("x-amz-checksum-crc32", "AAAAAA==")
    sha = ("x-amz-checksum-sha256", "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=")
    body = bytes(range(32, 127)) * 2
    return {
        "get": _s3_header_request("GET", "/bucket/key", ""),
        "get_query": _s3_header_request("GET", "/bucket", "list-type=2&prefix=a%20b&max-keys=10"),
        "put_hex_payload": _s3_header_request("PUT", "/bucket/key", "", payload=hashlib.sha256(b"hello").hexdigest(),
                                              extra=[("Content-MD5", "XUFAKrxLKna5cZ2REBfFkg==")]),
        "put_unsigned_payload": _s3_header_request("PUT", "/bucket/key", "", payload="UNSIGNED-PAYLOAD"),
        "put_streaming_signed": _s3_header_request(
            "PUT", "/bucket/key", "", payload="STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
            extra=[("Content-Encoding", "aws-chunked"), ("x-amz-decoded-content-length", "190")]),
        "put_streaming_trailer": _s3_header_request(
            "PUT", "/bucket/key", "", payload="STREAMING-UNSIGNED-PAYLOAD-TRAILER",
            extra=[("Content-Encoding", "aws-chunked"), ("x-amz-trailer", "x-amz-checksum-crc32"),
                   ("x-amz-decoded-content-length", "190")]),
        "pinned_region": _s3_header_request("GET", "/bucket/key", "", flags=2),
        "repeated_and_folded_header": _s3_header_request("GET", "/b/k", "", extra=[("x-amz-meta-a", "one   two"),
                                                                                    ("x-amz-meta-a", " three ")]),
        "presigned_get": _s3_presigned("GET", "/bucket/key"),
        "presigned_with_query": _s3_presigned("GET", "/bucket/key", "response-content-type=text%2Fplain"),
        "presigned_expiry_max": _s3_presigned("GET", "/bucket/key", expires=604800),
        "eu_region": _s3_header_request("GET", "/bucket/key", "", region="eu-west-1"),
        "bad_signature": _s3_header_request("GET", "/bucket/key", "", sig="0" * 64),
        "unknown_key": _s3_header_request("GET", "/bucket/key", "", ak="AKIDOTHER"),
        "skewed": _s3_header_request("GET", "/bucket/key", "", date="20260929T100000Z"),
        "expired": _s3_presigned("GET", "/bucket/key", expires=1, date="20260929T110000Z"),
        "no_auth": _s3_request(0, "GET", "/bucket/key", "", "", [("Host", "storage.local:9000")]),
        "foreign_scheme": _s3_request(0, "GET", "/", "", "", [("Host", "h"),
                                                              ("Authorization", "AWS AKIDFUZZ:frJIUN8DYpKDtOLCwo//yllqDzg=")]),
        "both_auth": _s3_request(0, "GET", "/", "X-Amz-Algorithm=AWS4-HMAC-SHA256", "",
                                 [("Host", "h"), ("Authorization", "AWS4-HMAC-SHA256 Credential=a/b/c/d/aws4_request")]),
        "empty": bytes([0]),
        "stream_signed_three": _s3_stream(0, [body[:70], body[70:140], body[140:]]),
        "stream_signed_empty": _s3_stream(0, []),
        "stream_signed_trailer": _s3_stream(1, [body], [crc]),
        "stream_signed_trailer_two": _s3_stream(1, [body[:50], body[50:]], [crc, sha]),
        "stream_unsigned_trailer": _s3_stream(2, [body[:100], body[100:]], [crc], step=1),
        "stream_unsigned_empty": _s3_stream(2, [], [crc]),
        "stream_bad_chunk_signature": _s3_stream(0, [body], tamper=lambda w: w.replace(b"chunk-signature=", b"chunk-signature=0", 1)),
        "stream_truncated": _s3_stream(0, [body[:70], body[70:]], tamper=lambda w: w[:len(w) // 2]),
        "stream_bad_crlf": _s3_stream(0, [body], tamper=lambda w: w.replace(b"\r\n", b"\n\r", 1)),
        "stream_wide_size": bytes([1, 0, 4]) + b"00000000000000000001;chunk-signature=" + b"0" * 64 + b"\r\n",
        "stream_extra_after_final": _s3_stream(2, [body], [crc], tamper=lambda w: w + b"GET / HTTP/1.1\r\n\r\n"),
    }


# ──────────────────────────── bucket policy ──────────────────────────────────
#
# Seeds for fuzz_bucket_policy, compiled for the bucket "pub": the accepted forms the integration test puts, one of
# each refusal, and the JSON edges (escapes, raw UTF-8, nesting, numbers, duplicated names) the reader decides on.


def _bp(*statements, version="2012-10-17", extra=None):
    doc = {"Version": version, "Statement": list(statements)}
    if extra:
        doc.update(extra)
    return json.dumps(doc).encode()


def _bs(effect, principal, action, resource, condition=None, sid=None):
    s = {"Effect": effect, "Principal": principal, "Action": action, "Resource": resource}
    if condition is not None:
        s["Condition"] = condition
    if sid is not None:
        s["Sid"] = sid
    return s


def bucketpolicy_seeds():
    ak = "AKIAPOLICYKEYONE0001"
    good = _bs("Allow", "*", "s3:GetObject", "arn:aws:s3:::pub/public/*", sid="PublicRead")
    seeds = {
        "public_read": _bp(good),
        "single_statement_object": json.dumps({"Version": "2008-10-17", "Statement":
                                               _bs("Allow", {"AWS": "*"}, "s3:Get*", "arn:aws:s3:::pub/public/*")}).encode(),
        "deny_user_arn": _bp(_bs("Deny", {"AWS": "arn:aws:iam::123456789012:user/" + ak}, ["s3:PutObject", "s3:DeleteObject"],
                                 "arn:aws:s3:::pub/*")),
        "deny_bare_key_and_root": _bp(_bs("Deny", {"AWS": [ak, "arn:aws:iam::123456789012:root"]}, "s3:*",
                                          ["arn:aws:s3:::pub", "arn:aws:s3:::pub/zz*"])),
        "wildcards": _bp(_bs("Allow", "*", "s3:?etObject*", "arn:aws:s3:::pub/v?/*"),
                         _bs("Allow", "*", ["s3:ListBucket", "s3:GetBucketLocation"], "arn:aws:s3:::pub")),
        "conditions": _bp(_bs("Deny", "*", "s3:*", "arn:aws:s3:::pub/*",
                              {"Bool": {"aws:SecureTransport": False},
                               "NotIpAddress": {"aws:SourceIp": ["::1/128", "10.0.0.0/8", "::ffff:127.0.0.0/104"]}})),
        "ip_allow": _bp(_bs("Allow", "*", "s3:GetObject", "arn:aws:s3:::pub/*",
                            {"IpAddress": {"aws:SourceIp": "127.0.0.1/31"}})),
        "unimplemented_action": _bp(_bs("Allow", "*", ["s3:GetObject", "s3:GetObjectVersion"], "arn:aws:s3:::pub/public/*")),
        "every_action_name": _bp(_bs("Allow", "*", "*", ["arn:aws:s3:::pub", "arn:aws:s3:::pub/*"])),
        "escapes": b'{"Statement":{"\\u0045ffect":"Allow","Principal":"*","Action":"s3:GetObject",'
                   b'"Resource":"arn:aws:s3:::pub/caf\\u00e9/\\ud83d\\ude00/\\"q\\"/*"}}',
        "raw_utf8": '{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pub/café/😀/*"}}'.encode(),
        "whitespace": b' \t\r\n{ "Statement" : [ { "Effect" : "Deny" , "Principal" : "*" , "Action" : [ "s3:PutObject" ] ,'
                      b' "Resource" : [ "arn:aws:s3:::pub/*" ] } ] } \n',
        # Refused, one of each.
        "bad_not_json": b"this is not json",
        "bad_array": b"[]",
        "bad_trailing": _bp(good) + b"x",
        "bad_duplicate_field": b'{"Version":"2012-10-17","Version":"2012-10-17","Statement":[]}',
        "bad_duplicate_escaped": b'{"Statement":{"Effect":"Allow","\\u0045ffect":"Deny","Principal":"*",'
                                 b'"Action":"s3:GetObject","Resource":"arn:aws:s3:::pub/*"}}',
        "bad_duplicate_nested": b'{"Statement":{"Effect":"Allow","Principal":{"AWS":"*","AWS":"x"},'
                                b'"Action":"s3:GetObject","Resource":"arn:aws:s3:::pub/*"}}',
        "bad_no_statements": b'{"Version":"2012-10-17","Statement":[]}',
        "bad_version": _bp(good, version="2020-01-01"),
        "bad_unknown_field": _bp(good, extra={"Foo": 1}),
        "bad_not_action": json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "NotAction": "s3:PutObject",
                                                     "Resource": "arn:aws:s3:::pub/*"}]}).encode(),
        "bad_action": _bp(_bs("Allow", "*", "s3:FlyToTheMoon", "arn:aws:s3:::pub/*")),
        "bad_resource": _bp(_bs("Allow", "*", "s3:GetObject", "arn:aws:s3:::other/*")),
        "bad_variable": _bp(_bs("Allow", "*", "s3:GetObject", "arn:aws:s3:::pub/${aws:username}/*")),
        "bad_operator": _bp(_bs("Allow", "*", "s3:GetObject", "arn:aws:s3:::pub/*", {"StringEquals": {"aws:Referer": "x"}})),
        "bad_cidr": _bp(_bs("Allow", "*", "s3:GetObject", "arn:aws:s3:::pub/*", {"IpAddress": {"aws:SourceIp": "10.0.0.0/33"}})),
        "bad_sid": _bp(_bs("Allow", "*", "s3:GetObject", "arn:aws:s3:::pub/*", sid="same"),
                       _bs("Deny", "*", "s3:PutObject", "arn:aws:s3:::pub/*", sid="same")),
        "bad_number_id": b'{"Id":1e999999999,"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject",'
                         b'"Resource":"arn:aws:s3:::pub/*"}}',
        "bad_number_effect": b'{"Statement":{"Effect":-0.000000000000000000001e-99999,"Principal":"*",'
                             b'"Action":"s3:GetObject","Resource":"arn:aws:s3:::pub/*"}}',
        "bad_deep": b'{"Id":' + b"[" * 64 + b"]" * 64 + b"}",
        "bad_lone_surrogate": b'{"Id":"\\ud800","Statement":[]}',
        "bad_low_surrogate_first": b'{"Id":"\\udc00\\ud800","Statement":[]}',
        "bad_overlong_utf8": b'{"Id":"\xc0\xaf","Statement":[]}',
        "bad_utf8_surrogate": b'{"Id":"\xed\xa0\x80","Statement":[]}',
        "bad_truncated_utf8": b'{"Id":"\xe2\x82","Statement":[]}',
        "bad_control": b'{"Id":"a\x01b","Statement":[]}',
        "bad_over_20k": _bp(good, extra={"Id": "x" * 20500}),
    }
    return seeds


def write_set(root, name, seeds):
    d = os.path.join(root, name)
    os.makedirs(d, exist_ok=True)
    existing = {f for f in os.listdir(d)}
    written = 0
    for label, blob in sorted(seeds.items()):
        # The digest in the name keeps a changed seed from silently overwriting
        # a corpus entry that a past failure was reduced to.
        fn = "%s-%s" % (label, hashlib.sha1(blob).hexdigest()[:8])
        path = os.path.join(d, fn)
        existing.discard(fn)
        if os.path.exists(path):
            with open(path, "rb") as f:
                if f.read() == blob:
                    continue
        with open(path, "wb") as f:
            f.write(blob)
        written += 1
    return d, len(seeds), written, sorted(existing)


# ─── fuzz_dns ───────────────────────────────────────────────────────────────
# The first byte chooses: 0 a query against the target's fixed zone, 1 a zone file. Queries of every kind it answers
# and refuses, with and without EDNS; zones with every directive, form and type the reader takes, and one it refuses.
def _dns_name(n):
    return b"".join(bytes([len(l)]) + l.encode() for l in n.split(".") if l) + b"\0"


def _dns_query(n, t, edns=True, flags=0x0100, qclass=1):
    m = struct.pack("!HHHHHH", 0x1234, flags, 1, 0, 0, 1 if edns else 0) + _dns_name(n) + struct.pack("!HH", t, qclass)
    if edns:
        m += b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0)
    return b"\0" + m


def _recursion(value, mesh, kind, addr):
    return b"\x02" + value.encode() + b"\n" + mesh.encode() + b"\n" + bytes([kind]) + bytes(addr)


def dns_seeds():
    return {
        # The recursion switch (first byte 2): --recursion, the mesh's blocks, the client.
        "rec_local_this": _recursion("local", "", 0, [127, 0, 0, 1]),
        "rec_local_tunnel": _recursion("local", "", 0, [127, 0, 0, 2]),
        "rec_lan_private": _recursion("lan", "", 0, [192, 168, 1, 7]),
        "rec_lan_public": _recursion("lan", "", 0, [8, 8, 8, 8]),
        "rec_lan_mapped_tunnel": _recursion("lan", "", 1, [0] * 10 + [255, 255, 127, 0, 0, 2]),
        "rec_block_v6": _recursion("2001:db8::/32", "", 1, [0x20, 0x01, 0x0d, 0xb8] + [0] * 11 + [1]),
        "rec_mesh": _recursion("mesh", "100.64.0.0/10,fd7a:115c:a1e0::/48", 0, [100, 64, 3, 4]),
        "rec_wide": _recursion("0.0.0.0/0", "", 0, [1, 2, 3, 4]),
        "rec_unix": _recursion("10.0.0.0/8", "", 2, []),
        # No client byte at all (found by the jetson's fuzz run: the harness copied from an empty address).
        "rec_no_client": b"\x02local\n\n",
        "a": _dns_query("example.com", 1),
        "alias": _dns_query("www.example.com", 1),
        "wildcard": _dns_query("x.w.example.com", 1),
        "nxdomain": _dns_query("nope.example.com", 1),
        "mx_no_edns": _dns_query("example.com", 15, edns=False),
        "referral": _dns_query("a.sub.example.com", 1),
        "any": _dns_query("example.com", 255),
        "axfr": _dns_query("example.com", 252),
        "ixfr": _dns_query("example.com", 251),
        "cname_loop": _dns_query("loop.example.com", 1),
        "srv": _dns_query("_s._tcp.example.com", 33),
        "txt_large_no_edns": _dns_query("t.example.com", 16, edns=False),
        "chaos": _dns_query("version.bind", 16, qclass=3),
        "update_opcode": _dns_query("example.com", 6, flags=5 << 11),
        "pointer_into_header": b"\0" + bytes.fromhex("123401000001000000000000c00000010001"),
        "zone_basic": b"\1" + b"$ORIGIN fuzz.test.\n$TTL 60\n@ SOA ns h 1 1 1 1 1\n@ NS ns\nns A 1.2.3.4\n"
                               b"www CNAME @\n*.a TXT \"x\" \"y\"\nmx MX 10 ns\n",
        "zone_parens_types": b"\1" + b"@ 60 IN SOA ns h (\n 1 ; serial\n 2h 1m 1w 30 )\n@ 60 NS ns.other.\n"
                                      b"sub 60 NS ns.sub\nns.sub 60 AAAA ::1\nx 60 TYPE999 \\# 2 abcd\n"
                                      b"c 60 CAA 0 issue \"ca.example\"\ns 60 SRV 1 2 3 ns\nh 60 HINFO a b\n",
        "zone_relative_origin": b"\1" + b"$ORIGIN example.\n$ORIGIN sub\n$TTL 1h30m\n@ SOA a b 1 1 1 1 1\n@ NS a\n",
        "zone_refused_include": b"\1" + b"$ORIGIN x.\n$INCLUDE /etc/passwd\n",
    }


# ─── fuzz_dns_resolver ──────────────────────────────────────────────────────
# The first byte chooses: 0 an upstream answer (its ID and question are the target's), 1 a client's query, 2 a list,
# 3 bytes written over a cache region, 4 record data.
def _rr(owner, t, data, ttl=300):
    return owner + struct.pack("!HHIH", t, 1, ttl, len(data)) + data


# ─── fuzz_dns_cache ─────────────────────────────────────────────────────────
# Mode 0: a snapshot's body after its magic and version (a byte: 1 when the harness puts the empty snapshot's time in
# front), the time it was written (u64), its count (u32) and entries; mode 1: bytes laid over a region's head.
def dnscache_seeds():
    return {
        "snap_empty": b"\x00\x00" + struct.pack("<qI", 1_800_000_000, 0),
        "snap_count_only": b"\x00\x01" + struct.pack("<I", 3) + bytes(40),
        "snap_noise": b"\x00\x00" + struct.pack("<qI", 1_799_999_000, 1) + bytes(range(64)),
        # Written "before 1970" (found by the jetson's fuzz run: now - written overflowed int64).
        "snap_time_min": b"\x00\x00" + struct.pack("<qI", -(2 ** 63) + 1, 1) + bytes(range(64)),
        "over_zero": b"\x01" + bytes(256),
        "over_ff": b"\x01" + b"\xff" * 512,
        "over_magicish": b"\x01SKDNSCR" + bytes(120),
    }


# ─── fuzz_dns_filter ────────────────────────────────────────────────────────
# Mode 0: the rest is an image; mode 1: a byte naming where, then bytes written over an image compiled from a small list.
def dnsfilter_seeds():
    return {
        "img_empty": b"\x00\x00",
        "img_noise": b"\x00\x00" + bytes(range(256)) * 2,
        "over_head": b"\x01\x00" + b"\xff" * 32,
        "over_mid": b"\x01\x80" + bytes(64) + _dns_name("ads.example"),
        "over_tail": b"\x01\xfe" + b"\x01" * 16,
        # A header whose extension count its bytes cannot hold (found on the jetson: attach() reserved 13 GB).
        "img_count_past_bytes": b"\x00\x00" + struct.pack("<IIQQQIII", 0x534b4c46, 2, 1, 2, 0, 1, 0xFFFFFFFF, 0)
                                + bytes(20) + bytes(2 * 16),
    }


# ─── fuzz_mdns ───────────────────────────────────────────────────────────────
# Mode 0: a question to the responder (as a multicast and as a legacy querier's); mode 1: an answer a one-shot querier
# is handed. Class 0x8001 is IN with the cache-flush bit (in an answer) or the unicast-response bit (in a question).
def _mdns(mode, ident, flags, questions=(), answers=()):
    m = struct.pack("!HHHHHH", ident, flags, len(questions), len(answers), 0, 0)
    for name, t, c in questions:
        m += (name if isinstance(name, bytes) else _dns_name(name)) + struct.pack("!HH", t, c)
    for owner, t, c, ttl, data in answers:
        m += (owner if isinstance(owner, bytes) else _dns_name(owner)) + struct.pack("!HHIH", t, c, ttl, len(data)) + data
    return bytes([mode]) + m


def mdns_seeds():
    ptr = b"\xc0\x0c"
    return {
        "q_host_a": _mdns(0, 0, 0, [("nas.local", 1, 1)]),
        "q_two": _mdns(0, 0, 0, [("nas.local", 1, 1), (ptr, 28, 1)]),
        # A question whose name points into the header (found by the jetson's fuzz run): its legacy reply repeated the
        # pointer, which there points at the reply's flags.
        "q_pointer_to_header": bytes.fromhex("00000000000002000000007800036e6173056c6f63616c0000010001c002000000000000"
                                             "036e6173056c6f63616c000001003ec00c001c0001"),
        "q_services": _mdns(0, 0, 0, [("_services._dns-sd._udp.local", 12, 1)]),
        "q_webdav_ptr": _mdns(0, 0x1234, 0, [("_webdav._tcp.local", 12, 1)]),
        "q_instance_any": _mdns(0, 7, 0, [(b"\x0cfiles on nas" + _dns_name("_webdav._tcp.local"), 255, 0x8001)]),
        "a_printer": _mdns(1, 0, 0x8400, answers=[("printer.local", 1, 0x8001, 120, bytes([10, 0, 0, 9]))]),
        "a_ptr_compressed": _mdns(1, 0, 0x8400, answers=[("printer.local", 1, 1, 10, bytes([10, 0, 0, 9])),
                                                          (ptr, 12, 1, 10, ptr)]),
        # Data that is not its type's (audit full-4 11): an MX of one byte, a PTR whose pointer leaves the packet.
        "a_mx_one_byte": _mdns(1, 0, 0x8400, answers=[("printer.local", 15, 1, 10, b"\x00")]),
        "a_ptr_past_end": _mdns(1, 0, 0x8400, answers=[("printer.local", 12, 1, 10, b"\xc0\xff")]),
    }


# ─── fuzz_dns_xfr ───────────────────────────────────────────────────────────
# The mode (0 unsigned, 1 keyed as it is, 2 keyed with the first message signed by the harness unless its length's top
# bit says not), then messages, each behind a two-byte length: an RPZ zone's AXFR whole, split in two, refused, and
# one that does not begin with its SOA.
def dnsxfr_seeds():
    zone = _dns_name("rpz.lab")
    soa = _rr(zone, 6, _dns_name("ns.rpz.lab") + _dns_name("hostmaster.rpz.lab") + struct.pack("!IIIII", 1, 60, 60, 604800, 60), 60)
    body = [_rr(_dns_name("ads.example.rpz.lab"), 5, _dns_name(""), 60),
            _rr(_dns_name("tracker.example.rpz.lab"), 5, _dns_name("rpz-passthru"), 60),
            _rr(_dns_name("local.example.rpz.lab"), 1, bytes([192, 0, 2, 7]), 60)]

    def msg(rcode, records, question=True):
        return (struct.pack("!HHHHHH", 0x5151, 0x8400 | rcode, 1 if question else 0, len(records), 0, 0)
                + (zone + struct.pack("!HH", 252, 1) if question else b"") + b"".join(records))

    def framed(mode, *msgs, unsigned_last=False):
        out = bytes([mode])
        for i, m in enumerate(msgs):
            out += struct.pack("!H", len(m) | (0x8000 if unsigned_last and i == len(msgs) - 1 else 0)) + m
        return out

    whole = msg(0, [soa] + body + [soa])
    first, second = msg(0, [soa, body[0]]), msg(0, body[1:] + [soa], question=False)
    return {
        "m0_whole": framed(0, whole),
        "m1_whole": framed(1, whole),
        "m2_whole_signed": framed(2, whole),
        "m0_split": framed(0, first, second),
        "m2_split_last_unsigned": framed(2, first, second, unsigned_last=True),
        "m0_refused": framed(0, msg(5, [])),
        "m0_no_soa_first": framed(0, msg(0, body + [soa])),
        # A CNAME whose pointer leaves the message (audit full-4 11): the transfer fails, the record is not kept raw.
        "m0_cname_past_end": framed(0, msg(0, [soa, _rr(_dns_name("bad.example.rpz.lab"), 5, b"\xc0\xff", 60), soa])),
    }


# ─── fuzz_doh ───────────────────────────────────────────────────────────────
# The mode (0 a ClientHello as the entrance reads it, 1 a mailbox message, 2 an HTTP/2 session the resolver answers --
# bit 2 putting the preface and an empty SETTINGS in front), a byte that cuts the rest into reads, then the client's.
_DOH_Q = struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0) + _dns_name("www.example.lab") + struct.pack("!HH", 1, 1)


def _tls_hello(sni, alpn, rnd, sid, share):
    # OpenSSL 3's ClientHello as curl sends it, padded to 512 bytes; its random, session id and X25519 share as captured.
    def ext(t, body):
        return struct.pack("!HH", t, len(body)) + body
    ciphers = bytes.fromhex("130213031301c02cc030009fcca9cca8ccaac02bc02f009ec024c028006bc023c0270067c00ac0140039"
                            "c009c0130033009d009c003d003c0035002f00ff")
    exts = b""
    if sni:
        exts += ext(0, struct.pack("!HBH", len(sni) + 3, 0, len(sni)) + sni.encode())
    exts += ext(11, b"\x03\x00\x01\x02")
    exts += ext(10, bytes.fromhex("0014001d0017001e00190018010001010102010301 04".replace(" ", "")))
    exts += ext(35, b"")
    protos = b"".join(bytes([len(a)]) + a.encode() for a in alpn)
    exts += ext(16, struct.pack("!H", len(protos)) + protos)
    exts += ext(22, b"") + ext(23, b"")
    exts += ext(13, bytes.fromhex("0028040305030603080708080809080a080b080408050806040105010601030303010302040205020602"))
    exts += ext(43, b"\x04\x03\x04\x03\x03") + ext(45, b"\x01\x01")
    exts += ext(51, b"\x00\x24\x00\x1d\x00\x20" + bytes.fromhex(share))
    head = b"\x03\x03" + bytes.fromhex(rnd) + b"\x20" + bytes.fromhex(sid) + struct.pack("!H", len(ciphers)) + ciphers + b"\x01\x00"
    pad = 508 - len(head) - 2 - len(exts) - 4
    exts += ext(21, bytes(pad))
    body = head + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _h2_frame(t, flags, sid, payload):
    return len(payload).to_bytes(3, "big") + bytes([t, flags]) + struct.pack("!I", sid) + payload


def _h2_headers(sid, end_stream, fields):
    block = b"".join(b"\x00" + bytes([len(k)]) + k.encode() + bytes([len(v)]) + v.encode() for k, v in fields)
    return _h2_frame(1, 0x04 | (0x01 if end_stream else 0), sid, block)


def wireguard_seeds():
    # A mode byte, then a datagram: the three messages of an independent WireGuard handshake (the vectors of
    # test/unit/test_wireguard.cpp), each as it is, cut, and as the mode that sizes it; and IP packets for the coalescer.
    init = bytes.fromhex(
        "0100000004030201ad908a8a708aca07588cda7c4ed3e44d4966a80a9abb2f1e4bbac53c67414e34c461b2042ea3179a6e2be8e87dd795cc"
        "1bc713d2cc943775435a7ade30526cdc82e91b9055ddbe33c3802356e822e610177b599026867af1976694e3837bb8dd809b86af1d91db68"
        "13b69327c8498d0640e0c0acf2bc026db8c2ff7a00000000000000000000000000000000")
    resp = bytes.fromhex(
        "020000000d0c0b0a040302014a4f8ccde198d66e99b4c014418a3223ce256c98900ae4a6811fd10f7eb84c2c877786f286471ec30c7293e7"
        "9a02a623991a57ea2de516cd6b692740f20a5a5f00000000000000000000000000000000")
    transport = bytes.fromhex(
        "040000000d0c0b0a07000000000000001fda0e6c4b8401b46d6f718c06767e8fb76412e4c73b55017d03b67217d2fea8709e5a53054f99fc"
        "9f6644b37c512a5d")
    tcp = (bytes([0x45, 0, 0, 72, 0, 1, 0x40, 0, 64, 6, 0, 0, 10, 1, 0, 1, 10, 1, 0, 2]) +
           bytes([0x30, 0x39, 0x01, 0xbb, 0, 0, 16, 0, 0, 0, 0, 0, 0x50, 0x10, 0x10, 0, 0, 0, 0, 0]) + bytes(32))
    out = {}
    for name, m, mode in (("initiation", init, 1), ("response", resp, 2), ("transport", transport, 3)):
        out[name] = bytes([0]) + m
        out[name + "_sized"] = bytes([mode]) + m
        out[name + "_cut"] = bytes([0]) + m[: len(m) // 2]
    out["tcp_packets"] = bytes([16]) + tcp * 3
    out["tcp_one"] = bytes([0]) + tcp
    return out


def tlshello_seeds():
    # A cut byte, then a connection's first bytes: a hello whole, cut over two records, cut over reads, past the cap.
    rnd = "8d" * 32
    sid = "5a" * 32
    share = "77" * 32
    out = {}
    for label, sni, alpn in (("named", "relay.example", ["h2", "http/1.1"]), ("unnamed", "", []),
                             ("acme", "derp.example", ["acme-tls/1"])):
        rec = _tls_hello(sni, alpn, rnd, sid, share)
        hs = rec[5:]
        out[label + "_whole"] = bytes([0]) + rec
        out[label + "_reads"] = bytes([7]) + rec
        for cut in (2, 100, len(hs) - 1):
            two = b"\x16\x03\x01" + struct.pack("!H", cut) + hs[:cut] + b"\x16\x03\x03" + struct.pack("!H", len(hs) - cut) + hs[cut:]
            out["%s_records_%d" % (label, cut)] = bytes([0]) + two
            out["%s_records_%d_reads" % (label, cut)] = bytes([33]) + two
    out["past_cap"] = bytes([0]) + b"\x16\x03\x01\x00\x04\x01\x00\x4e\x20"
    out["not_tls"] = bytes([0]) + b"GET / HTTP/1.1\r\n\r\n"
    return out


def doh_seeds():
    import base64
    b64 = base64.urlsafe_b64encode(_DOH_Q).decode().rstrip("=")
    base = [(":scheme", "https"), (":authority", "doh.home.lab")]

    def get(sid, path="/dns-query", accept=True):
        f = [(":method", "GET")] + base + [(":path", path + "?dns=" + b64)]
        return _h2_headers(sid, True, f + ([("accept", "application/dns-message")] if accept else []))

    def post_head(sid, ctype="application/dns-message", length=True):
        f = [(":method", "POST")] + base + [(":path", "/dns-query"), ("content-type", ctype)]
        return _h2_headers(sid, False, f + ([("content-length", str(len(_DOH_Q)))] if length else []))

    preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + _h2_frame(4, 0, 0, b"")
    sid_b = "9cf7dd0fd11fc61d954c2874e64f2abf972cd2d3b86d5ea9ba1c66d9c40eaf43"
    h2 = _tls_hello("doh.home.lab", ["h2"], "bb417812346b901f530edf38122961d2357650041699919440e0536ece541b36", sid_b,
                    "d52d7e2be97f10220f53c56867558c952732eebec5c45f214321d27857ac4f63")
    alt = b'h3=":443"; ma=86400'
    return {
        "hello_h2": b"\x00\x00" + _tls_hello(
            "doh.home.lab", ["h2", "http/1.1"], "c8024bb0ee9d13c8ba144cd91445227d872408470b8af91e24c359c865ca7cda",
            "2502640e072993e5c70952584d77fff4d8c925b88f87259a4e9afc846d815dae",
            "64823504348e436681b5c0979a8737fec6432d84632dc15c822fc0fde5d16860"),
        "hello_acme": b"\x00\x00" + _tls_hello(
            "doh.home.lab", ["acme-tls/1"], "4515d27156f8012aba9a9ea46228ae9adf569be17d6abdda5f3ee6ac5fd21449",
            "3a4649d3bffd0c72a3380ad30d1f547ec425663ec0c1ca66df13fd52dced5b01",
            "c6c1060368143961415612b761698621a7d2857a0366f4f48f396e7ff776f40f"),
        "hello_nosni": b"\x00\x00" + _tls_hello(
            None, ["h2"], "53a6846eca3a5c517627b8ff70cb8ece460fcd54cd6dc27d6edc510c3874b386",
            "f07afeaeea2fd81eb1f069fd89c000deaf57b93227b70ab3be36449c3887512c",
            "797bdfb8a1727cafe453484d754887d9bb4566284c6408204649fbd12cab0758"),
        "hello_cut": b"\x00\x00" + h2[:258],
        "box_connection": b"\x01\x00" + b"\x80\x00" + struct.pack("!H", len(alt)) + alt + h2,
        "box_question0": b"\x01\x00" + struct.pack("!BBBBI", 1, 0, 0, 0, 9) + bytes(16) + _DOH_Q,
        "box_question4": b"\x01\x00" + struct.pack("!BBBBI", 1, 4, 5, 1, 7) + bytes([192, 0, 2, 7]) + bytes(12) + b"phone" + _DOH_Q,
        "box_answer": b"\x01\x00" + struct.pack("!IB", 7, 0) + _DOH_Q,
        "box_word": b"\x01\x00" + struct.pack("!IB", 0, 0x80),
        "h2_get": b"\x06\x10" + get(1),
        "h2_with_preface": b"\x02\x08" + preface + get(1),
        "h2_post": b"\x06\x02" + post_head(1) + _h2_frame(0, 1, 1, _DOH_Q),
        "h2_post_split": b"\x06\x01" + post_head(1) + _h2_frame(0, 0, 1, _DOH_Q[:10]) + _h2_frame(0, 1, 1, _DOH_Q[10:]),
        "h2_refused": b"\x06\x03" + _h2_headers(1, True, [(":method", "GET")] + base + [(":path", "/index.html")])
                      + post_head(3, "text/plain", False) + _h2_frame(0, 1, 3, b"abc"),
        "h2_reset_mid": b"\x06\x04" + post_head(1) + _h2_frame(3, 0, 1, struct.pack("!I", 8)) + get(3),
        "h2_three_gets": b"\x06\x05" + get(1) + get(3, "/dns-query/phone", False) + get(5)
                         + _h2_frame(8, 0, 0, struct.pack("!I", 1 << 20)),
    }


# ─── fuzz_dns_validator ────────────────────────────────────────────────────
# NSEC3 proofs (flags bit 1): a name, NSEC3 records and their owners' hashes, walked (bit 2) from the name's ancestors;
# of 0 and of 50 extra iterations, a name of two labels and one of forty (past the question's hashing budget at 50),
# NODATA, a wildcard's expansion, a parent's NSEC answer, and one record past the bound of iterations; and below, the
# signed sets of the harness's first form.
def _nsec3_rd(flags, iterations, salt, nxt, bitmap=bytes([0, 1, 0x40])):
    return bytes([1, flags]) + struct.pack("!H", iterations) + bytes([len(salt)]) + salt + bytes([len(nxt)]) + nxt + bitmap


def _dnsval_nsec3(flags, name, rds, qtype=1):
    out = bytes([flags]) + _dns_name(name) + bytes([len(rds), 0, 0, 0])
    for rd in rds:
        out += struct.pack("!H", len(rd)) + rd
    return out + struct.pack("!H", qtype)


def _dnsval(flags, rdata, sigs, keys, ds):
    out = bytes([flags]) + _dns_name("example") + bytes([len(rdata), len(sigs), len(keys), len(ds)])
    for rd in rdata + sigs + keys + ds:
        out += struct.pack("!H", len(rd)) + rd
    return out


def dnsval_seeds():
    chain = lambda it, salt=b"": [_nsec3_rd(0, it, salt, bytes([i]) * 20) for i in (0x40, 0x80, 0xc0)]
    deep = ".".join(["a"] * 39) + ".n3"
    # Sets for validate_rrset and validate_dnskeys (flag bit 0: the harness makes each RRSIG one worth verifying): an
    # ECDSA P-256 key (13) and an RSA/SHA-256 one (8, exponent 65537), RRSIGs whose fields the harness fills in, a DS.
    a, odd = bytes([192, 0, 2, 1]), bytes([1, 2, 0, 192])
    sig_ec, sig_rsa = bytes(18) + _dns_name("example") + bytes(range(64)), bytes(18) + _dns_name("example") + bytes(128)
    key_ec = b"\x01\x01\x03\x0d" + bytes(range(64))
    key_rsa = b"\x01\x00\x03\x08" + b"\x03\x01\x00\x01" + bytes(range(128))
    ds = struct.pack("!HBB", 12345, 13, 2) + bytes(32)
    return {
        "one_each_0": _dnsval(0, [a], [sig_ec], [key_ec], [ds]),
        "one_each_1": _dnsval(1, [a], [sig_ec], [key_ec], [ds]),
        "many_sigs_0": _dnsval(0, [a, odd], [sig_ec] * 8, [key_ec, key_rsa], [ds]),
        "many_sigs_1": _dnsval(1, [a, odd], [sig_ec] * 8, [key_ec, key_rsa], [ds]),
        "rsa_key": _dnsval(1, [a], [sig_rsa] * 2, [key_rsa], []),
        "nsec3_nx_0": _dnsval_nsec3(2 | 4, "nope.n3", chain(0)),
        "nsec3_nx_50": _dnsval_nsec3(2 | 4, "nope.n3", chain(50, b"\xaa\xbb")),
        "nsec3_deep_50": _dnsval_nsec3(2 | 4, deep, chain(50)),
        "nsec3_deep_0": _dnsval_nsec3(2 | 4, deep, chain(0)),
        "nsec3_nodata": _dnsval_nsec3(2 | 4 | 16, "www.n3", chain(0), 16),
        "nsec3_wildcard": _dnsval_nsec3(2 | 4 | 8 | 32, "x.y.many.n3", chain(10)),
        "nsec3_salts": _dnsval_nsec3(2, "child.n3", [_nsec3_rd(0, 50, bytes([i]), b"\xff" * 20) for i in range(8)]),
        "nsec3_huge": _dnsval_nsec3(2 | 4, "child.n3", [_nsec3_rd(0, 65535, b"", b"\xff" * 20)] + chain(0)),
        "nsec3_parent_nsec": _dnsval_nsec3(2 | 64, "child.n3", [_dns_name("z.n3") + bytes([0, 1, 0x40])] + chain(0)),
    }


def dnsresolver_seeds():
    q = b"\xc0\x0c"
    com = _dns_name("com")
    referral = (struct.pack("!HHHHHH", 0, 0x8000, 1, 0, 1, 1) + _dns_name("www.example.com") + struct.pack("!HH", 1, 1)
                + _rr(com, 2, _dns_name("a.gtld-servers.net"))
                + _rr(_dns_name("a.gtld-servers.net"), 1, bytes([192, 5, 6, 30])))
    answer = (struct.pack("!HHHHHH", 0, 0x8400, 1, 2, 0, 0) + _dns_name("www.example.com") + struct.pack("!HH", 1, 1)
              + _rr(q, 5, _dns_name("cdn.example.com")) + _rr(_dns_name("cdn.example.com"), 1, bytes([192, 0, 2, 1])))
    poison = (struct.pack("!HHHHHH", 0, 0x8400, 1, 2, 0, 0) + _dns_name("www.example.com") + struct.pack("!HH", 1, 1)
              + _rr(q, 1, bytes([192, 0, 2, 1])) + _rr(_dns_name("bank.example.org"), 1, bytes([6, 6, 6, 6])))
    nx = (struct.pack("!HHHHHH", 0, 0x8403, 1, 0, 1, 0) + _dns_name("www.example.com") + struct.pack("!HH", 1, 1)
          + _rr(_dns_name(""), 6, _dns_name("a.root") + _dns_name("h.root") + struct.pack("!IIIII", 1, 2, 3, 4, 60)))
    truncated = struct.pack("!HHHHHH", 0, 0x8200, 1, 0, 0, 0) + _dns_name("www.example.com") + struct.pack("!HH", 1, 1)
    opt = b"\0" + struct.pack("!HHIH", 41, 4096, 0x8000, 12) + struct.pack("!HH", 10, 8) + b"cookie!!"
    client = struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 1) + _dns_name("Ads.Example.com") + struct.pack("!HH", 28, 1) + opt
    lists = (b"0.0.0.0 ads.example tracker.example\n||adblock.example^\n@@||ok.adblock.example^\n*.wild.example\n"
             b"plain.example\n# comment\n! comment\n||mod.example^$important\n/regex/\n")
    rrsig = (struct.pack("!HBBIIIH", 1, 13, 2, 300, 2000000000, 1700000000, 12345) + _dns_name("example.com") + b"s" * 64)
    nsec3 = bytes([1, 1, 0, 12, 4, 0xaa, 0xbb, 0xcc, 0xdd, 20]) + b"h" * 20 + bytes([0, 1, 0x40])

    # R12: RRSIGs whose signer names another zone than the one that holds the set (an unrelated zone, the root, a
    # child, the owner itself for a DS), and NSEC3 records of one zone whose salt and iterations change between them.
    def sig(covered, labels, signer):
        return struct.pack("!HBBIIIH", covered, 13, labels, 300, 2000000000, 1700000000, 4242) + _dns_name(signer) + b"S" * 64
    def signed_answer(signers, qtype=1, rdata=bytes([192, 0, 2, 1])):
        recs = _rr(q, qtype, rdata) + b"".join(_rr(q, 46, sig(qtype, 3, z)) for z in signers)
        return (struct.pack("!HHHHHH", 0, 0x8400, 1, 1 + len(signers), 0, 0) + _dns_name("www.example.com")
                + struct.pack("!HH", 1, 1) + recs)
    def nsec3_rd(salt, iterations, flags=0):
        return bytes([1, flags]) + struct.pack("!H", iterations) + bytes([len(salt)]) + salt + bytes([20]) + b"n" * 20 \
            + bytes([0, 6, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03])
    varied = (struct.pack("!HHHHHH", 0, 0x8403, 1, 0, 3, 0) + _dns_name("www.example.com") + struct.pack("!HH", 1, 1)
              + _rr(_dns_name("aaaa.example.com"), 50, nsec3_rd(b"\x01\x02", 0))
              + _rr(_dns_name("bbbb.example.com"), 50, nsec3_rd(b"", 150))
              + _rr(_dns_name("cccc.example.com"), 50, nsec3_rd(b"\xff" * 255, 65535, 1)))
    # An upstream answer is validated when the bytes after the mode are odd in number (fuzz_dns_resolver.cpp).
    def validating(m):
        return m if len(m) % 2 else m + b"\0"
    return {
        "signer_unrelated": b"\0" + validating(signed_answer(["unsigned.example.org"])),
        "signer_root": b"\0" + validating(signed_answer([""])),
        "signer_child": b"\0" + validating(signed_answer(["deeper.www.example.com"])),
        "signer_two": b"\0" + validating(signed_answer(["unsigned.example.org", "example.com"])),
        "signer_ds_self": b"\0" + validating(signed_answer(["www.example.com"], 43, struct.pack("!HBB", 4242, 13, 2) + b"d" * 32)),
        "nsec3_salts_vary": b"\0" + validating(varied),
        "nsec3_salt_empty": b"\4" + nsec3_rd(b"", 0),
        "nsec3_salt_255": b"\4" + nsec3_rd(b"\xab" * 255, 65535, 1),
        "nsec3_iter_max": b"\4" + nsec3_rd(b"\x01", 65535),
        "referral": b"\0" + referral,
        "answer_chain": b"\0" + answer,
        "poison": b"\0" + poison,
        "nxdomain": b"\0" + nx,
        "truncated": b"\0" + truncated,
        "client_cookie": b"\1" + client,
        "client_short": b"\1" + client[:20],
        "lists": b"\2" + lists,
        "lists_crlf": b"\2" + lists.replace(b"\n", b"\r\n"),
        "cache_zeros": b"\3" + b"\0" * 64,
        "cache_pattern": b"\3" + bytes(range(256)),
        "rrsig": b"\4" + rrsig,
        "nsec3": b"\4" + nsec3,
        "dnskey_ed25519": b"\4" + struct.pack("!HBB", 257, 3, 15) + b"k" * 32,
        "policy": b"\5" + (b"group kids log=hash block-answer=nxdomain\nclient 10.0.0.0/8 kids\n"
                           b"record nas.home.arpa A 192.168.1.10 ttl=60 clients=kids,lan\n"
                           b"record note.home.arpa TXT \"two words\"\n"
                           b"allow ok.ads.example group=kids until=2000000000\ndeny ads.example\n"
                           b"rewrite old.example new.example\nrewrite *.wild.example 192.0.2.7 group=kids\n"
                           b"pause group=kids until=1999999999\npause\n"
                           b"device phone k7m2q9x4w8r3t6y5u1i0o2p4a6 group=kids\n"),
        "policy_bad": b"\5" + b"group g\ndevice a b\ndevice c b\n",
        "message_text": b"\6" + answer + opt,
        "message_soa": b"\6" + nx,
    }


# ── MQTT ────────────────────────────────────────────────────────────────────
# Packets as test/integration/lib_mqtt.py and the Mosquitto clients send them,
# and broker programs for the odd-first-byte half of fuzz_mqtt.cpp: records of
# [op][conn][len lo][len hi][bytes], op 0 bytes in, 1 the connection ends, 2 the
# clock moves, 3 the connection stops reading, 4 a snapshot is read back.

def mq_varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def mq_str(s):
    s = s.encode() if isinstance(s, str) else s
    return struct.pack(">H", len(s)) + s


def mq_packet(first, body):
    return bytes([first]) + mq_varint(len(body)) + body


def mq_props(*pairs):
    body = b"".join(bytes([i]) + v for i, v in pairs)
    return mq_varint(len(body)) + body


def mq_connect(cid, level=4, clean=True, keepalive=60, will=None, user=None, pw=None, props=None, will_props=None):
    flags = 0x02 if clean else 0
    if will:
        topic, msg, qos, retain = will
        flags |= 0x04 | (qos << 3) | (0x20 if retain else 0)
    if pw is not None:
        flags |= 0x40
    if user is not None:
        flags |= 0x80
    body = mq_str("MQIsdp" if level == 3 else "MQTT") + bytes([level, flags]) + struct.pack(">H", keepalive)
    if level == 5:
        body += props if props is not None else mq_props()
    body += mq_str(cid)
    if will:
        if level == 5:
            body += will_props if will_props is not None else mq_props()
        body += mq_str(will[0]) + mq_str(will[1])
    if user is not None:
        body += mq_str(user)
    if pw is not None:
        body += mq_str(pw)
    return mq_packet(0x10, body)


def mq_publish(topic, payload, qos=0, pid=0, retain=False, dup=False, level=4, props=None):
    first = 0x30 | (qos << 1) | (0x08 if dup else 0) | (0x01 if retain else 0)
    body = mq_str(topic) + (struct.pack(">H", pid) if qos else b"")
    if level == 5:
        body += props if props is not None else mq_props()
    payload = payload.encode() if isinstance(payload, str) else payload
    return mq_packet(first, body + payload)


def mq_subscribe(pid, entries, level=4, props=None):
    body = struct.pack(">H", pid)
    if level == 5:
        body += props if props is not None else mq_props()
    for f, opts in entries:
        body += mq_str(f) + bytes([opts])
    return mq_packet(0x82, body)


def mq_unsubscribe(pid, filters, level=4):
    body = struct.pack(">H", pid) + (mq_props() if level == 5 else b"")
    for f in filters:
        body += mq_str(f)
    return mq_packet(0xA2, body)


def mq_ack(kind, pid, level=4, reason=None):
    first = {"puback": 0x40, "pubrec": 0x50, "pubrel": 0x62, "pubcomp": 0x70}[kind]
    body = struct.pack(">H", pid)
    if level == 5 and reason is not None:
        body += bytes([reason]) + mq_props()
    return mq_packet(first, body)


def mq_rec(op, conn, data=b""):
    return bytes([op, conn, len(data) & 0xFF, len(data) >> 8]) + data


# What a mail runtime reads: SMTP sessions as swaks and Postfix send them, messages
# a mail client opens, a DKIM-signed one, address lists and text for
# quoted-printable, each led by the byte fuzz_mail.cpp chooses the case by.
def mail_seeds():
    smtp = (b"EHLO c.test\r\nMAIL FROM:<a@b.test> SIZE=20 BODY=8BITMIME\r\nRCPT TO:<cc@d.test>\r\n"
            b"RCPT TO:<xyz@d.test>\r\nDATA\r\nSubject: x\r\n\r\n..dot\r\nbare\nline\r\n.\r\nQUIT\r\n")
    msg = (b"From: \"A B\" <a@b.test>\r\nTo: c@d.test, G: e@f.test;\r\nSubject: =?UTF-8?B?w6Q=?=\r\n"
           b"Content-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\nContent-Type: text/plain\r\n\r\ntext\r\n"
           b"--o\r\nContent-Type: message/rfc822\r\n\r\nSubject: in\r\n\r\nbody\r\n--o--\r\n")
    dkim = (b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.test; s=skl; h=from:to;\r\n"
            b" bh=AAAA; b=BBBB\r\nFrom: a@example.test\r\nTo: b@c.test\r\n\r\n  body \t text  \r\n\r\n")
    return {
        "smtp_session": b"\0" + smtp,
        "smtp_pieces": b"\0" + smtp.replace(b"\r\n", b"\r\n\xff", 3),
        "smtp_auth": b"\0EHLO x\r\nAUTH PLAIN AGFiAGNk\r\nAUTH LOGIN\r\nYWI=\r\nY2Q=\r\nSTARTTLS\r\nMAIL FROM:<>\r\n",
        "smtp_smuggle": b"\0HELO x\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<cd@d.test>\r\nDATA\r\na\n.\nb\r\n.\r\n",
        "mime_nested": b"\x01" + msg,
        "mime_plain": b"\x01Subject: x\r\n\r\nhello\r\n",
        "dkim_signed": b"\x02" + dkim,
        "addresses": b"\x03\"Q, R\" <q@r.test>, plain@s.test, Group: a@b.test, c@d.test;, <@route:x@y.test>",
        "aliases": b"\x03info@example.test alice, bob@remote.test\n*@example.test carol\nbad line\n",
        "quoted": b"\x04" + ("Zeile mit Umlaut \u00e4 und =Gleich " * 6 + "\n trailing  \n").encode(),
    }

def mqtt_seeds():
    v5 = 5
    expiry = mq_props((0x11, struct.pack(">I", 3600)), (0x21, struct.pack(">H", 4)))
    pub_props = mq_props((0x02, struct.pack(">I", 30)), (0x03, mq_str("text/plain")),
                         (0x26, mq_str("k") + mq_str("v")), (0x23, struct.pack(">H", 1)))
    seeds = {
        "codec_connect_311": b"\0" + mq_connect("dev-1", user="alice", pw="secret"),
        "codec_connect_31": b"\0" + mq_connect("old", level=3),
        "codec_connect_will": b"\0" + mq_connect("w", will=("wills/w", "gone", 1, True)),
        "codec_connect_5": b"\2" + mq_connect("dev-5", level=v5, props=expiry, clean=False,
                                              will=("w/5", "x", 2, False),
                                              will_props=mq_props((0x18, struct.pack(">I", 5)))),
        "codec_connect_reserved_flag": b"\0" + mq_packet(0x10, mq_str("MQTT") + bytes([4, 0x03, 0, 60]) + mq_str("x")),
        "codec_connect_level_6": b"\0" + mq_packet(0x10, mq_str("MQTT") + bytes([6, 0x02, 0, 60]) + mq_str("x")),
        "codec_publish_qos": b"\0" + mq_publish("a/b", "0") + mq_publish("a/b", "1", 1, 1) +
                             mq_publish("a/b", "2", 2, 2, retain=True) + mq_publish("a/b", "3", 1, 3, dup=True),
        "codec_publish_props": b"\2" + mq_publish("t/5", "hello", 1, 9, level=v5, props=pub_props),
        "codec_publish_alias_only": b"\2" + mq_publish("", "x", 0, level=v5,
                                                        props=mq_props((0x23, struct.pack(">H", 1)))),
        "codec_publish_dup_prop": b"\2" + mq_publish("t", "x", 0, level=v5,
                                                      props=mq_props((0x03, mq_str("a")), (0x03, mq_str("b")))),
        "codec_publish_wildcard": b"\0" + mq_publish("a/+", "x"),
        "codec_subscribe": b"\0" + mq_subscribe(1, [("a/#", 1), ("+/b", 0), ("$share/g/x", 2)]),
        "codec_subscribe_5": b"\2" + mq_subscribe(2, [("a", 0x2C | 1)], level=v5,
                                                    props=mq_props((0x0B, mq_varint(7)))),
        "codec_unsubscribe": b"\0" + mq_unsubscribe(3, ["a/#", "b"]),
        "codec_acks": b"\0" + mq_ack("puback", 1) + mq_ack("pubrec", 2) + mq_ack("pubrel", 2) + mq_ack("pubcomp", 2),
        "codec_acks_5": b"\2" + mq_ack("puback", 1, v5, 0x10) + mq_ack("pubrec", 2, v5, 0x87),
        "codec_ping_disconnect": b"\0" + b"\xc0\x00\xe0\x00",
        "codec_disconnect_5": b"\2" + mq_packet(0xE0, b"\x04" + mq_props((0x11, struct.pack(">I", 10)))),
        "codec_auth_5": b"\2" + mq_packet(0xF0, b"\x18" + mq_props((0x15, mq_str("SCRAM")))),
        "codec_varint_five": b"\0" + b"\x30\xff\xff\xff\xff\x01",
        "codec_truncated": b"\0" + mq_publish("a/b", "payload")[:-3],
        "broker_pubsub": b"\1" + mq_rec(0, 0, mq_connect("s") + mq_subscribe(1, [("t/#", 2)])) +
                         mq_rec(0, 1, mq_connect("p") + mq_publish("t/x", "q0") + mq_publish("t/x", "q1", 1, 1) +
                                mq_publish("t/x", "q2", 2, 2) + mq_ack("pubrel", 2)) +
                         mq_rec(0, 0, mq_ack("puback", 1) + mq_ack("pubrec", 2) + mq_ack("pubcomp", 2)),
        "broker_session_back": b"\1" + mq_rec(0, 0, mq_connect("keep", clean=False) + mq_subscribe(1, [("n", 1)])) +
                               mq_rec(1, 0) + mq_rec(0, 1, mq_connect("p") + mq_publish("n", "missed", 1, 1)) +
                               mq_rec(0, 0, mq_connect("keep", clean=False)) + mq_rec(4, 0),
        "broker_will_and_expiry": b"\1" + mq_rec(0, 0, mq_connect("w", level=v5, props=expiry,
                                                                     will=("wills/w", "x", 1, True),
                                                                     will_props=mq_props((0x18, struct.pack(">I", 2))))) +
                                  mq_rec(0, 1, mq_connect("watch", level=v5) +
                                         mq_subscribe(1, [("wills/#", 1)], level=v5)) +
                                  mq_rec(1, 0) + mq_rec(2, 0, b"\0" * 300) + mq_rec(4, 0),
        "broker_retained": b"\1" + mq_rec(0, 0, mq_connect("r") + mq_publish("s/1", "on", retain=True) +
                                          mq_publish("s/2", "off", 1, 1, retain=True) + mq_publish("s/1", "", retain=True)) +
                           mq_rec(0, 1, mq_connect("n") + mq_subscribe(1, [("s/+", 1)])) + mq_rec(4, 0),
        "broker_takeover": b"\1" + mq_rec(0, 0, mq_connect("same", level=v5, props=expiry, clean=False)) +
                           mq_rec(0, 1, mq_connect("same", level=v5, props=expiry, clean=False)),
        "broker_slow_reader": b"\1" + mq_rec(0, 0, mq_connect("slow") + mq_subscribe(1, [("#", 1)])) + mq_rec(3, 0) +
                              mq_rec(0, 1, mq_connect("p") + b"".join(mq_publish("x", str(i), 1, i + 1) for i in range(12))) +
                              mq_rec(3, 0),
        "broker_refused": b"\1" + mq_rec(0, 0, mq_connect("x", user="no", pw="p")) +
                          mq_rec(0, 1, mq_subscribe(1, [("a", 0)])),
        "broker_shared": b"\1" + mq_rec(0, 0, mq_connect("w1") + mq_subscribe(1, [("$share/g/j/#", 1)])) +
                         mq_rec(0, 1, mq_connect("w2") + mq_subscribe(1, [("$share/g/j/#", 1)])) +
                         mq_rec(0, 2, mq_connect("p") + mq_publish("j/1", "a", 1, 1) + mq_publish("j/2", "b", 1, 2)),
    }
    return seeds


# ─────────────────────────────── Kafka ───────────────────────────────────────
#
# fuzz_kafka_request: byte 0 the API key (high bit: the response), byte 1 the version less the API's lowest, then the
# body as a client sends it. Built here by hand in both forms, flexible and not, and record batches with their CRC.

def _kafka_crc32c(b):
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        t.append(c)
    c = 0xFFFFFFFF
    for x in b:
        c = t[(c ^ x) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF

def _kafka_uv(v):
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)

def _kafka_zz(v):
    return _kafka_uv((v << 1) ^ (v >> 63) if v < 0 else v << 1)

def _kafka_batch(values, pid=-1, epoch=-1, seq=-1):
    body = b""
    for i, v in enumerate(values):
        r = b"\x00" + _kafka_zz(0) + _kafka_zz(i) + _kafka_zz(-1) + _kafka_zz(len(v)) + v + _kafka_zz(1) + \
            _kafka_zz(1) + b"h" + _kafka_zz(1) + b"x"
        body += _kafka_zz(len(r)) + r
    after = struct.pack(">hiqqqhii", 0, len(values) - 1, 1700000000000, 1700000000000, pid, epoch, seq,
                        len(values)) + body
    return struct.pack(">qiib", 0, 9 + len(after), 0, 2) + struct.pack(">I", _kafka_crc32c(after)) + after

def _ks(s, flex):
    s = s.encode() if isinstance(s, str) else s
    if s is None:
        return b"\x00" if flex else struct.pack(">h", -1)
    return (_kafka_uv(len(s) + 1) if flex else struct.pack(">h", len(s))) + s

def _kb(b, flex):
    return (_kafka_uv(len(b) + 1) if flex else struct.pack(">i", len(b))) + b

def _kn(n, flex):
    return _kafka_uv(n + 1) if flex else struct.pack(">i", n)

# fuzz_protobuf_wire: a message as it is, read field by field, its bytes fields read again as messages.

def _pb_uv(v):
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)

def _pb_tag(field, wire):
    return _pb_uv((field << 3) | wire)

def _pb_bytes(field, b):
    return _pb_tag(field, 2) + _pb_uv(len(b)) + b

def protobufwire_seeds():
    label = lambda n, v: _pb_bytes(1, n) + _pb_bytes(2, v)
    sample = _pb_tag(1, 1) + struct.pack("<d", 21.5) + _pb_tag(2, 0) + _pb_uv(1700000000000)
    series = _pb_bytes(1, label(b"__name__", b"temperature")) + _pb_bytes(1, label(b"room", b"kitchen")) + \
        _pb_bytes(2, sample)
    return {
        "varints": _pb_tag(1, 0) + _pb_uv(0) + _pb_tag(2, 0) + _pb_uv(300) + _pb_tag(15, 0) + _pb_uv((1 << 64) - 1),
        "fixed": _pb_tag(3, 1) + struct.pack("<Q", 0x0102030405060708) + _pb_tag(4, 5) + struct.pack("<I", 7),
        "nested": _pb_bytes(1, _pb_bytes(1, _pb_bytes(1, b"deep"))),
        "write_request": _pb_bytes(1, series) + _pb_bytes(1, series),
        "overlong_varint": _pb_tag(1, 0) + b"\x80\x80\x00",
        "cut_bytes": _pb_tag(1, 2) + _pb_uv(100) + b"short",
        "group": _pb_tag(1, 3) + _pb_tag(1, 4),
        "field_zero": b"\x00\x01",
        "tenth_byte_overflow": _pb_tag(1, 0) + b"\xff" * 9 + b"\x02",
    }


# fuzz_search_tokenizer: byte 0 the rules (separators, non-separators, dictionary, stop words, Han pairs off), the
# rest the text, in the scripts whose normalizers differ.

def searchtokenizer_seeds():
    t = lambda mode, s: bytes([mode]) + (s.encode() if isinstance(s, str) else s)
    return {
        "latin": t(0, "The Quick Brown Fox. Jumps, over; the lazy dog?"),
        "numbers": t(0, "3.14 1,000 2024-05-03 $100 x=1 v1.2.3"),
        "apostrophes": t(0, "l'homme don't l’homme can’t state-of-the-art snake_case_word"),
        "scripts": t(0, "Straße Éléphant ＡＢＣ ﬁne Œuvre ΟΔΟΣ Йод שָׁלוֹם"),
        "cjk": t(0, "我喜欢吃苹果 カタカナ ｶﾀｶﾅ 안녕하세요 hello世界test"),
        "rules": t(15, "C++ and C# john.doe@x.com foo|bar a&&b The the Der der"),
        "pairs_off": t(16, "東京都庁 東京2020"),
        "invalid_utf8": t(0, b"ab\xff\xfe\xe2\x82 c\xf0\x9f"),
        "long_word": t(0, "a" * 300 + " b"),
        "separators_only": t(0, " .,;!?。、 - \n\t"),
    }


# fuzz_json_path: byte 0 even, a document read with the precision its next bits name; odd, a path, a NUL and the
# document it runs against.

def tslabelfilter_seeds():
    labels = b"\x00\x00team\x00a\x00region\x00eu\x00team\x00b\x00odd\x001"
    queries = {
        "eq": [b"team=a"], "ne": [b"team!=a", b"region=eu"], "absent": [b"odd=", b"team=b"],
        "present": [b"odd!=", b"team=(a,b)"], "list": [b"region=(eu,us)"], "nlist": [b"region!=(eu,us)", b"team=a"],
        "empty_list": [b"team=()"], "dead": [b"team=(a))"], "eq_run": [b"team==a=b"], "lead_eq": [b"=team"],
        "bad_list": [b"team=(a,,b)"], "no_eq": [b"team"], "only_neg": [b"team!=a"], "paren_inner": [b"team=(a(b)"],
        "many": [b"team=a", b"region!=us", b"odd=", b"x=(1,2,3)", b"y!=(4)"],
    }
    return {"q_" + k: b"\x00".join(v) + labels for k, v in queries.items()}


def jsonpath_seeds():
    doc = (b'{"store":{"book":[{"t":"A","p":8.95,"tags":["x"]},{"t":"B","p":12.99,"isbn":"0-1"}],'
           b'"bike":{"color":"red","p":19.95}},"n":10,"ok":true,"z":null,"e":[]}')
    paths = {
        "root": "$", "legacy_dot": ".store.bike.color", "legacy_bare": "store.book[0].t", "descent": "$..p",
        "wild": "$.store.*", "slice": "$.store.book[-1:]", "step": "$.store.book[::2]", "union": "$['n','ok']",
        "indexes": "$.store.book[0,1,-1].t", "filter": "$.store.book[?(@.p<10 && @.tags)].t",
        "filter_bare": "$.store.book[?@.isbn]", "regex": '$..book[?(@.t =~ "^[AB]$")]',
        "ops": "$..book[?(@.t in [\"A\"] || @.tags anyof [\"x\"] || @.t size 1 || @.e empty true)]",
        "functions": "$.store.book[*].p.sum()", "length": "$.store.book.length()", "keys": "$.store~",
        "arith": "$.n * 2 + $.store.bike.p / 4 - 1 % 3", "concat": '$.store.bike.color.concat("x", $.store.bike.color)',
        "nested_filter": "$..[?(@.tags[?(@ == \"x\")])]", "error_filter": "$[?(@.a ==)]",
        "error_bracket": "$.store[", "dot_bracket": "$.store.['bike']", "blanks": "$.store .bike [ 'p' ]",
        "deep_parens": "(" * 40 + "$.n" + ")" * 40,
    }
    seeds = {"p_" + k: b"\x01" + v.encode() + b"\x00" + doc for k, v in paths.items()}
    docs = {
        "plain": doc, "numbers": b"[0,-0,1.5,1e300,-1e-300,18446744073709551615,-9223372036854775808,0.1,5e-324]",
        "strings": b'["\\u00e9\\ud83d\\ude00","\\n\\t\\"\\\\","\\u0001"]', "deep": b"[" * 127 + b"]" * 127,
        "too_deep": b"[" * 129 + b"]" * 129, "dupes": b'{"a":1,"a":2,"b":{"a":[]}}', "bad": b'{"a":1,}',
        "wide": b"{" + b",".join(b'"k%d":%d' % (i, i) for i in range(40)) + b"}",
    }
    for k, v in docs.items():
        seeds["d_" + k] = b"\x00" + v
    seeds["d_fp32"] = bytes([3 << 1]) + b"[0.1,1.5,3,[2.5,1e10]]"
    seeds["d_fp16_range"] = bytes([2 << 1]) + b"[1,70000]"
    seeds["d_bf16"] = bytes([1 << 1]) + b'{"v":[0.1,0.2],"s":"x"}'
    return seeds


# fuzz_vset_filter: a VSIM FILTER expression, a NUL and the JSON attributes it runs against.

def vsetfilter_seeds():
    attrs = b'{"year": 1999, "name": "x", "tags": ["a", 2, [3]], "live": true, "none": null, "o": {"k": 1}}'
    exprs = {
        "compare": ".year > 1990 and .name == 'x'", "logic": "!.live or not (.year < 2000) && .year != 3",
        "arith": "(.year - 1980) * 2 / 3 % 7 + 2 ** 3 ** 2 > -1.5e2", "in_tuple": '.year in [1999, "x", 3]',
        "in_field": '"a" in .tags', "substring": '"x" in .name', "null": ".none == null", "nested": ".o",
        "missing": ".nope == 1", "number_forms": "1e3 == 1000 and .5 < 1 and -0 == 0", "strings": "'a\\'b' == \"c\"",
        "err_paren": "(.year > 1", "err_op": ".year === 1", "err_tuple": "[1, ", "err_string": "'abc",
        "err_sel": ". year", "deep": "(" * 64 + "1" + ")" * 64, "long_chain": " + ".join(["1"] * 64) + " > 0",
    }
    seeds = {"e_" + k: v.encode() + b"\x00" + attrs for k, v in exprs.items()}
    docs = {
        "deep": b"[" * 200 + b"]" * 200, "escapes": b'{"s": "\\u00e9\\n\\"", "year": 1}', "dupes": b'{"year": 1, "year": 2}',
        "not_object": b"[1, 2]", "bad": b'{"year": 1', "trailing": b'{"year": 1} x', "huge": b'{"year": 1e400}',
    }
    for k, v in docs.items():
        seeds["d_" + k] = b".year >= 1\x00" + v
    seeds["no_attrs"] = b".year > 1"
    return seeds


# fuzz_prob: byte 0 modulo 8 picks a Bloom or cuckoo SCANDUMP header, the serial form of a Bloom filter, a cuckoo
# filter, a count-min sketch, a top-k or a t-digest, or a run of doubles a t-digest takes in.

def prob_seeds():
    import math
    import struct
    def bloom_layer_header(cap, ratio, items):
        bpe = -(math.log(ratio) / 0.480453013918201)
        bits = int(cap * bpe)
        bits += (64 - bits % 64) % 64
        return struct.pack("<QQQddIQB", bits // 8, bits, items, ratio, bpe, math.ceil(0.693147180559945 * bpe), cap, 0)
    bf_one = struct.pack("<QIII", 1, 1, 5, 2) + bloom_layer_header(100, 0.005, 1)
    bf_two = struct.pack("<QIII", 61, 2, 5, 1) + bloom_layer_header(50, 0.05, 50) + bloom_layer_header(50, 0.025, 11)
    cf_one = struct.pack("<QQQQHHH", 1, 64, 0, 1, 2, 20, 1)
    cf_two = struct.pack("<QQQQHHH", 9, 4, 2, 2, 2, 20, 2)
    def bloom_form(cap, ratio):
        bpe = -(math.log(ratio) / 0.480453013918201)
        bits = int(cap * bpe)
        bits += (64 - bits % 64) % 64
        return (struct.pack("<QIII", 1, 5, 2, 1) + struct.pack("<QQQQddI", cap, 1, bits, bits // 8, ratio, bpe,
                math.ceil(0.693147180559945 * bpe)) + bytes([0x11]) * (bits // 8))
    cf_form = struct.pack("<QQQQHHH", 3, 4, 0, 1, 2, 20, 1) + bytes([7, 0, 9, 0, 0, 0, 4, 0])
    cms_form = struct.pack("<QQBQ", 4, 2, 4, 6) + struct.pack("<8I", 1, 0, 5, 0, 0, 6, 0, 0)
    tk = struct.pack("<IIIdQ", 3, 4, 2, 0.9, 12345) + b"".join(struct.pack("<II", i * 7, i) for i in range(8))
    tk += struct.pack("<BIII", 2, 3, 77, 1) + b"a" + struct.pack("<BI", 0, 2)
    td = struct.pack("<QQQQQddQ", 100, 2, 1, 3, 1, 1.0, 9.0, 1) + struct.pack("<dQdQdQ", 1.0, 1, 5.0, 2, 9.0, 1)
    values = struct.pack("<8d", 1.5, -2.0, 3.25, 1e300, -1e-300, 7.0, 7.0, 0.0)
    return {
        "bf_header": b"\x00" + bf_one, "bf_header_layers": b"\x00" + bf_two, "bf_header_bad": b"\x00" + bf_one[:-3],
        "cf_header": b"\x01" + cf_one, "cf_header_growth": b"\x01" + cf_two, "cf_header_bad": b"\x01" + cf_one[:20],
        "bf_form": b"\x02" + bloom_form(20, 0.01), "cf_form": b"\x03" + cf_form, "cms_form": b"\x04" + cms_form,
        "topk_form": b"\x05" + tk, "tdigest_form": b"\x06" + td, "tdigest_values": b"\x07\x05" + values,
    }


# fuzz_cache_rules: byte 0 modulo 4 picks ACL SETUSER rules (one per line), a library, a script, or a FUNCTION RESTORE
# payload.

def cacherules_seeds():
    acl = {
        "full": "on\n>pw1\n~k*\n%R~r*\n&ch*\n+get\n+@hash\n-hdel\n+config|get\n+select|0\n(~s* +set)",
        "allkeys": "on\nallkeys\nallchannels\nallcommands\nnopass",
        "reset": "~a\n+@all\n-@dangerous\nreset\n#" + "ab" * 32,
        "passwords": ">a\n>b\n<a\nresetpass\n>c d\nskip-sanitize-payload",
        "selectors": "(~a* %W~b* &x +@read)\n(+ping)\nclearselectors\n(resetkeys ~c)",
        "refused": "~a\nallkeys\n~b",
        "bad_hash": "#xyz",
        "unknown": "+nosuchcommand",
    }
    seeds = {"acl_" + k: b"\x00" + v.encode() for k, v in acl.items()}
    libs = {
        "plain": "#!lua name=lib1\nredis.register_function('f', function() return 1 end)",
        "no_name": "#!lua\nreturn 1",
        "twice": "#!lua name=a name=b\n",
        "engine": "#!js name=a\n",
        "bad_name": "#!lua name=a-b\n",
        "quoted": "#!lua name=\"x y\" \n",
        "no_header": "return 1",
    }
    seeds.update({"lib_" + k: b"\x01" + v.encode() for k, v in libs.items()})
    scripts = {
        "flags": "#!lua flags=no-writes,allow-oom,allow-stale,no-cluster,allow-cross-slot-keys\nreturn 1",
        "no_flags": "#!lua\nreturn 1",
        "trailing": "#!lua flags=no-writes,\nreturn 1",
        "unknown": "#!lua flags=bogus\nreturn 1",
        "option": "#!lua name=x\nreturn 1",
        "engine": "#!python\nreturn 1",
        "open_quote": "#!lua \"flags=no-writes\nreturn 1",
        "none": "return 1",
    }
    seeds.update({"script_" + k: b"\x02" + v.encode() for k, v in scripts.items()})

    def crc64nvme(b):
        c = 0xFFFFFFFFFFFFFFFF
        for x in b:
            c ^= x
            for _ in range(8):
                c = (c >> 1) ^ (0x9A6C9329AC4BC9B5 if c & 1 else 0)
        return c ^ 0xFFFFFFFFFFFFFFFF

    def dump(codes):
        out = b"".join(b"\xf5" + struct.pack("<I", len(c)) + c for c in codes) + struct.pack("<H", 1)
        return out + struct.pack("<Q", crc64nvme(out))

    one = dump([libs["plain"].encode()])
    two = dump([libs["plain"].encode(), b"#!lua name=lib2\nredis.register_function('g', function() return 2 end)"])
    seeds["dump_one"] = b"\x03" + one
    seeds["dump_two"] = b"\x03" + two
    seeds["dump_empty"] = b"\x03" + dump([])
    seeds["dump_bad_crc"] = b"\x03" + one[:-1] + bytes([one[-1] ^ 1])
    seeds["dump_short"] = b"\x03" + one[:7]
    seeds["dump_split"] = b"\x03" + b"a\x00b\x00\x00c"
    return seeds


# fuzz_search_filter: a Meilisearch filter, parsed and evaluated against a small index.

def searchfilter_seeds():
    return {k: v.encode() for k, v in {
        "equal": "g = drama",
        "precedence": "g = Drama OR g = action AND y > 2014",
        "range": "y 2000 TO 2016",
        "in": "g IN [Drama, 'Comedy', \"Action\"] AND NOT y IS NULL",
        "exists": "t EXISTS OR t IS EMPTY OR t IS NOT NULL OR n.a NOT EXISTS",
        "contains": "g CONTAINS dra OR g STARTS WITH com OR g NOT STARTS WITH x",
        "geo": "_geoRadius(48.8, 2.3, 1000) OR _geoBoundingBox([50, 3], [40, 2]) OR _geoPolygon([0,0],[0,10],[10,10])",
        "nested_parens": "(" * 30 + "y = 1" + ")" * 30,
        "nots": "NOT " * 100 + "y = 1",
        "unclosed": "(g = \"Drama",
        "reserved": "AND = x",
        "trailing": "g = Drama year = 2015",
        "escape": "g = 'it\\'s' OR g = \"a\\\"b\" OR g = '\\u{1F600}'",
    }.items()}


# fuzz_search_query: byte 0 the options (limit, offset, matching strategy, a sort), the rest a query line searched,
# highlighted and cropped over a small index.

def searchquery_seeds():
    t = lambda mode, s: bytes([mode]) + s.encode()
    return {
        "words": t(5, "quick brown fox"),
        "typos": t(5, "qiuck borwn"),
        "prefix": t(3, "sun"),
        "phrase": t(5, "\"new york\" city"),
        "negation": t(5, "hello -world -\"new york\""),
        "eleven": t(7, "a b c d e f g h i j k l"),
        "all": t(37, "brown fox dog"),
        "frequency": t(69, "the quick the brown"),
        "synonym": t(5, "nyc"),
        "join": t(5, "sun flower"),
        "split": t(5, "sunflower"),
        "cjk": t(5, "東京 カタ"),
        "sorted": t(133, "words"),
    }


# fuzz_search_segment: a segment file; the target also tries each with its checksum made right, so a mutation reaches
# the body's own checks. Bodies: magic, then the varint-coded parts of segment.h, then four bytes of checksum.

def _sv(v):
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)

def _ss(b):
    return _sv(len(b)) + b

def searchsegment_seeds():
    magic = b"SKLSEG01"
    empty = _sv(0) + _sv(0) + _sv(0) + _sv(1) + _sv(0) + _sv(0) + _sv(1) + _sv(0) + _sv(0) + _sv(1) + _sv(0) + \
        _sv(0) + _sv(0) + _sv(0) + _sv(0)
    one = _sv(1) + _sv(0) + _ss(b"1") + _ss(b'{"id":1,"t":"a"}') + _sv(0) + _sv(1) + _ss(b"a") + \
        _sv(2) + _sv(0) + _sv(1) + _sv(1) + _sv(0) + _sv(2) + _sv(0) + _sv(1) + _sv(1) + _sv(1 << 16) + \
        _sv(2) + _sv(0) + _sv(1) + _sv(1) + _sv((1 << 16) | 1) + _sv(0) + _sv(0) + _sv(0)
    return {
        "empty": magic + empty + b"\0\0\0\0",
        "one_word": magic + one + b"\0\0\0\0",
        "tombstones": magic + _sv(0) + _sv(2) + _sv(3) + _sv(4) + empty[2:] + b"\0\0\0\0",
        "huge_count": magic + _sv(1 << 40) + b"\0\0\0\0",
        "short": magic + b"\0",
        # Documents, built into a segment by the target itself: words repeated across fields and documents, nested
        # objects, arrays, numbers as text, a geo point, scripts other than Latin, and a line that is no JSON.
        "docs_words": b"D" + b"\n".join([
            b'{"id":1,"title":"The Quick Brown Fox","body":"jumps over the lazy dog, the quick one"}',
            b'{"id":2,"title":"Quick guide","tags":["fox","dog"],"n":"42","nested":{"a":"brown bread","b":[1,2.5]}}',
            b'{"id":3,"_geo":{"lat":48.8,"lng":2.3},"t":"\xc3\x9cber F\xc3\xbcchse. Stra\xc3\x9fe; \xe6\x9d\xb1\xe4\xba\xac\xe9\x83\xbd"}',
            b'not json',
            b'{"id":4,"empty":"","none":null,"list":[],"t":"fox fox fox fox"}']),
        "docs_one": b"D" + b'{"id":"a","t":"alpha beta gamma alpha"}',
    }

# fuzz_decompress: byte 0 the decoder (0 gzip, 1 snappy, 2 lz4, 3 zstd, 4 the writers' round trip, 5 a batch with
# the codec in byte 1). The decoders' seeds are the real encoders' vectors of test/unit/compression_cases.inc.

def decompress_seeds():
    import base64, re
    inc = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "unit", "compression_cases.inc")
    text = open(inc).read()
    which = {"gzip": 0, "snappy": 1, "lz4": 2, "zstd": 3}
    out = {}
    for m in re.finditer(r'\{"(\w+)", "\w+", (\d+), "(\w+)", "([^"]+)",\n "([^"]*)"\}', text):
        name, n, codec, variant, b64 = m.group(1), int(m.group(2)), m.group(3), m.group(4), m.group(5)
        blob = base64.b64decode(b64)
        if len(blob) > 8192:
            continue
        out["%s_%s_%s" % (codec, name, variant.replace(" ", "_"))] = bytes([which[codec]]) + blob
    out["roundtrip_text"] = b"\x04" + b'{"order":1,"status":"paid"}\n' * 20
    out["roundtrip_empty"] = b"\x04"
    for codec, k in (("gzip", 1), ("snappy", 2)):
        for m in re.finditer(r'\{"text", "\w+", \d+, "%s", "[^"]+",\n "([^"]*)"\}' % codec, text):
            out["batch_%s" % codec] = b"\x05" + bytes([k | (1 << 3)]) + base64.b64decode(m.group(1))
            break
    return out


def kafka_seeds():
    t = lambda f: b"\x00" if f else b""
    b = _kafka_batch([b"v1", b"v2", b"v3"])
    out = {}
    for v, f in ((0, False), (6, True), (8, True)):
        # Produce v3, v9, v11 (min 3)
        out["produce_v%d" % (v + 3)] = bytes([0, v]) + _ks(None, f) + struct.pack(">hi", -1, 30000) + _kn(1, f) + \
            _ks("orders", f) + _kn(1, f) + struct.pack(">i", 0) + _kb(b, f) + t(f) + t(f) + t(f)
    for v, f in ((0, False), (8, True)):
        ver = v + 4
        body = struct.pack(">iiii", -1, 500, 1, 1 << 20) + b"\x00"
        if ver >= 7:
            body += struct.pack(">ii", 0, -1)
        body += _kn(1, f) + _ks("orders", f) + _kn(1, f) + struct.pack(">i", 0)
        if ver >= 9:
            body += struct.pack(">i", -1)
        body += struct.pack(">q", 0)
        if ver >= 12:
            body += struct.pack(">i", -1)
        body += struct.pack(">qi", -1, 1 << 20) + t(f) + t(f)
        if ver >= 7:
            body += _kn(0, f)
        if ver >= 11:
            body += _ks("", f)
        out["fetch_v%d" % ver] = bytes([1, v]) + body + t(f)
    out["metadata_v1_all"] = bytes([3, 1]) + struct.pack(">i", -1)
    out["metadata_v9_two"] = bytes([3, 9]) + _kn(2, True) + _ks("orders", True) + b"\x00" + _ks("x", True) + \
        b"\x00" + b"\x01\x00\x00\x00"
    out["apiversions_v3"] = bytes([18, 3]) + _ks("kcat", True) + _ks("1.7", True) + b"\x00"
    out["joingroup_v5"] = bytes([11, 5]) + _ks("g", False) + struct.pack(">ii", 10000, 30000) + _ks("", False) + \
        _ks(None, False) + _ks("consumer", False) + _kn(1, False) + _ks("range", False) + _kb(b"\x00\x01md", False)
    out["joingroup_v9"] = bytes([11, 9]) + _ks("g", True) + struct.pack(">ii", 10000, 30000) + _ks("m-1", True) + \
        _ks(None, True) + _ks("consumer", True) + _kn(1, True) + _ks("cooperative-sticky", True) + \
        _kb(b"md", True) + b"\x00" + _ks(None, True) + b"\x00"
    out["syncgroup_v3"] = bytes([14, 3]) + _ks("g", False) + struct.pack(">i", 1) + _ks("m-1", False) + \
        _ks(None, False) + _kn(1, False) + _ks("m-1", False) + _kb(b"assign", False)
    out["createtopics_v2"] = bytes([19, 0]) + _kn(1, False) + _ks("t", False) + struct.pack(">ih", 3, -1) + \
        _kn(0, False) + _kn(1, False) + _ks("retention.ms", False) + _ks("1000", False) + struct.pack(">ib", 1000, 0)
    out["offsetcommit_v2"] = bytes([8, 0]) + _ks("g", False) + struct.pack(">i", 1) + _ks("m", False) + \
        struct.pack(">q", -1) + _kn(1, False) + _ks("orders", False) + _kn(1, False) + struct.pack(">iq", 0, 5) + \
        _ks("", False)
    out["findcoordinator_v4"] = bytes([10, 4]) + struct.pack(">b", 0) + _kn(2, True) + _ks("a", True) + \
        _ks("b", True) + b"\x00"
    out["header_v2"] = bytes([127, 1]) + struct.pack(">hhi", 0, 9, 7) + _ks("client", False) + b"\x00"
    out["batch_three"] = bytes([126, 0]) + b
    out["batch_idempotent"] = bytes([126, 0]) + _kafka_batch([b"once"], pid=5, epoch=0, seq=0) + b
    out["batch_torn"] = bytes([126, 0]) + b[:-3]
    out["count_forged"] = bytes([3, 1]) + struct.pack(">i", 0x7fffffff)
    # Responses, the high bit set: an ApiVersions v0 answer and a fetch answer carrying a batch.
    out["resp_apiversions_v0"] = bytes([0x80 | 18, 0]) + struct.pack(">hi", 35, 1) + struct.pack(">hhh", 0, 3, 11)
    # Captured from real clients through a recording proxy (kafka_captured.txt): Kafka's tools for transactions,
    # share groups, ACLs, quotas, SCRAM, reassignments, elections and features, librdkafka's transactions and zstd.
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "kafka_captured.txt")) as f:
        for line in f:
            if line.strip() and not line.startswith("#"):
                name, hexdata = line.split()
                out["captured_" + name] = bytes.fromhex(hexdata)
    return out

# socketley-mesh/1's messages (fuzz_mesh_netmap.cpp): TLV of u16 field, u32 length and bytes; a hello, a welcome, a
# netmap with a node and a member, a report, and stream messages of u32 length, u8 kind and body.
def mesh_tlv(field, value):
    return struct.pack(">HI", field, len(value)) + value


def meshnetmap_seeds():
    key = bytes(range(32))
    hello = (mesh_tlv(1, b"\x01") + mesh_tlv(2, b"k0011223344ff.secret.key") + mesh_tlv(3, key) + mesh_tlv(4, b"nas") +
             mesh_tlv(7, b"vps.example.com:41641") + mesh_tlv(8, struct.pack(">H", 41641)))
    welcome = (mesh_tlv(1, b"\x00") + mesh_tlv(3, struct.pack(">I", 9)) + mesh_tlv(4, bytes([100, 71, 0, 9, 32])) +
               mesh_tlv(6, b"nas") + mesh_tlv(7, bytes([100, 71, 0, 0, 16])) +
               mesh_tlv(8, bytes.fromhex("fd7a115ca1e0ab120000000000000000") + b"\x40") + mesh_tlv(9, b"home"))
    node = (mesh_tlv(1, struct.pack(">I", 3)) + mesh_tlv(2, b"vps") + mesh_tlv(3, key) +
            mesh_tlv(4, bytes([100, 71, 0, 3, 32])) + mesh_tlv(6, b"192.0.2.1:41641") +
            mesh_tlv(7, bytes([100, 71, 0, 20, 32])) + mesh_tlv(12, b"\x01"))
    member = mesh_tlv(1, struct.pack(">I", 20)) + mesh_tlv(3, key) + mesh_tlv(11, b"\x01") + mesh_tlv(13, struct.pack(">H", 25))
    netmap = mesh_tlv(1, struct.pack(">Q", 7)) + mesh_tlv(2, b"mesh.internal") + mesh_tlv(3, node) + mesh_tlv(3, member)
    report = mesh_tlv(1, b"10.0.0.5:41641") + mesh_tlv(1, b"[2001:db8::5]:41641")
    msg = lambda kind, body: struct.pack(">IB", len(body) + 1, kind) + body
    stream = msg(1, netmap) + msg(2, report) + msg(1, b"")
    return {
        "hello": b"\x00\x00" + hello,
        "hello_unknown_field": b"\x00\x00" + hello + mesh_tlv(999, b"later"),
        "welcome": b"\x01\x00" + welcome,
        "welcome_bad_status": b"\x01\x00" + mesh_tlv(1, b"\x09"),
        "netmap": b"\x02\x00" + netmap,
        "netmap_peer_without_key": b"\x02\x00" + mesh_tlv(3, mesh_tlv(1, struct.pack(">I", 3))),
        "netmap_cut": b"\x02\x00" + netmap[:-5],
        "report": b"\x03\x00" + report,
        "stream_whole": b"\x04\x00" + stream,
        "stream_cut_3": b"\x04\x03" + stream,
        "stream_giant_length": b"\x04\x00" + struct.pack(">IB", 0x7fffffff, 1) + b"x",
    }


# A Tailscale client at a mesh coordination (fuzz_mesh_ts2021.cpp): a handshake's first message, records, a
# registration and a map request as a client writes them.
def meshts2021_seeds():
    node = "nodekey:" + "a1" * 32
    disco = "discokey:" + "b2" * 32
    init = struct.pack(">HBH", 113, 1, 96) + bytes(range(96))
    record = lambda body: b"\x04" + struct.pack(">H", len(body)) + body
    register = ('{"Version":113,"NodeKey":"%s","OldNodeKey":"nodekey:%s","Auth":{"AuthKey":"k0011.secret.key"},'
                '"Expiry":"0001-01-01T00:00:00Z","Followup":"","Hostinfo":{"Hostname":"box","OS":"linux",'
                '"RequestTags":["tag:server"],"RoutableIPs":["10.1.0.0/24","0.0.0.0/0","::/0"],'
                '"NetInfo":{"PreferredDERP":901,"DERPLatency":{"901-v4":0.02}}}}' % (node, "00" * 32)).encode()
    logout = ('{"NodeKey":"%s","Expiry":"1970-01-01T00:00:01Z"}' % node).encode()
    stream = ('{"Version":113,"Compress":"zstd","KeepAlive":true,"NodeKey":"%s","DiscoKey":"%s","Stream":true,'
              '"Endpoints":["203.0.113.21:41641","[fd00::1]:41641"],"Hostinfo":{"Hostname":"box \\"quoted\\" \\u00e9",'
              '"RoutableIPs":["192.168.50.0/24"],"NetInfo":{"PreferredDERP":901}}}' % (node, disco)).encode()
    lite = ('{"Version":113,"NodeKey":"%s","Stream":false,"OmitPeers":true,"Endpoints":["10.0.0.5:41641"]}' % node).encode()
    return {
        "handshake": b"\x00\x00" + init,
        "handshake_short": b"\x00\x00" + init[:60],
        "handshake_wrong_type": b"\x00\x00" + struct.pack(">HBH", 113, 2, 96) + bytes(96),
        "records": b"\x01\x00" + record(bytes(40)) + record(bytes(16)),
        "records_cut_5": b"\x01\x05" + record(bytes(100)) + record(bytes(4000)),
        "records_too_long": b"\x01\x00" + b"\x04\xff\xff" + bytes(64),
        "records_not_a_record": b"\x01\x00" + record(bytes(20)) + b"\x03\x00\x10" + bytes(16),
        "register": b"\x02\x00" + register,
        "register_logout": b"\x02\x00" + logout,
        "register_no_key": b"\x02\x00" + b'{"Version":113,"Hostinfo":{"Hostname":"x"}}',
        "map_stream": b"\x03\x00" + stream,
        "map_lite": b"\x03\x00" + lite,
        "map_many_endpoints": b"\x03\x00" + ('{"NodeKey":"%s","Endpoints":[%s]}' % (node, ",".join(['"1.2.3.4:5"'] * 80))).encode(),
    }


# A mesh network's access rules (fuzz_mesh_policy.cpp): HuJSON as an admin writes it.
def meshpolicy_seeds():
    full = b"""{
  // who is who
  "groups": { "group:family": ["ann", "bob"], "group:ops": ["bob"], },
  "tagOwners": { "tag:server": ["group:ops"] },
  "hosts": { "printer": "192.168.10.50", "lan": "192.168.10.0/24" },
  "acls": [
    { "action": "accept", "src": ["group:family"], "dst": ["tag:server:22,443", "nas:*"] },
    { "action": "accept", "src": ["ann"], "proto": "udp", "dst": ["laptop:5000-5010"] },
    { "action": "accept", "src": ["autogroup:member"], "dst": ["lan:8080", "autogroup:internet:*"] },
  ],
  "autoApprovers": { "routes": { "192.168.10.0/24": ["bob"] }, "exitNode": ["tag:server"] },
  "nodeAttrs": [ { "target": ["tag:server"], "app": { "tailscale.com/app-connectors": [
      { "name": "wiki", "connectors": ["tag:server"], "domains": ["wiki.example.com", "*.wiki.example.com"] } ] } } ],
  "tests": [ { "src": "ann", "accept": ["nas:22"], "deny": ["router:22"] } ],
  "join": ["group:family"],
}"""
    return {
        "full": full,
        "allow_all": b'{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}',
        "empty": b"{}",
        "no_rules": b'{"acls":[]}',
        "bad_action": b'{"acls":[{"action":"drop","src":["*"],"dst":["*:*"]}]}',
        "bad_port": b'{"acls":[{"action":"accept","src":["*"],"dst":["nas:70000"]}]}',
        "unknown_group": b'{"acls":[{"action":"accept","src":["group:none"],"dst":["nas:22"]}]}',
        "group_in_itself": b'{"groups":{"group:a":["group:a"]},"acls":[{"action":"accept","src":["group:a"],"dst":["*:*"]}]}',
        "failing_test": b'{"acls":[],"tests":[{"src":"ann","accept":["nas:22"]}]}',
        "cidr_src": b'{"acls":[{"action":"accept","src":["100.80.0.0/24","fd7a:115c:a1e0:1::/64"],"dst":["*:53"]}]}',
        "comment_only": b"// nothing\n/* at all */",
        "not_an_object": b"[1,2,3]",
        "cut": full[:300],
    }


# A relay's DERP front and a node's disco (fuzz_derp.cpp): DERP frames of a type byte, a big-endian u32 length and a
# body; a disco packet of magic, sender key, nonce and box; a disco plaintext of type, version and body.
def derp_seeds():
    frame = lambda t, body: bytes([t]) + struct.pack(">I", len(body)) + body
    key = bytes(range(32))
    client_info = frame(2, key + bytes(24) + bytes(40))
    send = frame(4, key + b"a WireGuard packet")
    disco_magic = b"TS\xf0\x9f\x92\xac"
    packet = disco_magic + key + bytes(24) + bytes(16 + 46)
    ping = bytes([1, 0]) + bytes(12) + key
    pong = bytes([2, 0]) + bytes(12) + bytes(10) + b"\xff\xff" + bytes([203, 0, 113, 7]) + struct.pack(">H", 41641)
    cmm = bytes([3, 0]) + (bytes(10) + b"\xff\xff" + bytes([10, 0, 0, 5]) + struct.pack(">H", 41641)) * 2
    return {
        "client_info": b"\x00\x00" + client_info,
        "client_info_then_send": b"\x00\x00" + client_info + send,
        "send_before_info": b"\x00\x00" + send,
        "note_preferred_ping": b"\x00\x03" + client_info + frame(7, b"\x01") + frame(12, bytes(8)),
        "giant_frame": b"\x00\x00" + bytes([4]) + struct.pack(">I", 0x7fffffff) + b"x",
        "unknown_frame": b"\x00\x00" + frame(99, b"later"),
        "disco_packet": b"\x01\x00" + packet,
        "disco_packet_short": b"\x01\x00" + packet[:50],
        "disco_no_magic": b"\x01\x00" + bytes(100),
        "disco_ping": b"\x02\x00" + ping,
        "disco_pong": b"\x02\x00" + pong,
        "disco_call_me_maybe": b"\x02\x00" + cmm,
        "disco_call_me_maybe_cut": b"\x02\x00" + cmm[:-3],
    }


# What a router answers a node that asks it for a port (fuzz_portmap.cpp): NAT-PMP, PCP, SSDP, a UPnP description
# and SOAP answers.
def portmap_seeds():
    natpmp_addr = bytes([0, 128]) + struct.pack(">HI", 0, 100) + bytes([203, 0, 113, 2])
    natpmp_map = bytes([0, 129]) + struct.pack(">HIHHI", 0, 100, 41641, 50000, 7200)
    pcp = (bytes([2, 129, 0, 0]) + struct.pack(">II", 7200, 100) + bytes(12) + bytes(12) + bytes([17, 0, 0, 0]) +
           struct.pack(">HH", 41641, 50000) + bytes(10) + b"\xff\xff" + bytes([203, 0, 113, 2]))
    ssdp = (b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            b"USN: uuid:1234::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n")
    desc = (b"<?xml version=\"1.0\"?><root><URLBase>http://192.168.1.1:5000</URLBase><device><serviceList><service>"
            b"<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
            b"<controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>")
    soap = (b"<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.2"
            b"</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>")
    fault = b"<s:Envelope><s:Body><s:Fault><detail><UPnPError><errorCode>725</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>"
    return {
        "natpmp_address": b"\x00" + natpmp_addr,
        "natpmp_map": b"\x00" + natpmp_map,
        "natpmp_request_opcode": b"\x00" + bytes([0, 1]) + bytes(10),
        "pcp_map": b"\x01" + pcp,
        "pcp_unsupported_version": b"\x01" + bytes([0, 129, 0, 1]) + bytes(20),
        "pcp_short": b"\x01" + pcp[:30],
        "ssdp": b"\x02" + ssdp,
        "ssdp_no_location": b"\x02" + ssdp.replace(b"LOCATION", b"X-NOT"),
        "ssdp_not_200": b"\x02" + ssdp.replace(b"200 OK", b"404 No"),
        "description": b"\x03" + desc,
        "description_whole_url": b"\x03" + desc.replace(b"/ctl/IPConn", b"http://192.168.1.1:5000/ctl/IPConn"),
        "description_no_service": b"\x03" + b"<root><device></device></root>",
        "soap_value": b"\x04" + soap,
        "soap_fault": b"\x04" + fault,
        "soap_fault_huge_code": b"\x04" + fault.replace(b"725", b"99999999999"),
    }


# WireGuard configurations in wg-quick's form (fuzz_wg_config.cpp): what a member is given, what an app exports, and
# the shapes the strict reader refuses.
def wgconfig_seeds():
    ka = b"yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
    kb = b"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
    member = (b"# phone\n[Interface]\nPrivateKey = " + ka + b"\nAddress = 100.71.0.5/32, fd7a:115c:a1e0:ab12::5/128\n"
              b"DNS = 100.71.0.1, home.mesh.internal\nMTU = 1280\n\n[Peer]\nPublicKey = " + kb +
              b"\nAllowedIPs = 100.71.0.0/16, fd7a:115c:a1e0:ab12::/64\nEndpoint = mesh.example.com:41641\n"
              b"PersistentKeepalive = 25\n")
    return {
        "member": member,
        "app_export": b"[Interface]\r\nprivatekey=" + ka + b"\r\naddress = 10.0.0.2/24\r\nListenPort=51820\r\n[peer]\r\n"
                      b"PublicKey=" + kb + b"\r\nAllowedIPs=0.0.0.0/0,::/0\r\nEndpoint=[2001:db8::1]:51820\r\n",
        "two_peers": b"[Interface]\nPrivateKey=" + ka + b"\n[Peer]\nPublicKey=" + kb + b"\n[Peer]\nPublicKey=" + ka + b"\n",
        "postup": b"[Interface]\nPrivateKey=" + ka + b"\nPostUp = iptables -A FORWARD\n",
        "short_key": b"[Interface]\nPrivateKey=" + ka[:43] + b"\n",
        "no_interface": b"[Peer]\nPublicKey=" + kb + b"\n",
        "keepalive_off": b"[Interface]\n[Peer]\nPublicKey=" + kb + b"\nPersistentKeepalive=off\n",
        "mapped_address": b"[Interface]\nAddress = ::ffff:10.0.0.1/120\nDNS = 1.1.1.1/24\n",
    }


# Netlink answers as the kernel writes them (fuzz_netlink.cpp): links, addresses, routes, the controller's family
# id, WireGuard dumps with peers and their allowed addresses, a peer continued in the next message, and errors.
def nl_align(b):
    return b + b"\0" * ((4 - len(b) % 4) % 4)


def nl_attr(t, v, nested=False):
    return nl_align(struct.pack("<HH", 4 + len(v), t | (0x8000 if nested else 0)) + v)


def nl_msg(t, payload, flags=0, seq=1):
    return nl_align(struct.pack("<IHHII", 16 + len(payload), t, flags, seq, 0) + payload)


def wg_peer(key, ips, endpoint=None, rx=0):
    a = nl_attr(1, key)
    if endpoint:
        a += nl_attr(4, struct.pack("<HH4s8x", 2, 41641, bytes(endpoint)))
    a += nl_attr(5, struct.pack("<H", 25)) + nl_attr(6, struct.pack("<qq", 1700000000, 5))
    a += nl_attr(7, struct.pack("<Q", rx)) + nl_attr(8, struct.pack("<Q", rx * 2))
    allowed = b""
    for fam, addr, bits in ips:
        allowed += nl_attr(0, nl_attr(1, struct.pack("<H", fam)) + nl_attr(2, addr) + nl_attr(3, bytes([bits])), True)
    a += nl_attr(9, allowed, True)
    return nl_attr(0, a, True)


def wg_dump(peers, name=b"sl-home\0", head=True):
    genl = bytes([0, 1, 0, 0])
    a = b""
    if head:
        a += nl_attr(1, struct.pack("<I", 7)) + nl_attr(2, name) + nl_attr(3, b"\x11" * 32) + nl_attr(4, b"\x22" * 32)
        a += nl_attr(6, struct.pack("<H", 41641)) + nl_attr(7, struct.pack("<I", 0x5300))
    a += nl_attr(8, b"".join(peers), True)
    return nl_msg(30, genl + a, flags=2)


def netlink_seeds():
    v4 = (2, bytes([100, 71, 0, 2]), 32)
    v6 = (10, bytes.fromhex("fd7a115ca1e0ab120000000000000002"), 128)
    link = nl_msg(16, struct.pack("<BxHiII", 0, 1, 7, 0x1, 0) + nl_attr(3, b"sl-home\0") + nl_attr(4, struct.pack("<I", 1280)) +
                  nl_attr(18, nl_attr(1, b"wireguard\0"), True))
    addr = nl_msg(20, struct.pack("<BBBBI", 2, 32, 0, 0, 7) + nl_attr(1, bytes(v4[1])) + nl_attr(2, bytes(v4[1])))
    route = nl_msg(24, struct.pack("<BBBBBBBBI", 2, 16, 0, 0, 0, 4, 253, 1, 0) + nl_attr(1, bytes([100, 71, 0, 0])) +
                   nl_attr(4, struct.pack("<I", 7)) + nl_attr(15, struct.pack("<I", 0x5300)))
    family = nl_msg(16, bytes([1, 2, 0, 0]) + nl_attr(2, b"wireguard\0") + nl_attr(1, struct.pack("<H", 30)))
    err = nl_msg(2, struct.pack("<i", -17) + struct.pack("<IHHII", 32, 16, 5, 1, 0) + nl_attr(1, b"File exists\0"),
                 flags=0x300)
    done = nl_msg(3, struct.pack("<i", 0), flags=2)
    one = wg_dump([wg_peer(b"\x33" * 32, [v4, v6], endpoint=[192, 0, 2, 1], rx=1000),
                   wg_peer(b"\x44" * 32, [(2, bytes([100, 71, 0, 3]), 32)])])
    first = wg_dump([wg_peer(b"\x55" * 32, [(2, bytes([10, 0, i, 0]), 24) for i in range(4)])])
    rest = wg_dump([wg_peer(b"\x55" * 32, [(2, bytes([10, 1, i, 0]), 24) for i in range(4)])], head=False)
    bad_bits = wg_dump([wg_peer(b"\x66" * 32, [(2, bytes([10, 0, 0, 0]), 40)])])
    return {
        "link": b"\0" + link,
        "address_and_route": b"\0" + addr + route,
        "family": b"\0" + family,
        "error_ext_ack": b"\0" + err,
        "wg_dump": b"\x01" + one + done,
        "wg_dump_continued": b"\x01" + first + rest + done,
        "wg_dump_separately": b"\0" + first + rest,
        "wg_bad_cidr": b"\x01" + bad_bits,
        "cut_message": b"\0" + one[:-3],
        "everything": b"\x01" + link + addr + route + family + one + err + done,
    }


# Noise IK with cacophony's keys and prologue (fuzz_noise.cpp): its first and second messages, and transport records
# the fixed handshake's initiator sealed, made with the noiseprotocol package once and kept as bytes.
NOISE_M1 = bytes.fromhex("ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79440b03ddc7aac5123d06a1b23b71670e32e76c28239a7ca4ac8f784de7e44c1adbfc6e83fef7352a58d9d56157400c0a737b1d171ce368229c7b752ac25b8faf4eca690f6d896f543be02c996ab2b86b76")
NOISE_M2 = bytes.fromhex("95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843d9b5a8927f0ac9655ef76833bc7e5561f42e691ac8404efd6fbd6308b6a27c")
NOISE_RECORDS = bytes.fromhex(
    "001919642dfac4992cc69847f5e7a672d202dbf29db481295fe5890010cc4d00da93a5107dd0232473c914f158041078196e912aa487b5291f8c91edd7447c46df2171e19546410c5baa1e5dcdeb43cfe443cbe2782dd7fe9f5246d81740531ead65c0a2082f9c9072a723cdab283d19efceecfbe97171cac5436950ce5f9e369b9bfc309f4a35042bc7a0ecca0a466ba31aca21b4265b3ee3583b89eb21d21c698bbf05cbf4c4e6598b5d1d3d50d7c417161749a31c06d137a1e15de5888f4686714e6804935d5204f672f9e70dfd9d1ed88fc772bdec48aba5b108573ac39dfc7a43df71c921c9ea0dd6fd712c5bdcd951f4b42bd5d68a2669a6ac5ccdd32524a1ee02cc86cbc41539c4b2a631e1890afccfe5bdbcd5f627f768bae4d02f6170d23bcf4190531c86042af217a4e290b757499f0b3fef813868a702757be814ff84c14adee3842e49019fe1da848ff8310a94ec67ba874cb0ac6bd4b7badf938a2fe6b609ab3a956cbc1be00fa28968485cb1b9f2c4b30f61fb20a427f0cd3bafcb33b62f2b8b6266ab0080c3ce88229d0131467f4dbd4e0984da8fc8c168ee679e0ef2ea7a872eb93a22d0493fee52067745c285a9c4daf4bb6d34b539fbb3b6ff365b0b36226bcdfa2ba0df2a2cef7fffcb334bd9875afc3cdaf879249a46dc892f5b7a44729970a3e578280439de91281947592e8efb76cbf96ef4322c63d4262d27f71f553f6b7979ed2c1eddfaebf109d23d941c1f6537f61f3205ddc3be21463a54d8f258757441482c0d063c77653322d79563167d5e9418815731963b812c2cb361995c86eb58ac9e2b02599a718bf4d73d7b1dce14170c2aade7860fbd647b6d1c58ec4e1a0ed1258e2015ea4345d692ff2e157e29f2d71e216c1d1611ada4671189b97e07ea8aec42784a8b07bd9d4ec424902be00b1e91cd9e4a9dd92680c834f3b602223b5e9b945dca3ff01a73ab93ff593ab385e210851c3724ca1a6a1d1c76b503d53a93f2c1290567b756dc9bc8bf998216fe52d2c2288a0ed048a710d48cdefb0761d7d9ac5c2bc137a4298c366f51c61b0f8fc63887d3839939448d21517f4f60a993467b5298940f1696435d8800ebdec97c4f9855a5dc4b4fbbf168c1020609ac4b7bbe7a3a0349e95017c8a1903161c22ae67254681eaa814f4237328255fe30475cca1f1e8e0a95638ebd2892dd3444d3d843449c92def3eac1fd86cb8181d6a0acf670f697c5e5ce1ad8a9164fcdcc4d02ebbcf9dfa8127b033677a34d2cb9576a6a8cbcad139c271042f3a9c28f1481e211eeac9192f5df5deb2d2821e51023339e70e59ade9f19114443917bd587df9ab5c3e4711bd8aa857c7bfc3f8e1638c1b971e5920d3948ad1adfd8e055488ed77d07cdeca5108eef9fb739314bdfd7281cc7291c6b87edf05b88c5529f2bafa678303991cb1d4913961a87c0f7ad0d73d5d594225a4ec2f88d0c6a3366b7fd461a51d0ccb095e7f0d4a5fba78eede8ee2fc1d559f20d578a33d773268a82b8b6bece")


def noise_seeds():
    flipped = bytearray(NOISE_M1)
    flipped[40] ^= 1
    return {
        "first_message": b"\x00\x00" + NOISE_M1,
        "first_message_cut": b"\x00\x00" + NOISE_M1[:95],
        "first_message_flipped": b"\x00\x00" + bytes(flipped),
        "second_message": b"\x01\x00" + NOISE_M2,
        "second_message_short": b"\x01\x00" + NOISE_M2[:47],
        "records_whole": b"\x02\x00" + NOISE_RECORDS,
        "records_cut_7": b"\x02\x07" + NOISE_RECORDS,
        "records_then_forged": b"\x02\x00" + NOISE_RECORDS[:32] + bytes([NOISE_RECORDS[32] ^ 1]) + NOISE_RECORDS[33:],
        "record_shorter_than_tag": b"\x02\x00\x00\x0f" + b"\x00" * 15,
        "record_partial": b"\x02\x03" + NOISE_RECORDS[:300],
    }


def tunnelmux_frame(t, stream, payload=b""):
    return struct.pack(">IBI", len(payload), t, stream) + payload

def tunnelmux_seeds():
    hello = tunnelmux_frame(1, 0, b"\x01" + struct.pack(">H", 4) + b"edge" + struct.pack(">H", 1) + b"t")
    def op(stream, target, peer=b""):
        return tunnelmux_frame(2, stream, struct.pack(">H", len(target)) + target + peer)
    conv = (hello + op(1, b"web", b"203.0.113.7:4000") + tunnelmux_frame(3, 1, b"GET / HTTP/1.1\r\n\r\n") +
            tunnelmux_frame(4, 1, struct.pack(">I", 65536)) + tunnelmux_frame(7, 0, b"12345678") +
            tunnelmux_frame(5, 1) + tunnelmux_frame(9, 0, b"bye"))
    return {
        "accepted_whole": b"\0\0" + conv,
        "accepted_cut_7": b"\0\x07" + conv,
        "dialled_open_even": b"\x01\0" + hello + op(2, b"pi") + tunnelmux_frame(3, 2, b"close me"),
        "reset_and_late_data": b"\0\0" + hello + op(1, b"abc") + tunnelmux_frame(6, 1, b"\x01") + tunnelmux_frame(3, 1, b"late"),
        "limit": b"\0\0" + hello + b"".join(op(i, b"web") for i in range(1, 22, 2)),
        "over_credit": b"\0\0" + hello + op(1, b"web") + tunnelmux_frame(3, 1, b"x" * 65536) * 5,
        "before_hello": b"\0\0" + tunnelmux_frame(3, 1, b"x"),
        "huge_length": b"\0\0" + hello + struct.pack(">IBI", 1 << 24, 3, 1),
    }

def sshcert_seeds():
    import base64
    cert = ("AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIOV8L4lftgLEepfDlBBE1MLAPJypmBscWGRTR7aD7xCXAAAAICTZa3UpuRNOjkxwDTZiEB+wDXHaHJw7Cx+sKMt0cTXJ"
            "AAAAAAAAACoAAAABAAAACmFsaWNlQHRlc3QAAAARAAAABWFsaWNlAAAABHJvb3QAAAAAauAE7AAAAABsv+dLAAAAAAAAAIIAAAAVcGVybWl0LVgxMS1mb3J3YXJkaW5nAAAAAAAAABdwZXJt"
            "aXQtYWdlbnQtZm9yd2FyZGluZwAAAAAAAAAWcGVybWl0LXBvcnQtZm9yd2FyZGluZwAAAAAAAAAKcGVybWl0LXB0eQAAAAAAAAAOcGVybWl0LXVzZXItcmMAAAAAAAAAAAAAADMAAAALc3No"
            "LWVkMjU1MTkAAAAgDg7B+qzVttKUVtBB0wmzBJik+HTpsj3UaZ9KErPM3w0AAABTAAAAC3NzaC1lZDI1NTE5AAAAQFNUIYyok07eO8oQ6q3zRGK3b9FyKCykd+AsXeyvq0W8R/YjRe/wCAaa"
            "FccFEjltpecM36XuyaWepoMKkAaU4QU=")
    blob = base64.b64decode(cert)
    return {
        "cert_ed25519": b"\0" + blob,
        "cert_cut": b"\0" + blob[:len(blob) // 2],
        "key_ed25519": b"\x01ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICTZa3UpuRNOjkxwDTZiEB+wDXHaHJw7Cx+sKMt0cTXJ alice@laptop",
        "key_ecdsa": b"\x01ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBOgotK8AyjzEGK5tBo6UhI//UHAP/pvJWobredED24l2pRgPLov5wFV8ji4GC2B8lDqkXnok7pecSzEvwMEWVTM=",
        "key_cert_line": b"\x01ssh-ed25519-cert-v01@openssh.com " + cert.encode() + b" x",
        "key_bad": b"\x01ssh-ed25519 not-base64",
    }

def httpcodecs_seeds():
    import zlib
    def raw(b, level=6):
        z = zlib.compressobj(level, zlib.DEFLATED, -15)
        return z.compress(b) + z.flush()
    text = b"the quick brown fox jumps over the lazy dog " * 40
    return {
        # 0: the request head an idp, a db, a web, an mcp, a metrics and a tunnel runtime read.
        "request_get": b"\0GET /login?rd=%2F HTTP/1.1\r\nHost: auth.example.com\r\nCookie: skl_idp=a.b.c\r\n\r\n",
        "request_post": b"\0POST /token HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        "request_two": b"\0POST /a HTTP/1.1\r\nContent-Length: 3\r\n\r\nabcGET /b HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
        "request_chunked": b"\0POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "request_both": b"\0POST /a HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "request_twice": b"\0POST /a HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcde",
        "request_bare_lf": b"\0GET / HTTP/1.1\nHost: x\n\n",
        "request_fold": b"\0GET / HTTP/1.1\r\nX: a\r\n b\r\n\r\n",
        # 1: a cookie's name, a NUL, and the Cookie header it is looked for in and stripped from.
        "cookie_plain": b"\x01skl_idp\0a=1; skl_idp=tok; b=2",
        "cookie_twice": b"\x01skl_idp\0skl_idp=one;skl_idp=two; skl_idpx=3; xskl_idp=4",
        "cookie_spaced": b"\x01skl_idp\0 skl_idp =tok;\tskl_idp=t2 ; =v; skl_idp",
        # 2: a request's path as a site of files reads it.
        "path_plain": b"\x02/css/site.css",
        "path_dots": b"\x02/a/%2e%2e/%2E/b//c/",
        "path_hidden": b"\x02/.git/config",
        "path_nul": b"\x02/a%00b",
        "path_bad_escape": b"\x02/a%zz/%2",
        # 3: HPACK header blocks: indexed, a literal added to the table, a size update, a Huffman name and value.
        "hpack_indexed": b"\x03\x82\x86\x84\x41\x0fwww.example.com",
        "hpack_literal": b"\x03\x40\x0acustom-key\x0dcustom-header\xbe\xbe",
        "hpack_resize": b"\x03\x20\x3f\xe1\x01\x40\x01a\x01b",
        "hpack_huffman": b"\x03\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff",
        "hpack_long_int": b"\x03\x7f\xff\xff\xff\xff\xff\xff\xff\xff\x7f",
        "hpack_missing_entry": b"\x03\xff\x00",
        # 4: a Huffman string, and a field encoded and decoded again.
        "huffman_text": b"\x04\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff",
        "huffman_eos": b"\x04\xff\xff\xff\xff",
        "field_pair": b"\x04content-typeapplication/json; charset=utf-8",
        # 5: DEFLATE, where to cut it in two, then the stream: stored, fixed, dynamic, cut short, and a far distance.
        "inflate_stored": b"\x05\x40" + raw(b"hello, world", 0),
        "inflate_fixed": b"\x05\x80" + raw(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 1),
        "inflate_dynamic": b"\x05\x20" + raw(text, 9),
        "inflate_cut": b"\x05\x10" + raw(text, 9)[:40],
        "inflate_far": b"\x05\x01\x4b\x04\x00\x02\x82\x00",
        "inflate_no_code": b"\x05\x00\x05\xe0\x81\x08\x00\x00\x00\x00\x20\xff",
        # 6: bytes compressed and opened again.
        "round_text": b"\x06" + text[:600],
        "round_runs": b"\x07" + b"\0" * 300 + b"\xff" * 300 + bytes(range(256)),
    }

def mailsessions_seeds():
    import json
    # Byte 0 says which conversation, byte 1 whether the store answers a step late; see fuzz_mail_sessions.cpp.
    def imap(lines, signed_in=True, late=False):
        return bytes([1 if signed_in else 0, 1 if late else 0]) + b"".join(l + b"\r\n" for l in lines)
    def api(calls, late=False, using=("urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail",
                                       "urn:ietf:params:jmap:submission", "urn:ietf:params:jmap:vacationresponse",
                                       "urn:ietf:params:jmap:quota")):
        return bytes([3, 1 if late else 0]) + json.dumps({"using": list(using), "methodCalls": calls}).encode()
    def http(text, late=False):
        return bytes([2, 1 if late else 0]) + text
    A = "dQ"   # the account of user u
    basic = b"Authorization: Basic dTpw\r\n"
    msg = b"Subject: x\r\nFrom: a@example.test\r\n\r\nbody text\r\n"
    seeds = {
        # ── IMAP before the sign-in: the command reader, literals and both continuations.
        "imap_login": imap([b"a CAPABILITY", b"b LOGIN u p", b"c SELECT INBOX", b"d FETCH 1:* (FLAGS UID RFC822.SIZE)",
                            b"e LOGOUT"], False),
        "imap_login_literal": imap([b"a LOGIN {1}", b"u {1}", b"p", b"b NOOP"], False),
        "imap_login_literal_plus": imap([b"a LOGIN {1+}", b"u {1+}", b"p", b"b ID (\"name\" \"x\")"], False, True),
        "imap_authenticate": imap([b"a AUTHENTICATE PLAIN", b"AHUAcA==", b"b AUTHENTICATE LOGIN", b"dQ==", b"cA==",
                                   b"c AUTHENTICATE PLAIN AHUAcA==", b"d AUTHENTICATE XOAUTH2", b"*"], False),
        "imap_literal_too_big": imap([b"a LOGIN {99999999}", b"b LOGIN {99999999+}"], False),
        "imap_pieces": bytes([0, 1]) + b"a LOG\xffIN u\xff p\r\nb SEL\xffECT INBOX\r\n\xffc FETCH 1 BODY[]\r\n",
        "imap_bad_lines": imap([b"", b"a", b"a \"unclosed", b"a X {3}", b"abc", b"a X {abc}", b"a X [unclosed", b"* x",
                                b"a ENABLE CONDSTORE", b"a STARTTLS", b"a COMPRESS DEFLATE"], False),
        # ── IMAP signed in, INBOX selected.
        "imap_fetch_parts": imap([b"c FETCH 1:3 (BODY[] BODY[1] BODY[2.MIME] BODY[HEADER.FIELDS (FROM SUBJECT)] "
                                  b"BODY[HEADER.FIELDS.NOT (TO)] BODY[TEXT]<0.5> BINARY[2] BINARY.SIZE[1] BINARY.PEEK[1]<2.3>)",
                                  b"d FETCH 2 (ENVELOPE BODYSTRUCTURE BODY INTERNALDATE RFC822 RFC822.HEADER RFC822.TEXT)",
                                  b"e FETCH 3 FULL", b"f FETCH * FAST", b"g FETCH 1 (EMAILID THREADID MODSEQ SAVEDATE PREVIEW)"]),
        "imap_fetch_uid_changed": imap([b"c ENABLE QRESYNC", b"d UID FETCH 1:* (FLAGS) (CHANGEDSINCE 1 VANISHED)",
                                        b"e UID FETCH 4:* FLAGS", b"f FETCH 9 FLAGS", b"g FETCH 1:0 FLAGS",
                                        b"h UID FETCH 4294967295:1,2,* UID"], late=True),
        "imap_store": imap([b"c STORE 1:* +FLAGS (\\Seen $kw)", b"d UID STORE 1 -FLAGS.SILENT (\\Deleted)",
                            b"e STORE 2 (UNCHANGEDSINCE 1) FLAGS (\\Answered \\Draft kw2)", b"f STORE 1 FLAGS ()",
                            b"g STORE 3 +FLAGS ({3})"]),
        "imap_search": imap([b"c SEARCH RETURN (MIN MAX COUNT ALL SAVE) OR FROM ann NOT SUBJECT hello SINCE 1-Jan-2024 "
                             b"LARGER 10 HEADER X-Odd \"\" UID 1:* MODSEQ 1", b"d SEARCH CHARSET UTF-8 TEXT {3}", b"foo",
                             b"e UID SEARCH $", b"f SEARCH (OR (SEEN) (UNSEEN DELETED)) BEFORE 1-Jan-2030 SENTON 1-Jan-2024 "
                             b"KEYWORD kw UNKEYWORD kw BODY body BCC x CC x TO u SMALLER 99999 YOUNGER 1 OLDER 1",
                             b"g SEARCH RETURN (PARTIAL 1:2) ALL", b"h SEARCH CHARSET KOI8-R ALL", b"i SEARCH FUZZY FROM a"]),
        # FUZZY before every text key, under OR and NOT and twice over, and the RELEVANCY it scores (RFC 6203).
        "imap_search_fuzzy": imap([b"c UID SEARCH RETURN (ALL RELEVANCY) FUZZY SUBJECT reciept",
                                   b"d SEARCH OR FUZZY TEXT contsoo FUZZY BODY quartely", b"e SEARCH FUZZY FUZZY SUBJECT x",
                                   b"f SEARCH NOT FUZZY HEADER X-A koln", b"g SEARCH RETURN (RELEVANCY) ALL"]),
        "imap_sort_thread": imap([b"c SORT (REVERSE DATE SUBJECT) UTF-8 ALL", b"d THREAD REFERENCES UTF-8 ALL",
                                  b"e UID THREAD ORDEREDSUBJECT UTF-8 SEEN", b"f UID SORT (ARRIVAL FROM TO CC SIZE "
                                  b"DISPLAYFROM DISPLAYTO) US-ASCII UNDELETED", b"g SORT RETURN (COUNT) (DATE) UTF-8 ALL"],
                                 late=True),
        "imap_copy_move_expunge": imap([b"c COPY 1:2 Trash", b"d UID MOVE 1 \"Lists/dev\"", b"e EXPUNGE",
                                        b"f UID EXPUNGE 1:3", b"g COPY 1 INBOX", b"h MOVE 1:* Nowhere", b"i CLOSE",
                                        b"j EXPUNGE"]),
        "imap_append": imap([b"c APPEND INBOX (\\Seen kw) \"01-Jan-2024 10:00:00 +0000\" {%d}" % len(msg), msg,
                             b"d APPEND Drafts {%d+}" % len(msg), msg, b"e APPEND INBOX ~{3}", b"a\x00b",
                             b"f APPEND Nowhere {2}", b"xx", b"g APPEND INBOX {70000}"]),
        "imap_list": imap([b"c LIST \"\" *", b"d LIST (SUBSCRIBED SPECIAL-USE) \"\" (\"%\" \"Lists/*\") RETURN (CHILDREN "
                           b"STATUS (MESSAGES UNSEEN SIZE))", b"e LSUB \"\" %", b"f LIST \"\" \"\"",
                           b"g STATUS INBOX (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN HIGHESTMODSEQ SIZE MAILBOXID DELETED)",
                           b"h LIST \"Other Users/\" *", b"i NAMESPACE", b"j LIST \"\" \"&AOQ-*\""]),
        "imap_folders": imap([b"c CREATE \"a/b\"", b"d RENAME a/b c", b"e SUBSCRIBE c", b"f UNSUBSCRIBE c", b"g DELETE c",
                              b"h DELETE INBOX", b"i RENAME INBOX Old", b"j CREATE {3}", b"x\r\n", b"k EXAMINE Trash",
                              b"l UNSELECT", b"m SELECT Nowhere"], late=True),
        "imap_idle": imap([b"c IDLE", b"x", b"DONE", b"d IDLE", b"DONE", b"e NOOP", b"f CHECK"]),
        "imap_acl": imap([b"c GETACL INBOX", b"d SETACL INBOX v lrs", b"e MYRIGHTS INBOX", b"f LISTRIGHTS INBOX v",
                          b"g DELETEACL INBOX v", b"h SELECT \"Other Users/v/INBOX\"", b"i STORE 1 +FLAGS (\\Seen)",
                          b"j SETACL INBOX anyone +lr", b"k SETACL INBOX v -r", b"l GETACL \"Other Users/v/INBOX\""]),
        "imap_metadata": imap([b"c SETMETADATA INBOX (/private/comment \"x\" /shared/vendor/a {2}", b"hi)",
                               b"d GETMETADATA (DEPTH infinity MAXSIZE 100) INBOX (/private /shared)",
                               b"e GETMETADATA \"\" /private/comment", b"f SETMETADATA INBOX (/private/comment NIL)",
                               b"g SETMETADATA INBOX (/bad \"x\")"]),
        "imap_notify": imap([b"c NOTIFY SET (selected (MessageNew MessageExpunge FlagChange)) (personal (MailboxName "
                             b"SubscriptionChange MessageNew MessageExpunge)) (subtree (Lists) (MessageNew))",
                             b"d APPEND Trash {2}", b"xx", b"e NOOP", b"f NOTIFY NONE", b"g NOTIFY SET STATUS (inboxes (MessageNew))"]),
        "imap_qresync": imap([b"c ENABLE QRESYNC CONDSTORE UTF8=ACCEPT IMAP4rev2", b"d SELECT INBOX (QRESYNC (1001 1 1:3 (1:3 1:3)))",
                              b"e SELECT INBOX (CONDSTORE)", b"f GETQUOTAROOT INBOX", b"g GETQUOTA \"\"", b"h SETQUOTA \"\" (STORAGE 1)"]),
        # ── JMAP: whole requests as they come.
        "jmap_session": http(b"GET /.well-known/jmap HTTP/1.1\r\nHost: x\r\n" + basic + b"\r\n"
                             b"GET /jmap/session HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\n"),
        "jmap_unsigned": http(b"GET /jmap/session HTTP/1.1\r\n\r\nPOST /jmap/api HTTP/1.1\r\nAuthorization: Basic eDp5\r\n"
                              b"Content-Length: 2\r\n\r\n{}"),
        "jmap_upload_download": http(b"POST /jmap/upload/" + A.encode() + b"/ HTTP/1.1\r\n" + basic +
                                     b"Content-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"
                                     b"GET /jmap/download/" + A.encode() + b"/U1-5/a%22b%0d%0a.txt?type=text/html HTTP/1.1\r\n" +
                                     basic + b"\r\n", True),
        "jmap_eventsource": http(b"GET /jmap/eventsource?types=*&closeafter=no&ping=1 HTTP/1.1\r\n" + basic + b"\r\n"),
        "jmap_page": http(b"GET / HTTP/1.1\r\nAccept-Encoding: gzip\r\n\r\nOPTIONS /jmap/api HTTP/1.1\r\nOrigin: https://a\r\n\r\n"
                          b"GET /unsubscribe?t=x HTTP/1.0\r\n\r\n"),
        "jmap_bad_framing": http(b"POST /jmap/api HTTP/1.1\r\nContent-Length: x\r\n\r\n"),
        "jmap_chunked": http(b"POST /jmap/api HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        "jmap_pieces": bytes([2, 1]) + b"POST /jmap/api HTTP/1.1\r\n" + basic + b"Content-Length: 61\r\n\r\n{\"using\":[]"
                       b",\"methodCalls\xff\":[[\"Core/echo\",{\"a\":1},\"c0\"]]}\xffGET /jmap/session HTTP/1.1\r\n\r\n",
        # ── JMAP: the body of one API request, each method with what it takes.
        "api_echo_unknown": api([["Core/echo", {"a": [1, None, {"b": "c"}]}, "c0"], ["No/such", {}, "c1"]]),
        "api_mailbox": api([["Mailbox/get", {"accountId": A, "ids": None}, "c0"],
                            ["Mailbox/query", {"accountId": A, "filter": {"role": "inbox"}, "sort": [{"property": "name"}]}, "c1"],
                            ["Mailbox/set", {"accountId": A, "create": {"k1": {"name": "New", "parentId": None}},
                                             "update": {"#k1": {"name": "Newer", "isSubscribed": False}},
                                             "destroy": ["#k1"], "onDestroyRemoveEmails": True}, "c2"],
                            ["Mailbox/changes", {"accountId": A, "sinceState": "0"}, "c3"]]),
        "api_email_query_get": api([["Email/query", {"accountId": A, "filter": {"operator": "AND", "conditions": [
                                        {"inMailbox": "F000003e9"}, {"operator": "NOT", "conditions": [{"text": "zzz"}]},
                                        {"from": "ann", "hasKeyword": "$seen", "after": "2020-01-01T00:00:00Z", "minSize": 1}]},
                                     "sort": [{"property": "receivedAt", "isAscending": False}, {"property": "subject"}],
                                     "position": 0, "limit": 10, "calculateTotal": True, "collapseThreads": True}, "c0"],
                                    ["Email/get", {"accountId": A, "#ids": {"resultOf": "c0", "name": "Email/query", "path": "/ids"},
                                                   "properties": ["id", "blobId", "threadId", "mailboxIds", "keywords", "from", "to",
                                                                  "subject", "receivedAt", "preview", "bodyStructure", "textBody",
                                                                  "htmlBody", "attachments", "bodyValues", "headers",
                                                                  "header:Subject:asText", "header:From:asAddresses:all"],
                                                   "fetchAllBodyValues": True, "maxBodyValueBytes": 16,
                                                   "bodyProperties": ["partId", "blobId", "size", "type", "charset", "name"]}, "c1"],
                                    ["Thread/get", {"accountId": A, "#ids": {"resultOf": "c1", "name": "Email/get",
                                                                            "path": "/list/*/threadId"}}, "c2"],
                                    ["SearchSnippet/get", {"accountId": A, "filter": {"text": "line"},
                                                           "#emailIds": {"resultOf": "c0", "name": "Email/query", "path": "/ids"}}, "c3"]],
                                   late=True),
        "api_email_set": api([["Email/set", {"accountId": A, "create": {"d1": {
                                  "mailboxIds": {"F000003eb": True}, "keywords": {"$draft": True},
                                  "from": [{"name": "U", "email": "u@example.test"}], "to": [{"email": "x@example.test"}],
                                  "subject": "a\r\nb", "bodyStructure": {"type": "multipart/mixed", "subParts": [
                                      {"type": "text/plain", "partId": "t"}, {"type": "text/html", "partId": "h"}]},
                                  "bodyValues": {"t": {"value": "plain\n.\nbody"}, "h": {"value": "<b>x</b>"}},
                                  "header:X-A": " v"}}}, "c0"],
                              ["Email/set", {"accountId": A, "update": {"#d1": {"keywords/$seen": True, "mailboxIds/F000003ec": True,
                                                                               "mailboxIds/F000003eb": None}}}, "c1"],
                              ["EmailSubmission/set", {"accountId": A, "create": {"s1": {"emailId": "#d1", "identityId": "u",
                                  "envelope": {"mailFrom": {"email": "u@example.test", "parameters": {"HOLDFOR": "60"}},
                                               "rcptTo": [{"email": "x@example.test"}, {"email": "bad\r\naddr"}]}}},
                                  "onSuccessUpdateEmail": {"#s1": {"keywords/$draft": None}},
                                  "onSuccessDestroyEmail": ["#s1"]}, "c2"],
                              ["Email/set", {"accountId": A, "destroy": ["#d1", "Mnope", ""]}, "c3"],
                              ["EmailSubmission/get", {"accountId": A, "ids": []}, "c4"],
                              ["EmailSubmission/query", {"accountId": A}, "c5"]]),
        "api_import_parse": api([["Email/import", {"accountId": A, "emails": {"i1": {"blobId": "U1-5", "mailboxIds": {
                                     "F000003e9": True}, "keywords": {"k": True}, "receivedAt": "2024-01-01T00:00:00Z"}}}, "c0"],
                                 ["Email/parse", {"accountId": A, "blobIds": ["U1-5", "M0000000000000000", "x"],
                                                  "properties": ["subject", "textBody", "bodyValues"],
                                                  "fetchTextBodyValues": True}, "c1"],
                                 ["Email/changes", {"accountId": A, "sinceState": "x", "maxChanges": 1}, "c2"],
                                 ["Email/queryChanges", {"accountId": A, "sinceQueryState": "x"}, "c3"]]),
        "api_identity_vacation": api([["Identity/get", {"accountId": A}, "c0"],
                                      ["Identity/set", {"accountId": A, "update": {"u": {"name": "N", "replyTo": [
                                          {"email": "r@example.test"}], "bcc": None, "textSignature": "s", "htmlSignature": "<i>s</i>"}}}, "c1"],
                                      ["VacationResponse/get", {"accountId": A}, "c2"],
                                      ["VacationResponse/set", {"accountId": A, "update": {"singleton": {
                                          "isEnabled": True, "fromDate": "2024-01-01T00:00:00Z", "toDate": None,
                                          "subject": "away", "textBody": "gone", "htmlBody": None}}}, "c3"],
                                      ["Quota/get", {"accountId": A, "ids": None}, "c4"], ["Quota/query", {"accountId": A}, "c5"],
                                      ["Identity/changes", {"accountId": A, "sinceState": "0"}, "c6"]], late=True),
        "api_push": api([["PushSubscription/set", {"create": {"p1": {"deviceClientId": "d", "url": "https://push.example.test/x",
                              "keys": {"p256dh": "BA", "auth": "AA"}, "types": ["Email", "Mailbox"], "expires": "2030-01-01T00:00:00Z"}},
                              "update": {"#p1": {"verificationCode": "x", "types": None}}, "destroy": ["nope"]}, "c0"],
                         ["PushSubscription/get", {"ids": None}, "c1"]]),
        "api_refs_bad": api([["Email/get", {"accountId": A, "#ids": {"resultOf": "zz", "name": "Email/query", "path": "/ids"}}, "c0"],
                             ["Email/get", {"accountId": "other", "ids": ["M1"]}, "c1"],
                             ["Email/get", {"accountId": A, "ids": "not a list", "properties": [1, None]}, "c2"],
                             ["Mailbox/get", {"accountId": A, "#ids": {"resultOf": "c0", "name": "Email/get", "path": "/list/*/x/*/y"}}, "c3"],
                             "not a call", ["Email/query"], ["Email/query", [], 3]]),
    }
    seeds["api_not_json"] = bytes([3, 0]) + b"{\"using\":[\"urn:ietf:params:jmap:core\"],\"methodCalls\":[[\"Core/echo\",{},\"c0\"]"
    seeds["api_deep"] = bytes([3, 0]) + b"{\"methodCalls\":" + b"[" * 200 + b"]" * 200 + b"}"
    return seeds

def statejson_seeds():
    # A type byte (0x80 and up: none assumed), then a document as a state file or an import holds it.
    def doc(t, obj):
        return bytes([t]) + json.dumps(obj).encode()
    return {
        "server": doc(0, {"name": "s", "id": "1a2b", "type": "server", "port": 9000, "was_running": True,
                          "log_file": "/var/log/s.log", "lua_script": "/etc/s.lua", "mode": "inout",
                          "http_dir": "/srv", "origins": "a.test,b.test", "extra": {"k": "v", "q": "a\"b"}}),
        "proxy": doc(2, {"name": "p", "type": "proxy", "port": 8080, "backends": ["127.0.0.1:1", "@grp", "unix:/x"],
                         "strategy": "round-robin", "retry_count": 2, "health_path": "/h", "compress": True}),
        "cache": doc(3, {"name": "c", "type": "cache", "port": 6379, "max_memory": 1048576, "eviction": "allkeys-lru",
                         "resp_forced": True, "replicate_target": "127.0.0.1:6380"}),
        "storage": doc(4, {"name": "st", "type": "storage", "port": 9100, "dir": "/data", "replication_targets": "/t",
                           "max_bytes": 18446744073709551615, "fsync": "interval", "fsync_interval": 1.5}),
        "mqtt": doc(9, {"name": "m", "type": "mqtt", "port": 1883, "session_queue": 1000, "retained_max": 67108864,
                        "queue_max": 67108864, "max_sessions": 4294967296, "keepalive_max": 70000}),
        "mail_no_type": doc(10, {"name": "ml", "port": 25, "mail_domain": "example.test", "imap": 143}),
        "unix_listen": doc(0x80, {"name": "u", "type": "web", "listen": "unix:/run/x.sock", "bind": "::1"}),
        "escapes": bytes([0]) + b'{"name":"e\u0001\u00ff\ud83d\ude00","log_file":"a\\b\/c\n","id":"\u12"}',
        "numbers": bytes([0]) + b'{"name":"n","port":-1,"retry_count":80abc,"max_memory":-5,"fsync_interval":NaN,'
                                b'"keepalive_max":1e400,"session_queue":0x10}',
        "keys_in_values": bytes([0]) + b'{"name":"\"port\":1","note":"\"name\": \"x\"","port":7}',
        "nested": bytes([0]) + b'{"name":"d","extra":{"a":{"b":["c",{"d":"}"]}},"port":1},"backends":["]",",","\""]}',
        "duplicate_keys": bytes([0]) + b'{"name":"a","name":"b","port":1,"port":2}',
        "truncated": bytes([0]) + b'{"name":"t","backends":["a","b',
        "not_an_object": bytes([0]) + b'["name","x"]',
        "empty": bytes([0x80]) + b"{}",
        "whitespace": bytes([1]) + b' \t\n{ "name" :\r\n "w" , "port" : 5 } ',
        "deep": bytes([0]) + b'{"extra":' + b"[" * 3000 + b"]" * 3000 + b'}',
        "long_string": bytes([0]) + b'{"name":"' + b"x" * 20000 + b'"}',
    }

def editmerge_seeds():
    # A type byte, the document the runtime is restored from, a NUL, and the document imported into it.
    def seed(t, base, doc):
        enc = lambda o: o if isinstance(o, bytes) else json.dumps(o).encode()
        return bytes([t]) + enc(base) + b"\0" + enc(doc)
    server = {"name": "s", "type": "server", "port": 9000, "max_connections": 10, "rate_limit": 5, "mode": "out",
              "http_dir": "/srv", "origins": "a.test", "upstreams": ["10.0.0.1:80"], "domain": "s.test"}
    proxy = {"name": "p", "type": "proxy", "port": 8080, "backends": ["127.0.0.1:1", "@grp"], "strategy": "random",
             "health_check": 2, "health_interval": 9, "health_path": "/h", "retry_count": 2, "auth": "basic:/etc/htpasswd",
             "congestion": "reno"}
    cache = {"name": "c", "type": "cache", "port": 6379, "max_memory": 1048576, "eviction": "allkeys-lru",
             "persistent_path": "/var/c.db", "persistent_interval": 5}
    storage = {"name": "st", "type": "storage", "port": 9100, "dir": "/data", "domain": "s3.test", "max_bytes": 1024,
               "fsync": "interval", "fsync_interval": 2}
    mail = {"name": "ml", "type": "mail", "port": 25, "mail_domain": "example.test", "imap": 143, "users": "/u",
            "max_size": 1000, "dkim_selector": "k1"}
    return {
        "server_limits": seed(0, server, {"max_connections": 7, "rate_limit": 0, "idle_timeout": 30}),
        "server_mode": seed(0, server, {"mode": "in", "send_to": "sender,others", "upstreams": []}),
        "server_tls": seed(0, server, {"tls": True, "cert_path": "/c.pem", "key_path": "/k.pem", "ca_path": "/ca.pem"}),
        "server_acme": seed(0, server, {"acme_domains": "a.example.com,b.example.com", "acme_email": "x@example.com"}),
        "server_clear": seed(0, server, {"http_dir": "", "origins": "", "domain": "", "log_file": "", "bind": ""}),
        "client": seed(1, {"name": "cl", "type": "client", "target": "127.0.0.1:9", "connections": 3, "reconnect": 2},
                       {"connections": 1, "reconnect": -1, "udp": True, "mode": "out"}),
        "proxy_health": seed(2, proxy, {"health_check": 0, "health_interval": 1, "circuit_threshold": 3,
                                        "circuit_timeout": 30, "backend_timeout": 0, "retry_all": True}),
        "proxy_backends": seed(2, proxy, {"backends": ["unix:/x", "10.0.0.2:81"], "strategy": "lua", "protocol": "tcp"}),
        "proxy_mesh": seed(2, proxy, {"mesh_client_ca": "/ca", "mesh_client_cert": "/c", "mesh_client_key": "/k",
                                      "congestion": "", "redirect_https": 443, "compress": False}),
        "cache": seed(3, cache, {"max_memory": 0, "eviction": "noeviction", "cache_mode": "admin", "public": True}),
        "storage": seed(4, storage, {"anonymous": True, "domain": "", "max_bytes": 0, "website_domain": "w.test"}),
        "dns": seed(5, {"name": "d", "type": "dns", "port": 53, "zones": "/z", "rrl": 50}, {"rrl": 0, "dnssec": True}),
        "sync": seed(6, {"name": "sy", "type": "sync", "dir": "/d", "storage": "st/b", "mode": "inout"},
                     {"mode": "out", "every": 0, "exclude": "*.tmp"}),
        "idp": seed(7, {"name": "i", "type": "idp", "port": 9443, "issuer": "https://i.test"}, {"ssh_ca": 8}),
        "db": seed(8, {"name": "db", "type": "db", "port": 7000, "cache": 1048576}, {"cache": 0, "backup_keep": 0}),
        "mqtt": seed(9, {"name": "m", "type": "mqtt", "port": 1883, "ws_port": 8083},
                     {"ws_port": 0, "keepalive_max": 60, "max_packet": 1024}),
        "mail": seed(10, mail, {"imap": 0, "pop3": 110, "recipient_delimiter": "", "dmarc_policy": "reject"}),
        "tunnel": seed(11, {"name": "t", "type": "tunnel", "mode": "agent", "to": "edge.test:443"},
                       {"mode": "edge", "offer": "web=127.0.0.1:80"}),
        "metrics": seed(12, {"name": "mt", "type": "metrics", "port": 9090, "every": 10},
                        {"downsample": "", "keep": 3600, "logs": True}),
        "mcp": seed(13, {"name": "mc", "type": "mcp", "port": 7100, "tools": "read"}, {"tools": "none", "anonymous": True}),
        "web": seed(14, {"name": "w", "type": "web", "port": 8000, "root": "/srv"},
                    {"index": "home.html", "lua_pages": True, "backends": ["127.0.0.1:9000"]}),
        "listen": seed(0, server, {"listen": "unix:/run/s.sock", "port": 0}),
        "extra": seed(0, server, {"extra": {"k": "v"}}),
        "refused_typo": seed(0, server, {"max_conections": 5}),
        "refused_type": seed(2, proxy, {"type": "server", "strategy": "random"}),
        "refused_value": seed(0, server, {"max_connections": -1}),
        "refused_twice": seed(0, server, b'{"idle_timeout":5,"idle_timeout":9}'),
        "empty_base": seed(3, b"", {"max_memory": 5}),
    }

def wsreassembly_seeds():
    # A read-size byte, a --read-buffer byte (64, 128 or 192 KiB; its top bit the mqtt runtime, whose largest packet
    # is 1 KiB times one more than its low six bits), then per frame a kind and a length: 0xE0-0xE7 a short one in the
    # 16-bit form, 0xE8-0xEF in the 64-bit form, 0xF0 and up 126 + 32 * the next byte (0xF8 and up: the 64-bit form).
    # A close's length byte picks its body (0 none, 1 one byte, 2-14 fixed codes and reasons, 15 a code from two bytes).
    TEXT, BIN, FIRST_T, FIRST_B, MID, LAST, PING, PONG, CLOSE, UNMASKED, RESOP, RESBIT, BADTEXT, HUGE, JUNK = range(15)
    MQTT = 0x80
    def seed(chunk, cap, *frames):
        out = bytes([chunk, cap])
        for f in frames:
            out += bytes(f)
        return out
    return {
        "one_text": seed(0, 0, (TEXT, 5)),
        "fragments": seed(0, 0, (FIRST_T, 3), (MID, 4), (LAST, 2), (BIN, 9)),
        "control_between": seed(3, 0, (FIRST_B, 3), (PING, 4), (MID, 2), (PONG, 0), (LAST, 3)),
        "byte_at_a_time": seed(0xff, 5, (FIRST_T, 10), (PING, 125), (LAST, 10), (TEXT, 1)),
        "empty_fragments": seed(0, 0, (FIRST_T, 0), (MID, 0), (LAST, 0), (TEXT, 0), (BIN, 1)),
        "close_mid_message": seed(0, 0, (FIRST_T, 3), (CLOSE, 2), (LAST, 3)),
        "close_empty": seed(0, 0, (TEXT, 2), (CLOSE, 0)),
        "continuation_alone": seed(0, 0, (TEXT, 2), (MID, 2)),
        "message_inside_message": seed(0, 0, (FIRST_B, 2), (TEXT, 2)),
        "unmasked": seed(0, 0, (TEXT, 3), (UNMASKED, 3)),
        "reserved_opcode": seed(0, 0, (RESOP, 1)),
        "reserved_bit": seed(0, 0, (BIN, 1), (RESBIT, 1)),
        "bad_text_whole": seed(0, 0, (BADTEXT, 4)),
        "bad_text_fragmented": seed(0, 0, (FIRST_T, 2), (BADTEXT, 2)),
        "big_one_read": seed(0x40, 3, (BIN, 0xF4, 200)),
        "big_over_cap": seed(0xff, 0, (FIRST_B, 0xFF, 255), *[(MID, 0xFF, 255)] * 11, (LAST, 4)),
        "big_under_cap": seed(0xff, 2, (FIRST_B, 0xFF, 255), *[(MID, 0xFF, 255)] * 11, (LAST, 4), (TEXT, 3)),
        "many_small": seed(7, 1, *[(TEXT, i % 30) for i in range(120)]),
        "pings_only": seed(1, 0, *[(PING, 125)] * 40),
        # Lengths in the forms the RFC asks be minimal and neither runtime refuses, and ones no runtime takes.
        "len64_short": seed(0, 0, (TEXT, 0xE9), (BIN, 0xEF), (FIRST_T, 0xE3), (PING, 0xEA), (LAST, 0xEC)),
        "len16_short": seed(2, 0, (BIN, 0xE5), (FIRST_B, 0xE0), (LAST, 0xE7)),
        "len64_big": seed(0x30, 1, (BIN, 0xF8, 40), (FIRST_B, 0xFC, 3), (LAST, 0xFF, 9), (TEXT, 3)),
        "huge_past_16mib": seed(0, 0, (TEXT, 2), (HUGE, 0)),
        "huge_top_bit": seed(0xff, 0, (FIRST_B, 3), (HUGE, 1)),
        # Every Close body: the code it is answered with is the model's.
        **{"close_body_%02d" % v: seed(v * 3, 0, (TEXT, 2), (CLOSE, v) if v < 15 else (CLOSE, v, 0x0f, 0xa0))
           for v in range(16)},
        "close_code_odd": seed(0, 0, (CLOSE, 0x0f, 0x0b, 0xb9)),
        "close_inside_fragments": seed(0, 0, (FIRST_T, 4), (CLOSE, 13), (LAST, 2)),
        # MQTT over WebSocket: a CONNECT and PINGREQs cut across frames of every data opcode, pings between.
        "mqtt_connect_ping": seed(0, MQTT, (BIN, 15), (BIN, 6), (PING, 3), (BIN, 4)),
        "mqtt_cut_everywhere": seed(0xff, MQTT, *[(i % 6, 1 + i % 5) for i in range(40)], (PING, 0), (BIN, 7)),
        "mqtt_close": seed(5, MQTT, (BIN, 17), (CLOSE, 3), (BIN, 4)),
        "mqtt_unmasked": seed(0, MQTT, (BIN, 15), (UNMASKED, 2)),
        "mqtt_reserved": seed(0, MQTT, (BIN, 15), (RESBIT, 2)),
        "mqtt_huge": seed(0, MQTT, (BIN, 16), (HUGE, 1)),
        "mqtt_junk": seed(1, MQTT, (BIN, 15), (JUNK, 6, 0x30, 0x04, 0x00, 0x01, 0x74, 0x78), (BIN, 2)),
        "mqtt_len64": seed(0, MQTT, (BIN, 0xEA), (TEXT, 0xF9, 2), (PING, 0xE9)),
        "mqtt_over_bound": seed(0x40, MQTT, (BIN, 15), (BIN, 0xF8, 200)),
        "mqtt_under_bound": seed(0x40, MQTT | 0x3f, (BIN, 15), (BIN, 0xF8, 200), (BIN, 4)),
        "mqtt_pings_only": seed(3, MQTT, *[(PING, 125)] * 30),
    }

def respdispatch_seeds():
    # A read-size byte, then per command a name byte (an index into the table), an argument count and per argument a
    # pick byte (0xE0 and up: a run of the input's bytes, its length first), and a byte whose low bit upper-cases it.
    # The name bytes stand for different commands as the table grows, which a generator's input is free to do.
    import random
    rnd = random.Random(4242)
    out = {}
    for i in range(24):
        b = bytearray([rnd.randrange(256)])
        for _ in range(rnd.randrange(1, 12)):
            b.append(rnd.randrange(256))
            argc = rnd.randrange(7)
            b.append(argc)
            for _ in range(argc):
                if rnd.random() < 0.15:
                    b += bytes([0xE0 + rnd.randrange(32), rnd.randrange(40)])
                    b += bytes(rnd.randrange(256) for _ in range(rnd.randrange(12)))
                else:
                    b.append(rnd.randrange(0xE0))
            b.append(rnd.randrange(2))
        out["program_%02d" % i] = bytes(b)
    # Every name in turn with two plain arguments, so each command is reached once from the corpus alone.
    for start in range(0, 256, 32):
        b = bytearray([0])
        for n in range(start, start + 32):
            b += bytes([n, 2, n % 0xE0, (n * 7) % 0xE0, 0])
        out["every_name_%03d" % start] = bytes(b)
    return out

def sievebudget_seeds():
    # A program for the script and message generator in fuzz_sieve_budget.cpp: the message's chunk, how often the
    # subject and body repeat it and how many Received headers it has, then the statements.
    import random
    rnd = random.Random(1007)
    out = {}
    for i in range(20):
        out["program_%02d" % i] = bytes(rnd.randrange(256) for _ in range(rnd.randrange(40, 600)))
    # Long subject of stars, a body of a megabyte, many :matches.
    out["stars_long_message"] = bytes([20, 4, 4, 4, 4, 4, 255, 63, 255, 255]) + bytes([32]) + bytes([2, 0, 0, 3, 24] * 40)
    out["variables_doubling"] = bytes([2, 0, 0, 1, 1, 1, 1, 1]) + bytes([32]) + bytes([1, 0, 1, 1, 1, 2, 1, 0] * 30)
    out["includes"] = bytes([2, 0, 0, 1, 1, 1, 1, 1, 8]) + bytes([6, 6, 6, 6, 6, 6, 6, 6] * 8)
    return out

def h2client_seeds():
    import struct
    def fr(t, flags, sid, payload=b""):
        return struct.pack(">I", len(payload))[1:] + bytes([t, flags]) + struct.pack(">I", sid) + payload
    DATA, HEADERS, PRIORITY, RST, SETTINGS, PUSH, PING, GOAWAY, WU, CONT = range(10)
    ok_head = b"\x88"                                     # :status 200, indexed
    ct = b"\x0f\x10\x17application/dns-message"           # content-type, literal, never indexed
    answer = b"\x00\x00\x81\x80" + b"\x00\x01" * 2 + b"\x00" * 4
    def seed(opening, cut, body, settings=True, midway=False):
        return bytes([opening | (0x10 if settings else 0) | (0x20 if midway else 0), cut]) + body
    return {
        # One request answered whole, then two, then over CONTINUATIONs and cut into reads of a byte.
        "one": seed(1, 0, fr(HEADERS, 4, 1, ok_head + ct) + fr(DATA, 1, 1, answer)),
        "two": seed(2, 7, fr(HEADERS, 4, 3, ok_head) + fr(DATA, 1, 3, answer) + fr(HEADERS, 4, 1, ok_head) +
                    fr(DATA, 1, 1, answer)),
        "continuation": seed(1, 1, fr(HEADERS, 0, 1, ok_head) + fr(CONT, 4, 1, ct) + fr(DATA, 1, 1, answer)),
        "headers_end_stream": seed(1, 0, fr(HEADERS, 5, 1, b"\x8d")),                     # 404, no body
        "interim_then_final": seed(1, 0, fr(HEADERS, 4, 1, b"\x08\x03100") + fr(HEADERS, 4, 1, ok_head) +
                                   fr(DATA, 1, 1, answer)),
        "padded_data": seed(1, 0, fr(HEADERS, 4, 1, ok_head) + fr(DATA, 9, 1, b"\x04" + answer + b"\0" * 4)),
        "reset": seed(3, 0, fr(RST, 0, 3, struct.pack(">I", 7)) + fr(HEADERS, 4, 1, ok_head) + fr(DATA, 1, 1, answer)),
        "goaway_part": seed(3, 0, fr(GOAWAY, 0, 0, struct.pack(">II", 1, 0)) + fr(HEADERS, 5, 1, ok_head)),
        "settings_window": seed(4, 0, fr(SETTINGS, 0, 0, struct.pack(">HI", 4, 10) + struct.pack(">HI", 3, 1)) +
                                fr(WU, 0, 0, struct.pack(">I", 1000)) + fr(WU, 0, 1, struct.pack(">I", 1000)),
                                settings=False),
        "settings_bad_frame_size": seed(1, 0, fr(SETTINGS, 0, 0, struct.pack(">HI", 5, 100)), settings=False),
        "ping": seed(0, 0, fr(PING, 0, 0, b"12345678") + fr(PING, 1, 0, b"abcdefgh")),
        "push_refused": seed(1, 0, fr(PUSH, 4, 1, struct.pack(">I", 2) + ok_head)),
        "data_on_unknown": seed(1, 0, fr(DATA, 1, 9, answer)),
        "data_before_head": seed(1, 0, fr(DATA, 1, 1, answer)),
        "bad_hpack": seed(1, 0, fr(HEADERS, 5, 1, b"\xff\xff\xff\xff\xff")),
        "frame_too_long": seed(1, 0, struct.pack(">I", 0x10000)[1:] + bytes([DATA, 0]) + struct.pack(">I", 1)),
        "midway_request": seed(1, 3, fr(HEADERS, 4, 1, ok_head) + fr(DATA, 1, 1, answer) + fr(WU, 0, 0, struct.pack(">I", 5)),
                               midway=True),
        "unknown_type": seed(1, 0, fr(0x22, 0, 0, b"x") + fr(HEADERS, 5, 1, ok_head)),
    }

def h2session_seeds():
    import struct
    def fr(t, flags, sid, payload=b""):
        return struct.pack(">I", len(payload))[1:] + bytes([t, flags]) + struct.pack(">I", sid) + payload
    DATA, HEADERS, PRIORITY, RST, SETTINGS, PUSH, PING, GOAWAY, WU, CONT = range(10)
    get = b"\x82\x87\x84\x41\x01x"                       # GET https / , :authority x
    post = b"\x83\x87\x84\x41\x01x"                      # POST
    post_cl = post + b"\x5c\x015"                        # content-length: 5
    lit = lambda n, v: b"\x00" + bytes([len(n)]) + n + bytes([len(v)]) + v
    def seed(how, cut, body):
        return bytes([how, cut]) + body
    answer_len, answer_chunked, answer_interim = 0x02, 0x04, 0x06
    return {
        # The preface and SETTINGS given (bit 0), then one request of each shape and what a server answers it.
        "get": seed(1 | answer_len, 0, fr(HEADERS, 5, 1, get)),
        "get_chunked_answer": seed(1 | answer_chunked, 0, fr(WU, 0, 0, struct.pack(">I", 1 << 20)) + fr(HEADERS, 5, 1, get)),
        "get_interim": seed(1 | answer_interim, 1, fr(HEADERS, 5, 1, get) + fr(HEADERS, 5, 3, get)),
        "get_no_answer_reset": seed(1, 0, fr(HEADERS, 5, 1, get) + fr(RST, 0, 1, struct.pack(">I", 8))),
        "post_length": seed(1 | answer_len, 0, fr(HEADERS, 4, 1, post_cl) + fr(DATA, 1, 1, b"hello")),
        "post_length_short": seed(1 | answer_len, 0, fr(HEADERS, 4, 1, post_cl) + fr(DATA, 1, 1, b"hell")),
        "post_length_long": seed(1 | answer_len, 0, fr(HEADERS, 4, 1, post_cl) + fr(DATA, 0, 1, b"hello!")),
        "post_chunked": seed(1 | answer_len, 3, fr(HEADERS, 4, 1, post) + fr(DATA, 0, 1, b"abc") + fr(DATA, 0, 1) +
                             fr(DATA, 1, 1, b"def")),
        "post_padded": seed(1 | answer_len, 0, fr(HEADERS, 4, 1, post) + fr(DATA, 9, 1, b"\x03abc\0\0\0")),
        "post_bad_padding": seed(1, 0, fr(HEADERS, 4, 1, post) + fr(DATA, 9, 1, b"\x09abc")),
        "post_trailers": seed(1 | answer_len, 0, fr(HEADERS, 4, 1, post) + fr(DATA, 0, 1, b"abc") +
                              fr(HEADERS, 5, 1, lit(b"x-sum", b"1"))),
        "data_after_end": seed(1 | answer_len, 0, fr(HEADERS, 5, 1, get) + fr(DATA, 0, 1, b"late") * 3),
        "data_idle_stream": seed(1, 0, fr(DATA, 0, 5, b"x")),
        "continuation": seed(1 | answer_len, 2, fr(HEADERS, 1, 1, get[:2]) + fr(CONT, 0, 1, get[2:4]) + fr(CONT, 4, 1, get[4:])),
        "continuation_flood": seed(1, 0, fr(HEADERS, 1, 1, get) + fr(CONT, 0, 1, lit(b"a", b"b")) * 70),
        "continuation_interleaved": seed(1, 0, fr(HEADERS, 1, 1, get) + fr(PING, 0, 0, b"12345678")),
        "priority_headers": seed(1 | answer_len, 0, fr(HEADERS, 0x25, 1, b"\0\0\0\x03\x10" + get) +
                                 fr(HEADERS, 0x25, 3, b"\0\0\0\x03\x10" + get) + fr(PRIORITY, 0, 5, b"\0\0\0\x05\x10") +
                                 fr(PRIORITY, 0, 7, b"\0\0")),
        "many_streams": seed(1 | 0x40, 0, b"".join(fr(HEADERS, 4, 2 * i + 1, post) for i in range(12))),
        "rapid_reset": seed(1 | 0x40, 0, b"".join(fr(HEADERS, 5, 2 * i + 1, get) + fr(RST, 0, 2 * i + 1, b"\0\0\0\x08")
                                                  for i in range(40))),
        "host_cannot_make": seed(1 | 0x80 | answer_len, 0, b"".join(fr(HEADERS, 5, 2 * i + 1, get) for i in range(9))),
        "settings": seed(1 | answer_chunked, 0, fr(SETTINGS, 0, 0, struct.pack(">HIHIHIHI", 4, 100, 5, 20000, 1, 0, 2, 0)) +
                         fr(HEADERS, 5, 1, get) + fr(SETTINGS, 0, 0, struct.pack(">HI", 4, 0x7fffffff)) +
                         fr(WU, 0, 1, struct.pack(">I", 0x7fffffff)) + fr(SETTINGS, 1, 0)),
        "settings_bad": seed(1, 0, fr(SETTINGS, 0, 0, struct.pack(">HI", 5, 1)) ),
        "settings_window_shrinks": seed(1 | answer_chunked, 0, fr(HEADERS, 5, 1, get) +
                                        fr(SETTINGS, 0, 0, struct.pack(">HI", 4, 0)) + fr(WU, 0, 0, struct.pack(">I", 70000)) +
                                        fr(SETTINGS, 0, 0, struct.pack(">HI", 4, 65535))),
        # A stream the client widened, then an INITIAL_WINDOW_SIZE that takes it past 2^31-1: refused before any
        # window moves (libFuzzer found it left that stream past the bound).
        "settings_window_past_max": seed(1 | answer_chunked, 8, fr(HEADERS, 5, 0x15, get) +
                                         fr(WU, 0, 0x15, struct.pack(">I", 0x01780000)) +
                                         fr(SETTINGS, 0, 0, struct.pack(">HI", 4, 0x7fff0000))),
        "window_updates": seed(1 | answer_chunked, 0, fr(HEADERS, 5, 1, get) + fr(WU, 0, 0, b"\0\0\0\0") +
                               fr(WU, 0, 1, b"\0\0\0\0")),
        "window_overflow": seed(1, 0, fr(WU, 0, 0, struct.pack(">I", 0x7fffffff)) * 2),
        "pings": seed(1, 5, fr(PING, 0, 0, b"abcdefgh") * 3 + fr(PING, 1, 0, b"abcdefgh") + fr(PING, 0, 0, b"short")),
        "goaway_push_unknown": seed(1, 0, fr(0x20, 0, 0, b"??") + fr(GOAWAY, 0, 0, b"\0" * 8) + fr(PUSH, 4, 1, b"\0\0\0\x02")),
        "frame_too_long": seed(1, 0, b"\x00\x40\x01\x00\x00\x00\x00\x00\x01"),
        "bad_headers": seed(1 | answer_len, 0, fr(HEADERS, 5, 1, b"\x82\x87\x84" + lit(b"Upper", b"x")) +
                            fr(HEADERS, 5, 3, b"\x82\x87\x84" + lit(b"connection", b"close")) +
                            fr(HEADERS, 5, 5, b"\x82\x87\x84" + lit(b"a", b"b\r\nc: d")) +
                            fr(HEADERS, 5, 7, b"\x82\x87" + lit(b":path", b"/a b")) +
                            fr(HEADERS, 5, 9, b"\x82\x87\x84\x82") +
                            fr(HEADERS, 5, 11, b"\x82\x87\x84" + lit(b"content-length", b"1") + lit(b"content-length", b"1")) +
                            fr(HEADERS, 5, 13, lit(b"a", b"b") + b"\x82\x87\x84") +
                            fr(HEADERS, 5, 15, b"\x82\x87\x84" + lit(b"cookie", b"a=1") + lit(b"cookie", b"b=2") + lit(b"host", b"y"))),
        "hpack_broken": seed(1, 0, fr(HEADERS, 5, 1, b"\xff\xff\xff\xff\xff")),
        "even_and_zero_streams": seed(1, 0, fr(HEADERS, 5, 2, get) ),
        "headers_stream_zero": seed(1, 0, fr(HEADERS, 5, 0, get)),
        # No preface given: the bytes are the connection's first.
        "preface_whole": seed(answer_len, 7, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + fr(SETTINGS, 0, 0) + fr(HEADERS, 5, 1, get)),
        "preface_wrong": seed(0, 0, b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n"),
        "preface_no_settings": seed(0, 0, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + fr(PING, 0, 0, b"12345678")),
        "http1": seed(0, 0, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
    }

def decoders_seeds():
    import io, struct, tarfile, gzip, zipfile
    def u64(*v):
        return b"".join(struct.pack("<Q", x) for x in v)
    def tar_of(gz):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w", format=tarfile.PAX_FORMAT) as t:
            for name, data in (("state/a.json", b"{}"), ("state/" + "d" * 120 + "/long.txt", b"long name\n")):
                i = tarfile.TarInfo(name)
                i.size = len(data)
                t.addfile(i, io.BytesIO(data))
        # gzip's own time left at 0, so the seed is the same bytes at every run.
        return gzip.compress(b.getvalue(), mtime=0) if gz else b.getvalue()
    wide = "".join(chr(0x4E00 + i) for i in range(70)).encode()
    return {
        # 0: modified UTF-7 mailbox names.
        "utf7_rfc3501": b"\0~peter/mail/&U,BTFw-/&ZeVnLIqe-",
        "utf7_amp": b"\0A&-B",
        "utf7_astral": b"\0&2D3eAA- Smile",
        "utf7_cr": b"\0&AA0ACg-",
        "utf7_utf8": b"\0Entw\xc3\xbcrfe",
        # 1: names as A-labels and their registrable domain.
        "name_idn": b"\1M\xc3\xbcnchen.example.co.uk",
        "name_wide_label": b"\1" + wide + b".test",
        "name_many_labels": b"\1" + b"a." * 200 + b"example.com",
        "name_exception": b"\1a.www.ck",
        # 2: RFC 2047 words, quoted-printable, base64, RFC 2231.
        "mime_words": b"\2=?utf-8?B?w6TDtsO8?= =?iso-8859-1?Q?caf=E9_au_lait?=",
        "mime_iconv": b"\2=?shift_jis?B?gqCCoA==?= =?koi8-r?Q?=F0=D2=C9?=",
        "mime_qp_soft": b"\2line one=\r\n continued =41=4",
        "mime_rfc2231": b"\2name=utf-8'de'Gr%C3%BC%C3%9Fe.txt",
        "mime_rfc2231_charset": b"\2n=iso-2022-jp''%1B%24B%24%22%1B%28B",
        # 3: base64, both alphabets.
        "b64_std": b"\3aGVsbG8gd29ybGQ=",
        "b64_url": b"\3eyJhbGciOiJFUzI1NiJ9",
        "b64_stray_bits": b"\3aGVsbG8gd29ybGR=",
        # 4: %XX.
        "pct": b"\4/a%20b/%2e%2E/%zz%4+x",
        # 5: a ZIP's layout: size, directory place and size, then each file's place and compressed size.
        "zip_apart": b"\5" + u64(4000, 3000, 200, 0, 100, 200, 500, 1000, 1000),
        "zip_overlap": b"\5" + u64(4000, 3000, 200) + u64(0, 1000) * 40,
        "zip_into_directory": b"\5" + u64(4000, 3000, 200, 2900, 150),
        "zip_huge_csize": b"\5" + u64(4000, 3000, 200, 10, 0xFFFFFFFFFFFFFFF0),
        # 6: tar, plain and gzip'd, with a pax name.
        "tar_plain": b"\6" + tar_of(False),
        "tar_gzip": b"\6" + tar_of(True),
        "tar_gzip_header_flags": b"\6" + b"\x1f\x8b\x08\x1c\0\0\0\0\0\xff" + b"\x05\x00extra" + b"name\0comment\0",
    }


# ─── fuzz_doq ───────────────────────────────────────────────────────────────
# A client's stream events, [stream id][flags: 1 end, 2 unidirectional, 4 reset][length/16][bytes]; the target takes
# data[2] * 16 + 1 bytes, so each piece below is padded to that.
def _doq_event(sid, flags, piece):
    n = max(0, (len(piece) - 1 + 15) // 16)
    return bytes([sid, flags, n]) + piece + b"\0" * (n * 16 + 1 - len(piece))


def doq_seeds():
    m = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 0) + _dns_name("www.example.lab") + struct.pack("!HH", 1, 1)
    framed = struct.pack("!H", len(m)) + m
    bad_id = struct.pack("!H", len(m)) + b"\x12\x34" + m[2:]
    return {
        "whole": bytes([0, 1, (len(framed) - 1) // 16]) + framed + b"\0" * (((len(framed) - 1) // 16) * 16 + 1 - len(framed)) if (len(framed) - 1) % 16 == 0 else _doq_event(0, 1, framed),
        "split": bytes([0, 0, 0]) + framed[:1] + bytes([0, 1, 2]) + framed[1:34].ljust(33, b"\0"),
        "two_streams": _doq_event(0, 0, framed[:10]) + _doq_event(1, 0, framed[:10]) + _doq_event(0, 1, framed[10:]) + _doq_event(1, 1, framed[10:]),
        "bad_id": _doq_event(0, 1, bad_id),
        "uni": _doq_event(0, 3, framed),
        "reset": _doq_event(0, 0, framed[:5]) + bytes([0, 4, 0, 0]),
        "too_long": _doq_event(0, 0, framed + b"extra"),
        # R12: FIN in odd places -- alone after a whole message, inside the length, right after it, on a stream that
        # carried nothing, with data after it, and after two messages on one stream.
        "fin_alone": _doq_event(0, 0, framed) + _doq_event(0, 1, b""),
        "fin_in_length": _doq_event(0, 1, framed[:1]),
        "fin_after_length": _doq_event(0, 1, framed[:2]),
        "fin_empty_stream": _doq_event(4, 1, b""),
        "after_fin": _doq_event(0, 1, framed) + _doq_event(0, 0, framed),
        "two_then_fin": _doq_event(0, 0, framed + framed) + _doq_event(0, 1, b""),
    }


# ─── fuzz_quic_endpoint ─────────────────────────────────────────────────────
# Datagrams [source][length u16][bytes] to a server endpoint. The Initials are real clients' first datagrams, made by
# aioquic once (ALPN doq, SNI fuzz) and kept here as bytes, so the seeds need no QUIC library to be written.
_QUIC_INITIALS = [bytes.fromhex(h) for h in (
    "cf0000000108bd5e94cfd4f2381a08aa4b9a60bae09f190041e8a5142a3dfcabd7c4dd9e5886638cfa0d12409970128bdc4df58b0d57644107cd29f4017bdae94466e5faf6cf2a06a26368648f9477bf1c08a4947420520a11b8e66a98a84a237cd0d3229b561fc451d0c0ae89a23bc2feb0e875eb03850526621acf12afab80bd51d25fa1f350503756582fb41e4eb2767bccc74f1d11b65b5a7a85ccd029ee4c18ed86eb95bec03bb05eef99b16dc1c205c8404534e5938a5a2dee5ee7f01f84392e7f0fe3ef160d56a62d3d894fa34de1364a8f8941c60738e174b588ba64ef42985d1bd2eb44758a8d2e527d7c9321ef6be13f3ea4d56b4213aadab1b301dc0e80d7754378ffd7a7bafba5282a305f6ad594fadab57d1e8df0c8695f75125d2efb006cdf8ed7ac4533dc500df3fecd5d6c790da4760f57d5d7700f0e14675ecc6ee0f01896f5e2da173b309651bf0d1d9179fae38cb0c40e3b84be48e37163081ab5bcf52ec63aea1a627f7660fd2737b09a7902a7ab5ebff424b1315d7f4a39cefc85db4df105adb6ab117ae26cd9bc8740aed7c0a4b1cb733fed3ef7c467c82d4e2afb7ce023a2c3567fd1700a8a20126d56a81620fa680b5fdd3f633d27138071a89bccb55e1ea49b79c3bee6c529309e683cedc58c435e9184633d472a0a61c0991385dd4cae93fb8263ed2f90d5c82f27a188c40d8c1318b3c95e2616df0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "cb00000001087c8747d800da3ca90812d40630aa78eb260041e8d1229b397ffd51c03ec41c07b7a0cae643c603f559534a7afe8b394566e193d178a06ea61ac956e7c9c90fb6ddd21564ded0e05952038c9f30c67c1f9fbed9b9a28d12c625b239280409eedac0969c0cdb5323be7c255081362ad369d5872d72578c14fb588a9a8346df8ded0032479dbb64668d10cd333e0a136bb672aa990ae54e9e41d58affd1da83c5787a5fdc9345066511ad154f3158df1836d30763ba050256869dbdc6d7f51bf5f3e4fd3efcc3fc8eff4ce8a0a5eb2d71dd00f1012d65fbfe0e0aea05b47a17c028049c37c2efc816c8239cdfa66db5739bc3df5160413b97b6ae2c6873db01191ddb67309866ad97bca5c83bf93f576e4e304f62f342bfc0da435e4e5bf3dfda40838d0f525cbb8bd52eedf1aae821c478a3bbc62475a308d68482ff27f2493a716c1dcc0e2cda41157038820385dac1fc767a65d4f651f577242582ce3ad87f7d4bfaf81f6418681bc221ecfff8559a6b7b429ae4af6cf960e5ef0e8eb10ec1fe52de3e09d4502d3fd9177380b1f079456af60066fb781a2fea53cd021a7dd8b56a9cd363b08da61e73c3460c378ac0e6a1fc54d5646f943dd68b40e42f80f69bf8fed0c45ca0d6c84ffd49cd1556809b0008793e35e6a6a6fbb9c1a56a73d604b04581bd96516edf2b3874a2cc35e1a5caff156df9e52337970a199d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "c4000000010858c7c32b317f5c6608af3128f5356d7d720041e8dd05da3ec482f246c603d74fc801c8a6236806f0bc37bc6db177e41cc8b9421f4ce85a99f0e26d460a85e20a442d5eefbe3589a96e6555ab2fa8600015909b00874a48027a598748a2a96de28fface8d3dad61a12d9675ebc786bda1bb961023b95d77e8afd7a6b728580494e1ce0dcbcbf39762c0c81ea70eb6bf6b5eec854d868eac9624fc4aa3693553c92d701c6a714c1d49ed27ead7aeac5f9459e2cb8778b0b1d961d12f6ca1b5584d775eb971e9ec8c5332cb092f7160c0ffd1da0dbe64bf3f550072c889612d07568b15e38a882ca974dda374f8998628207609c56f0877e32967bfee9826abff1856072f115fadf4f3b412ad87e01a9b2a7235111f0ec583bbc54408e00bf0bdb2c659399ae54c2508fefe4e7b02fca3f8433d6338312cebef2a452685dfd5cb1b93678277336beace3cc8cbc2acb5c0a7b70ae1e6a6a8b35ee622c7ceb8e40e9d337a8919182490e52eed82228bee9497acd1f075f3dfd2ac1076341f8387db21792bad0465008ea9dc5c4a6551f46ab77ec0e94de2b1e637a6bf0f75ce70d7d250601a42c5f69dea1c74f056c252dd42f19b590bc084f72e40275cc326109b33f96021efcbfa07b25bf55e79a3bb32c7edfe4a0e49196c83985ac26551fe4198ed9fc022957767b93e3135df6f4a3410a37d9aba11d030c9a451a52f0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
    "c700000001082b5f55d15b4fdcc808b90cc48abbc7cebd0041e805c04bf25419f996c7e2a6ba4047606e6e60ac7db70cee1ed2ea9d1dc875dd2596e2f44d9ecbeb2b936d843540801bcb38ef01848eb61436ba96825d01676abbac2d3b974be9fd5302012c703f1b8307d6c6c2a5b392435bae7299323bcd31429f330bd529bf32d0c41b074c37a83d51437bde35d34f3aabed008a3b4a1c95290077888403dd6241dc5316e17719f4df5f62ba201492100c96c7169c03ae4d07da0097f7d19dbec2fb9fd5ed2d826a27919f6adfa354cec19eb632fc35e026bd38177bbfa35e7b92a0eab8f6d52a096ebc2276d81d47abfc01fdd48b065d923ea2c52538e92281f3550293ca1051cc80b27271637243400294affcbe4046785fe4c50986af4a8e630b78521393ff7e8852b9e57b94f746d028691544f64aa20436498f8bef1b78605abfe5644ab74d1ee9e31cf845aeada31f2740f965191d9c34d1db29e2ff3e32d4628ef98119ddea954b35c5809e1b48ee9b7663fdd9504c405ec0229a588e3cea2f553c94daa13bc91abfb36bde229c7716725b29b9b6069348841a66d4ebc71e094ddd24fcd926210225586d958c5508e0dcc05b92970664804c073bd85e4845d0a27002b628b5a5eabe612b6b29f322f0384f04839883f2ad37256074536968b30b2f0016a39f7aaef983a534d44b849ccb07dee2afa9b4326b0ab909a8f80000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",

)]


def _quic_dgram(who, data):
    return bytes([who]) + struct.pack("!H", len(data)) + data


def quic_seeds():
    i = _QUIC_INITIALS
    vneg = bytes([0xc0]) + bytes.fromhex("1a2a3a4a") + bytes([8]) + b"D" * 8 + bytes([8]) + b"S" * 8 + b"\0" * 1180
    short = bytes([0x40]) + b"\x00" + b"C" * 17 + b"\0" * 40
    return {
        "initial": _quic_dgram(1, i[0]),
        "initial_twice": _quic_dgram(1, i[0]) + _quic_dgram(1, i[0]),
        "flood": b"".join(_quic_dgram(n + 1, i[n]) for n in range(len(i))),
        "version_negotiation": _quic_dgram(2, vneg),
        "short_unknown": _quic_dgram(3, short),
        "initial_cut": _quic_dgram(1, i[1][:200]),
    }

# ─────────────────────────────── stream cluster ──────────────────────────────
#
# fuzz_stream_cluster: byte 0 the reader (0 nodes file, 1/7 node frame, 2 KIP-848 subscription or assignment,
# 3 transaction log record, 4 share state, 5 tier manifest, 6 --replicate list then the --replicate-key file).

def _sc_str(s):
    s = s.encode() if isinstance(s, str) else s
    return struct.pack(">h", len(s)) + s

def _sc_assignment(parts):
    b = struct.pack(">hi", 0, len(parts))
    for t, ps in parts:
        b += _sc_str(t) + struct.pack(">i", len(ps)) + b"".join(struct.pack(">i", p) for p in ps)
    return b + struct.pack(">i", -1)

def streamcluster_seeds():
    nodes = ("self a\n"
             "node a 10.0.0.1:9092 10.0.0.1:9192 rack=r1\n"
             "node b 10.0.0.2:9092 10.0.0.2:9192 rack=r2 ca=/etc/socketley/ca.pem\n"
             "node c [fd00::3]:9092 [fd00::3]:9192\n"
             "voters a b c\n"
             "key cluster 0123456789abcdef0123456789abcdef\n")
    cookie = struct.pack(">Q", 7)
    out = {
        "nodes_three": b"\x00" + nodes.encode(),
        "nodes_short_key": b"\x00self a\nnode a 127.0.0.1:9092 127.0.0.1:9192\nkey k shortsecret\n",
        "nodes_two_selves": b"\x00self a\nself b\nnode a 127.0.0.1:1 127.0.0.1:2\nkey k 0123456789abcdefXYZ\n",
        "frame_greeting": b"\x01\x00" + b"node-b\x00" + bytes(range(16)) + bytes(range(32, 64)),
        "frame_proposal": b"\x01\x01" + cookie + struct.pack(">I", 12) + b"T orders p=3",
        "frame_verdict": b"\x01\x02" + cookie + b"\x01",
        "frame_kafka_ask": b"\x01\x03" + cookie + struct.pack(">I", 10) + b"User:alice" + b"\x00" + struct.pack(">I", 4) + b"\x00\x12\x00\x03",
        "frame_beat": b"\x01\x04" + b"2 1795408982635",
        "frame_beat_answer": b"\x01\x05" + b"1795408982635 0",
        "frame_answer": b"\x01\x06" + cookie + struct.pack(">Q", 41) + struct.pack(">I", 7) + b"ok done",
        "frame_stopping": b"\x01\x07" + b"2",
        "assignment_v0": b"\x02" + _sc_assignment([("orders", [0, 1, 2]), ("payments", [5])]),
        "subscription_v1": b"\x02" + struct.pack(">hi", 1, 2) + _sc_str("orders") + _sc_str("payments") + struct.pack(">i", -1) +
                           struct.pack(">i", 1) + _sc_str("orders") + struct.pack(">ii", 1, 0),
        "txn_key": b"\x03" + struct.pack(">h", 0) + _sc_str("shop-checkout-1"),
        "txn_value": b"\x03" + struct.pack(">hqhib", 0, 1 << 50, 3, 60000, 1) + struct.pack(">i", 1) + _sc_str("orders") +
                     struct.pack(">ii", 1, 2) + struct.pack(">qq", 1795408982635, 1795408982000),
        "share_empty": b"\x04" + b"\x00" * 16,
        "manifest": b"\x05" + json.dumps({"version": 1, "topic": "orders", "topic_id": "OF7NMsBGT72KlfBATCkSGw", "partition": 0,
                                         "segments": [{"base": 0, "last": 99, "epoch": 0, "size": 16356, "max_ts": 1795408982635,
                                                       "name": "00000000000000000000-0"}]}).encode(),
        "manifest_path": b"\x05" + b'{"topic":"t","topic_id":"x","partition":0,"segments":[{"base":0,"last":1,"name":"../etc"}]}',
        "mirrors": b"\x06" + b"branch=10.0.0.9:9092,dr=[fd00::9]:9093\nbranch mechanism=SCRAM-SHA-512 user=hq password=pa#ss tls=true\n"
                   b"# a comment\ndr user=u password=p ca=/etc/ca.pem\n",
        "mirrors_typo": b"\x06" + b"branch=10.0.0.9:9092\nbranch pasword=topsecretvalue1\n",
        # A key that spells words of a refusal's own wording ("host:port, as"): the fuzzer's finding of 2026-11-23,
        # the oracle's, not the parser's -- a refusal is judged on the file with its keys' bytes marked.
        "nodes_key_spells_refusal": bytes.fromhex("0073656c6620210a6e6f6465206120ff7b225c5cffffffffffffffffffffffffffffffffffffffffffffffffffffff3235342e302e203132372e302e342e313a393139320a6b6579206b2073743a706f72742c20617320ff7b225c5cffffffffffffffff0a6b6579206b2073686f72747365637265faffffff740a206130202e343536370100000038390a6b6579206b20303738396162633a320a6b6579206b2030313233343536370100000038390a6b6579206b207373776f72643d5a0a"),
        "nodes_key_words": b"\x00self a\nnode a 10.0.0.1:9092 bad-address\nkey k host:port,\n",
    }
    return out


def sqlpgwire_seeds():
    # fuzz_sql_pg_wire_ops: byte 0 & 3 = 0 a client's messages, 1 a server's, 2 a startup packet, 3 fields NUL-split
    # into builders; byte 1 where the streams are cut.
    import struct

    def m(t, body):
        return t + struct.pack(">I", 4 + len(body)) + body

    def be(v):
        return struct.pack(">I", v)

    front = (m(b"Q", b"SELECT 1\0") + m(b"P", b"s1\0SELECT $1\0\0\x01" + be(23)) +
             m(b"B", b"\0s1\0\0\x01\0\x01\0\x01" + be(1) + b"7\0\0") + m(b"D", b"Ps1\0") +
             m(b"E", b"\0" + be(0)) + m(b"C", b"Ss1\0") + m(b"S", b"") + m(b"H", b"") + m(b"X", b""))
    back = (m(b"R", be(10) + b"SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0") + m(b"R", be(0)) +
            m(b"S", b"server_version\x0018.1\0") + m(b"K", be(42) + b"abcd") + m(b"Z", b"I") +
            m(b"1", b"") + m(b"2", b"") + m(b"T", b"\0\x01a\0" + b"\0" * 18) + m(b"D", b"\0\x01" + be(1) + b"1") +
            m(b"C", b"SELECT 1\0") + m(b"N", b"SNOTICE\0C00000\0Mhi\0\0") +
            m(b"E", b"SERROR\0VERROR\0C42P01\0Mno such table\0P8\0\0") + m(b"A", be(7) + b"jobs\0done\0") +
            m(b"Z", b"E"))
    startup = b"user\0alice\0database\0app\0application_name\0psql\0\0"
    return {
        "front_whole": b"\x00\xff" + front,
        "front_cut3": b"\x00\x02" + front,
        "front_bad_len": b"\x00\x05" + b"Q\0\0\0\x02" + front,
        "front_nul_missing": b"\x00\x10" + m(b"Q", b"SELECT 1") + m(b"P", b"s1\0SELECT 1\0\0\x02"),
        "back_whole": b"\x01\xff" + back,
        "back_cut1": b"\x01\x00" + back,
        "back_long_key": b"\x01\x10" + m(b"K", be(1) + b"k" * 300) + m(b"C", b"INSERT 0 99999999999999999999\0"),
        "startup30": b"\x02\x00" + be(8 + len(startup)) + be(196608) + startup,
        "startup32": b"\x02\x00" + be(8 + len(startup)) + be(196610) + startup,
        "startup_no_end": b"\x02\x00" + be(8 + len(startup) - 1) + be(196608) + startup[:-1],
        "ssl": b"\x02\x00" + be(8) + be(80877103),
        "gssenc": b"\x02\x00" + be(8) + be(80877104),
        "cancel30": b"\x02\x00" + be(16) + be(80877102) + be(9) + b"abcd",
        "cancel32": b"\x02\x00" + be(44) + be(80877102) + be(9) + b"s" * 32,
        "direct_tls": b"\x02\x00\x16\x03\x01\x02\x00",
        "fields": b"\x03\x00name\0SELECT $1\0" + be(23) + b"\0rest\0x",
        "fields_kinds": b"\x0f\x00\0\0\0\0",
        "fields_startup": b"\x07\x00user\0alice\0database\0app\0options\0-c search_path=x",
    }


def sqlpglogical_seeds():
    # fuzz_sql_pg_logical_ops: byte 0 = protocol version - 1 (low two bits), bit 2 = XLogData bodies; then messages,
    # each a two-byte big-endian length and its bytes.
    import struct

    def be16(v): return struct.pack(">H", v)
    def be32(v): return struct.pack(">I", v)
    def be64(v): return struct.pack(">Q", v)
    def c(s): return s + b"\0"
    def tup(*vals):
        t = be16(len(vals))
        for v in vals:
            t += b"n" if v is None else b"u" if v is ... else b"t" + be32(len(v)) + v
        return t
    def frame(*msgs): return b"".join(be16(len(m)) + m for m in msgs)
    def wrap(m): return b"w" + be64(0x16B3748) + be64(0x16B3800) + be64(815000000000000) + m

    rel = (b"R" + be32(16384) + c(b"public") + c(b"orders") + b"d" + be16(3) + b"\x01" + c(b"id") + be32(20) +
           be32(0xffffffff) + b"\x00" + c(b"status") + be32(25) + be32(0xffffffff) + b"\x00" + c(b"note") + be32(25) +
           be32(0xffffffff))
    begin = b"B" + be64(0x16B3748) + be64(815000000000000) + be32(7712)
    ins = b"I" + be32(16384) + b"N" + tup(b"42", b"new", None)
    upd = b"U" + be32(16384) + b"K" + tup(b"41", None, None) + b"N" + tup(b"42", b"paid", ...)
    dele = b"D" + be32(16384) + b"O" + tup(b"42", b"sent", b"x")
    commit = b"C" + b"\x00" + be64(0x16B3748) + be64(0x16B3778) + be64(815000000000001)
    trunc = b"T" + be32(1) + b"\x00" + be32(16384)
    msg = b"M" + b"\x01" + be64(99) + c(b"socketley") + be32(5) + b"hello"
    stream = (b"S" + be32(901) + b"\x01", b"R" + be32(901) + rel[1:], b"I" + be32(901) + ins[1:], b"E",
              b"c" + be32(901) + b"\x00" + be64(1) + be64(2) + be64(3))
    keep = b"k" + be64(0x16B3800) + be64(815000000000002) + b"\x01"
    return {
        "tx_v4": b"\x03" + frame(begin, rel, ins, upd, dele, trunc, msg, commit),
        "tx_v1": b"\x00" + frame(begin, rel, ins, upd, commit),
        "stream_v4": b"\x03" + frame(rel, *stream),
        "wrapped_v4": b"\x07" + frame(wrap(begin), wrap(rel), wrap(ins), keep, wrap(commit)),
        "unknown_relation": b"\x03" + frame(ins, upd),
        "many_relations": b"\x03" + frame(*[b"R" + be32(i) + rel[5:] for i in range(12)], ins),
        "two_phase": b"\x03" + frame(b"b" + be64(1) + be64(2) + be64(3) + be32(77) + c(b"g"),
                                     b"P\x00" + be64(1) + be64(2) + be64(3) + be32(77) + c(b"g"),
                                     b"r\x00" + be64(1) + be64(2) + be64(3) + be64(4) + be32(77) + c(b"g")),
    }


def sqlchange_seeds():
    # fuzz_sql_change_event_ops: byte 0 bit 0 = 0 a line read, 1 a change built from the bytes (a byte of type and
    # flags, a name length and name, a value length and value, per column) written and read back.
    line = (b'{"op":"u","pos":"0/16B3748","xid":7712,"ts":1763372400123456,"db":"app","schema":"public",'
            b'"table":"orders","key":{"id":42},"before":{"id":41},"after":{"id":42,"status":"paid"},'
            b'"unchanged":["note"],"columns":[{"name":"id","type":"int8","oid":20,"key":true},'
            b'{"name":"status","type":"text","oid":25}]}')
    def col(t, name, val): return bytes([t, len(name)]) + name + bytes([len(val)]) + val
    return {
        "line_update": b"\x00" + line,
        "line_commit": b"\x00" + b'{"op":"C","pos":"0/2","xid":3,"ts":4}',
        "line_twice": b"\x00" + b'{"op":"c","op":"d","pos":"0/1","xid":1,"ts":1,"table":"t"}',
        "line_deep": b"\x00" + b'{"op":"c","pos":"0/1","xid":1,"ts":1,"table":"t","after":{"a":' + b"[" * 40 + b"]" * 40 + b"}}",
        "built_types": b"\x01" + col(0x83, b"id", b"42") + col(0x00, b"flag", b"t") + col(0x05, b"f", b"NaN") +
                       col(0x06, b"n", b"12.50") + col(0x07, b"txt", b'a"b\\') + col(0x08, b"b", b"\\x00ff"),
        "built_null_unchanged": b"\x01" + col(0x13, b"a", b"") + col(0x27, b"b", b"zz") + col(0x03, b"c", b"00"),
        "built_bytes": b"\x01" + col(0x07, b"caf\xe9", b"\xff\xfe\xc3\xa9\xed\xa0\x80") + col(0x07, b"x", b"\x00\x1f\x7f"),
    }


def sqllex_seeds():
    # fuzz_sql_lex_ops: byte 0 bit 0 the dialect (0 Postgres, 1 MySQL), the rest a statement text.
    return {
        "my-0": bytes.fromhex("0153454c45435420632046524f4d20736274657374312057484552452069643d3f"),
        "my-1": bytes.fromhex("0153454c4543542044495354494e435420632046524f4d2073627465737431205748455245206964204245545745454e203f20414e44203f204f524445522042592063"),
        "my-10": bytes.fromhex("0153454c454354202f2a2b204d41585f455845435554494f4e5f54494d45283130303029202a2f202a2046524f4d2074312c207432204c454654204a4f494e207433204f4e2074332e61203d2074322e612057484552452074312e696420494e202853454c4543542069642046524f4d20743429"),
        "my-2": bytes.fromhex("01494e5345525420494e544f2073627465737431202869642c206b2c20632c20706164292056414c5545532028302c20353032312c20273638332d31272c20273637323927292c28312c20322c202761272c2027622729"),
        "my-3": bytes.fromhex("01534554206175746f636f6d6d69743d302c20404073657373696f6e2e73716c5f6d6f64653d27414e5349272c204e414d455320757466386d623420434f4c4c41544520757466386d62345f62696e2c204078203a3d2035"),
        "my-4": bytes.fromhex("012f2a21343031303120534554204e414d45532075746638202a2f3b202f2a21353035303320534554206368617261637465725f7365745f636c69656e74203d20757466386d6234202a2f3b"),
        "my-5": bytes.fromhex("0153454c4543542053514c5f43414c435f464f554e445f524f57532077705f706f7374732e49442046524f4d2077705f706f73747320574845524520313d3120414e442077705f706f7374732e706f73745f74797065203d2027706f737427204c494d495420302c203130"),
        "my-6": bytes.fromhex("0153454c454354206061602c2022625c2263222c205f757466386d62342778272c2058276666272c20307831662c20312d2d31202320636f6d6d656e740a2046524f4d20606462602e607460204c4f434b20494e205348415245204d4f4445"),
        "my-7": bytes.fromhex("014c4f434b205441424c455320743120524541442c2074322057524954453b20554e4c4f434b205441424c45533b2053454c454354204745545f4c4f434b282761272c2031293b2053454c454354204e4558542056414c554520464f522073"),
        "my-8": bytes.fromhex("014352454154452050524f4345445552452070282920424547494e2053454c45435420313b2053454c45435420323b20454e44"),
        "my-9": bytes.fromhex("0153454c454354206120494e544f2040782c2040792046524f4d20743b2053454c454354202a2046524f4d207420494e544f204f555446494c4520272f746d702f78273b205354415254205452414e53414354494f4e2052454144204f4e4c59"),
        "pg-0": bytes.fromhex("0053454c454354206162616c616e63652046524f4d20706762656e63685f6163636f756e747320574845524520616964203d2024313b"),
        "pg-1": bytes.fromhex("0055504441544520706762656e63685f6163636f756e747320534554206162616c616e6365203d206162616c616e6365202b20243120574845524520616964203d2024323b"),
        "pg-10": bytes.fromhex("002f2a20736f636b65746c65793a20726f7574653d7072696d617279202a2f2053454c454354202a2046524f4d2061204a4f494e2062205553494e4720286964292c206320574845524520696420494e2028312c20322c203329202f2a6170703d2778272c726f7574653d2779272a2f"),
        "pg-11": bytes.fromhex("004352454154452046554e4354494f4e206628292052455455524e5320696e74204c414e47554147452073716c20424547494e2041544f4d49432053454c45435420313b2053454c45435420323b20454e44"),
        "pg-12": bytes.fromhex("0053454c454354206578747261637428796561722046524f4d207473292c20612049532044495354494e43542046524f4d20622c20783a3a6e756d657269632831302c32295b5d2046524f4d2067656e65726174655f73657269657328312c2033292067286929"),
        "pg-13": bytes.fromhex("00434f5059202853454c454354202a2046524f4d20742920544f205354444f555420574954482028464f524d41542063737629"),
        "pg-14": bytes.fromhex("005345542054494d45205a4f4e452027555443273b205345542053455353494f4e20415554484f52495a4154494f4e20626f623b20534554206d796170702e74656e616e74203d203432"),
        "pg-2": bytes.fromhex("00494e5345525420494e544f20706762656e63685f686973746f727920287469642c206269642c206169642c2064656c74612c206d74696d65292056414c554553202831322c20312c2033332c202d343030302c2043555252454e545f54494d455354414d50293b"),
        "pg-3": bytes.fromhex("00424547494e2049534f4c4154494f4e204c4556454c2053455249414c495a41424c452c2052454144204f4e4c59"),
        "pg-4": bytes.fromhex("00574954482078204153202844454c4554452046524f4d20742057484552452061203c206e6f772829202d20696e74657276616c20273120646179272052455455524e494e47202a2920494e5345525420494e544f20617263682053454c454354202a2046524f4d2078"),
        "pg-5": bytes.fromhex("00534554207365617263685f7061746820544f20222475736572222c207075626c69633b20534554204c4f43414c2073746174656d656e745f74696d656f7574203d20273573273b20524553455420414c4c3b204449534341524420414c4c"),
        "pg-6": bytes.fromhex("0053454c454354204527615c276227207c7c20552627645c30303631745c2b30303030363127207c7c202474616724783b7924746167242046524f4d204f4e4c5920732e74202f2a2061202f2a206e6573746564202a2f2063202a2f202d2d20656e64"),
        "pg-7": bytes.fromhex("004352454154452054454d50205441424c4520782041532053454c4543542070675f61647669736f72795f6c6f636b2831292c206e65787476616c282773273a3a726567636c61737329"),
        "pg-8": bytes.fromhex("004445434c415245206320435552534f52205749544820484f4c4420464f522053454c454354202a2046524f4d207420464f52204e4f204b455920555044415445204f46207420534b4950204c4f434b4544"),
        "pg-9": bytes.fromhex("004c495354454e20224f7264657273223b20554e4c495354454e202a3b204e4f544946592063682c202778273b205052455041524520702028696e74292041532053454c4543542024313a3a696e743b204c4f414420276175746f5f6578706c61696e27"),
    }


def sqlparse_seeds():
    # fuzz_sql_parse_ops: the text; statements of Postgres 18's regression SQL, of Django 5.2 and Rails 8 as Postgres
    # logged them, and refused ones.
    return {
        "s000": bytes.fromhex("2853454c454354202a2046524f4d2064697374696e63745f686173685f31204558434550542053454c454354202a2046524f4d2064697374696e63745f67726f75705f31290a2020554e494f4e20414c4c0a2853454c454354202a2046524f4d2064697374696e63745f67726f75705f31204558434550542053454c454354202a2046524f4d2064697374696e63745f686173685f3129"),
        "s001": bytes.fromhex("2873656c656374202a2066726f6d206167675f686173685f33206578636570742073656c656374202a2066726f6d206167675f67726f75705f33290a2020756e696f6e20616c6c0a2873656c656374202a2066726f6d206167675f67726f75705f33206578636570742073656c656374202a2066726f6d206167675f686173685f3329"),
        "s002": bytes.fromhex("2853454c454354202a2046524f4d2064697374696e63745f686173685f31204558434550542053454c454354202a2046524f4d2064697374696e63745f67726f75705f31290a2020554e494f4e20414c4c0a2853454c454354202a2046524f4d2064697374696e63745f67726f75705f31204558434550542053454c454354202a2046524f4d2064697374696e63745f686173685f3129"),
        "s003": bytes.fromhex("414c54455220464f524549474e205441424c452049462045584953545320646f65736e745f65786973745f66743120414c54455220434f4c554d4e2063382054595045206368617228313029"),
        "s004": bytes.fromhex("414c54455220464f524549474e205441424c45206674312041444420434f4c554d4e20633520696e74656765722044454641554c542030"),
        "s005": bytes.fromhex("414c54455220464f524549474e205441424c45206674312041444420434f4c554d4e20633620696e7465676572"),
        "s006": bytes.fromhex("414c54455220494e44455820707469665f746573745f696e6465782041545441434820504152544954494f4e20707469665f74657374325f696e646578"),
        "s007": bytes.fromhex("414c54455220494e444558206f6e656b5f756e69717565312052454e414d4520544f206174746d705f6f6e656b5f756e6971756531"),
        "s008": bytes.fromhex("616c74657220696e6465782069647870617274325f615f6964782061747461636820706172746974696f6e206964787061727432325f615f696478"),
        "s009": bytes.fromhex("414c544552204d4154455249414c495a454420564945572074657374736368656d612e616d7620534554205441424c45535041434520726567726573735f74626c7370616365"),
        "s010": bytes.fromhex("414c544552204d4154455249414c495a4544205649455720636f6d70726573736d7620414c54455220434f4c554d4e20782053455420434f4d5052455353494f4e206c7a34"),
        "s011": bytes.fromhex("414c544552204d4154455249414c495a45442056494557206d76746573745f74766d2053455420534348454d41206d76746573745f6d76736368656d61"),
        "s012": bytes.fromhex("414c54455220534348454d4120746573745f6e735f736368656d615f312052454e414d4520544f20746573745f6e735f736368656d615f72656e616d6564"),
        "s013": bytes.fromhex("414c54455220534348454d41207075625f74657374315f72656e616d65642052454e414d4520746f207075625f7465737431"),
        "s014": bytes.fromhex("414c54455220534348454d41207075625f74657374312052454e414d4520746f207075625f74657374315f72656e616d6564"),
        "s015": bytes.fromhex("414c5445522053455155454e43452073657175656e63655f7465737432205245535441525420574954482032340a2020494e4352454d454e542042592034204d415856414c5545203336204d494e56414c55452035204359434c45"),
        "s016": bytes.fromhex("414c5445522053455155454e4345206964656e746974795f64756d705f6c6f676765645f615f7365712053455420554e4c4f47474544"),
        "s017": bytes.fromhex("414c5445522053455155454e43452073657175656e63655f746573743920415320736d616c6c696e74"),
        "s018": bytes.fromhex("616c746572207461626c652069662065786973747320646f65736e745f65786973745f7461622072656e616d6520636f6c756d6e206120746f2064"),
        "s019": bytes.fromhex("616c746572207461626c652070703120616c74657220636f6c756d6e20663120736574206e6f74206e756c6c"),
        "s020": bytes.fromhex("616c746572207461626c6520666b70617274302e666b5f706172745f35362064726f7020636f6e73747261696e7420666b5f706172745f615f666b6579"),
        "s021": bytes.fromhex("616c7465722076696577206d795f6c6f636b7320726573657420286175746f76616375756d5f656e61626c656429"),
        "s022": bytes.fromhex("414c54455220564945572072775f766965773120534554202873656375726974795f62617272696572203d207472756529"),
        "s023": bytes.fromhex("616c7465722076696577206d795f6c6f636b73207265736574202873656375726974795f6261727269657229"),
        "s024": bytes.fromhex("424547494e205452414e53414354494f4e2049534f4c4154494f4e204c4556454c2053455249414c495a41424c45"),
        "s025": bytes.fromhex("626567696e207472616e73616374696f6e2069736f6c6174696f6e206c6576656c2072657065617461626c652072656164"),
        "s026": bytes.fromhex("424547494e205452414e53414354494f4e2049534f4c4154494f4e204c4556454c2053455249414c495a41424c45"),
        "s027": bytes.fromhex("636f6d6d656e74206f6e20636f6e73747261696e742061745f706172746974696f6e65645f69645f6e616d655f6b6579206f6e2061745f706172746974696f6e65642069732027706172656e7420636f6e73747261696e7427"),
        "s028": bytes.fromhex("434f4d4d454e54204f4e20494e44455820636f6d6d656e745f746573745f706b2049532027496e646578206261636b696e6720746865205052494d415259204b4559206f6620636f6d6d656e745f7465737427"),
        "s029": bytes.fromhex("636f6d6d656e74206f6e20636f6c756d6e206174616363312e222e2e2e2e2e2e2e2e70672e64726f707065642e312e2e2e2e2e2e2e2e22206973202774657374696e6727"),
        "s030": bytes.fromhex("636f70792028696e7365727420696e746f20636f7079646d6c5f74657374202874292076616c7565732028276627292072657475726e696e672069642920746f207374646f7574"),
        "s031": bytes.fromhex("636f707920636f7079746573745f666f726569676e5f7461626c652066726f6d20737464696e2028667265657a6529"),
        "s032": bytes.fromhex("434f505920636865636b5f69676e5f657272322046524f4d20535444494e205749544820286f6e5f6572726f722069676e6f72652c206c6f675f766572626f7369747920766572626f736529"),
        "s033": bytes.fromhex("43524541544520494e444558206f6e2074626c205553494e47206272696e2863312c2063322920494e434c554445202863332c20633429"),
        "s034": bytes.fromhex("43524541544520494e44455820636f6c6c6174655f74657374315f69647832204f4e20636f6c6c6174655f746573743120286220434f4c4c4154452022432229"),
        "s035": bytes.fromhex("63726561746520696e646578206a325f6964315f696478206f6e206a322028696431292077686572652069643120252031303030203d2031"),
        "s036": bytes.fromhex("435245415445204d4154455249414c495a4544205649455720686561706d76205553494e4720686561702041532053454c45435420312041532061"),
        "s037": bytes.fromhex("435245415445204d4154455249414c495a45442056494557206d6174766965775f736368656d612e6d765f6e6f6461746131202861292041530a202053454c4543542067656e65726174655f73657269657328312c203130292057495448204e4f2044415441"),
        "s038": bytes.fromhex("435245415445204d4154455249414c495a45442056494557206d76746573745f6d76322041532053454c454354202a2046524f4d206d76746573745f6d76310a2020574845524520636f6c31203d202853454c454354204c4541535428636f6c31292046524f4d206d76746573745f6d7631292057495448204e4f2044415441"),
        "s039": bytes.fromhex("435245415445204f52205245504c414345205245435552534956452056494557206e756d7320286e292041530a2020202056414c554553202831290a554e494f4e20414c4c0a2020202053454c454354206e2b312046524f4d206e756d73205748455245206e203c2036"),
        "s040": bytes.fromhex("435245415445204f52205245504c41434520564945572076696577746573742041530a0953454c45435420612046524f4d2076696577746573745f74626c2057484552452061203c3e203230"),
        "s041": bytes.fromhex("637265617465206f72207265706c61636520766965772061745f766965775f312061732073656c656374202a2c20322b32206173206d6f72652066726f6d2061745f626173655f7461626c65206274"),
        "s042": bytes.fromhex("43524541544520534348454d4120746573745f6e735f736368656d615f310a2020202020202043524541544520554e4951554520494e444558206162635f615f696478204f4e20616263202861290a0a202020202020204352454154452056494557206162635f766965772041530a202020202020202020202020202053454c45435420612b3120415320612c20622b3120415320622046524f4d206162630a0a20202020202020435245415445205441424c452061626320280a2020202020202020202020202020612073657269616c2c0a20202020202020202020202020206220696e7420554e495155450a2020202020202029"),
        "s043": bytes.fromhex("43524541544520534348454d4120746573745f6e735f736368656d615f320a202020202020204352454154452056494557206162635f766965772041532053454c45435420612046524f4d20616263"),
        "s044": bytes.fromhex("43524541544520534348454d4120415554484f52495a4154494f4e20726567726573735f6372656174655f736368656d615f726f6c650a2020435245415445205441424c4520726567726573735f6372656174655f736368656d615f726f6c652e7461622028696420696e7429"),
        "s045": bytes.fromhex("4352454154452053455155454e43452073657175656e63655f746573743820415320696e7465676572204d415856414c554520313030303030"),
        "s046": bytes.fromhex("4352454154452053455155454e43452073657175656e63655f746573747820494e4352454d454e54204259202d31205354415254203130"),
        "s047": bytes.fromhex("4352454154452053455155454e43452073657175656e63655f74657374313420415320736d616c6c696e74204d415856414c554520333237363720494e4352454d454e54202d31"),
        "s048": bytes.fromhex("435245415445205441424c452074666b703220504152544954494f4e204f462074656d706f72616c5f706172746974696f6e65645f666b5f6d6c74726e67326d6c74726e6720464f522056414c55455320494e2028275b302c3129272c20275b322c3329272c20275b342c3529272c20275b362c3729272c20275b382c3929272c20275b31302c313129272c20275b31322c313329272c20275b31342c313529272c20275b31362c313729272c20275b31382c313929272c20275b32302c323129272c20275b32322c323329272c20275b32342c3235292729"),
        "s049": bytes.fromhex("435245415445205441424c4520636f6c6c6174655f6465705f746573743120286120696e742c2062207465787420434f4c4c41544520746573743029"),
        "s050": bytes.fromhex("435245415445205441424c452073726f5f7074616220286120696e742920504152544954494f4e2042592052414e474520286129"),
        "s051": bytes.fromhex("6372656174652074656d70207461626c65206172725f706b5f74626c2028706b20696e7434207072696d617279206b65792c20663120696e745b5d29"),
        "s052": bytes.fromhex("6372656174652074656d70207461626c652063632028663120696e74207265666572656e636573207070206f6e20757064617465206e6f20616374696f6e206f6e2064656c657465206e6f20616374696f6e29"),
        "s053": bytes.fromhex("6372656174652074656d70207461626c65206f757465725f373539372028663120696e74342c20663220696e743429"),
        "s054": bytes.fromhex("6372656174652074656d70207669657720736869707065645f766965772061730a2020202073656c656374202a2066726f6d2073686970706564207768657265207474797065203d2027777427"),
        "s055": bytes.fromhex("6372656174652074656d702076696577207573657273766965772061730a53454c454354202a2046524f4d20524f57532046524f4d286765745f757365727328292c2067656e65726174655f7365726965732831302c313129292057495448204f5244494e414c495459"),
        "s056": bytes.fromhex("4352454154452054454d50205649455720706361636865766965772041530a202053454c454354202a2046524f4d2070636163686574657374"),
        "s057": bytes.fromhex("4352454154452054454d504f524152592053455155454e434520726e6766756e635f72657363616e5f73657132"),
        "s058": bytes.fromhex("4352454154452054454d504f524152592053455155454e43452073657175656e63655f746573745f74656d7031"),
        "s059": bytes.fromhex("4352454154452054454d504f524152592053455155454e434520726e6766756e635f72657363616e5f73657131"),
        "s060": bytes.fromhex("4352454154452054454d504f52415259205441424c452074656d705f7461626c6520286120696e742c20696420696e7429"),
        "s061": bytes.fromhex("6372656174652074656d706f72617279207461626c652074656d705f70617274656420286120696e742920706172746974696f6e206279206c69737420286129"),
        "s062": bytes.fromhex("4352454154452054454d504f52415259205441424c4520746d7020286120696e74205052494d415259204b455929"),
        "s063": bytes.fromhex("6372656174652074656d706f7261727920766965772076775f6f72642061732073656c656374202a2066726f6d202876616c75657320283129292076286e29206a6f696e20726f77732066726f6d28726e6766756e63742831292c726e6766756e6374283229292077697468206f7264696e616c697479206173207a28612c622c632c642c6f726429206f6e20286e3d6f726429"),
        "s064": bytes.fromhex("6372656174652074656d706f7261727920766965772076775f726e6766756e632061730a202073656c656374202a2066726f6d20726f77732066726f6d28676574726e6766756e63392831292c0a20202020202020202020202020202020202020202020676574726e6766756e63372831292041532028726e6766756e63696420696e742c20726e6766756e63737562696420696e742c20726e6766756e636e616d652074657874292c0a20202020202020202020202020202020202020202020676574726e6766756e6331283129290a2020202020202020202020202020202077697468206f7264696e616c69747920617320743128612c622c632c642c652c662c672c6e29"),
        "s065": bytes.fromhex("4352454154452054454d504f52415259205649455720767375626465706172746d656e742041530a095749544820524543555253495645207375626465706172746d656e742041530a09280a0909202d2d206e6f6e20726563757273697665207465726d0a090953454c454354202a2046524f4d206465706172746d656e74205748455245206e616d65203d202741270a0909554e494f4e20414c4c0a09092d2d20726563757273697665207465726d0a090953454c45435420642e2a2046524f4d206465706172746d656e7420415320642c207375626465706172746d656e742041532073640a090909574845524520642e706172656e745f6465706172746d656e74203d2073642e69640a09290a0953454c454354202a2046524f4d207375626465706172746d656e74"),
        "s066": bytes.fromhex("43524541544520554e4951554520494e44455820434f4e43555252454e544c5920636f6e6375725f696e64657833204f4e20636f6e6375725f6865617028663229"),
        "s067": bytes.fromhex("63726561746520756e6971756520696e64657820696e73657274636f6e666c6963746931206f6e20696e73657274636f6e666c69637428636f616c6573636528612c20302929"),
        "s068": bytes.fromhex("43524541544520554e4951554520494e44455820746573745f7265706c6963615f6964656e746974795f7061727469616c204f4e20746573745f7265706c6963615f6964656e7469747920286b6579612c206b65796229205748455245206b65796220213d20273327"),
        "s069": bytes.fromhex("43524541544520554e4c4f47474544205441424c452070675f74656d702e756e6c6f676765643320286120696e74207072696d617279206b657929"),
        "s070": bytes.fromhex("43524541544520554e4c4f47474544205441424c4520756e6c6f676765643120286120696e74207072696d617279206b657929"),
        "s071": bytes.fromhex("43524541544520554e4c4f47474544205441424c45206964656e746974795f64756d705f756e6c6f6767656420286120494e542047454e45524154454420414c57415953204153204944454e5449545929"),
        "s072": bytes.fromhex("43524541544520564945572074696d65747a5f6c6f63616c5f766965772041530a202053454c454354206631204153206461742c0a2020202020202074696d657a6f6e6528663129204153206461745f66756e632c0a202020202020206631204154204c4f43414c204153206461745f61745f6c6f63616c2c0a2020202020202066312041542054494d45205a4f4e452063757272656e745f73657474696e67282754696d655a6f6e652729204153206461745f61745f747a2c0a2020202020202066312041542054494d45205a4f4e4520494e54455256414c202730303a303027204153206461745f61745f696e740a202046524f4d2054494d45545a5f54424c0a20204f52444552204259206631"),
        "s073": bytes.fromhex("435245415445205649455720616464725f6e73702e67656e766965772041532053454c454354202a2066726f6d20616464725f6e73702e67656e7461626c65"),
        "s074": bytes.fromhex("63726561746520766965772072775f76696577342061732073656c6563742061612c2062622c2063632046524f4d2072775f7669657731"),
        "s075": bytes.fromhex("44454c4554452046524f4d205420574845524520706b204245545745454e20313020414e442032302052455455524e494e47202a"),
        "s076": bytes.fromhex("44454c4554452046524f4d20666b5f6e6f74706172746974696f6e65645f706b2057484552452062203d20313432383537"),
        "s077": bytes.fromhex("44454c4554452046524f4d206e6f5f696e6465785f636c65616e75702057484552452069203c203435"),
        "s078": bytes.fromhex("44524f5020434f4c4c4154494f4e2074657374302c20746573745f736368656d612e7465737431312c207465737435"),
        "s079": bytes.fromhex("44524f5020434f4c4c4154494f4e2074657374302c20746573745f736368656d612e7465737431312c207465737435"),
        "s080": bytes.fromhex("44524f5020434f4c4c4154494f4e2074657374302c20746573745f736368656d612e7465737431312c207465737435"),
        "s081": bytes.fromhex("44524f5020464f524549474e205441424c452066745f706172745f315f312c2066745f706172745f315f32"),
        "s082": bytes.fromhex("44524f5020464f524549474e205441424c4520666f726569676e5f736368656d612e666f726569676e5f7461626c655f31"),
        "s083": bytes.fromhex("44524f5020464f524549474e205441424c4520494620455849535453206e6f5f737563685f736368656d612e666f6f"),
        "s084": bytes.fromhex("44524f5020494e44455820434f4e43555252454e544c592022636f6e6375725f696e64657832222c2022636f6e6375725f696e6465783322"),
        "s085": bytes.fromhex("64726f7020696e64657820636f6e63757272656e746c7920746573745f70675f696e6465785f746f6173745f696e646578"),
        "s086": bytes.fromhex("64726f7020696e64657820676973745f706f696e74696478322c20676973745f706f696e74696478332c20676973745f706f696e7469647834"),
        "s087": bytes.fromhex("44524f50204d4154455249414c495a45442056494557206d765f756e7370656369666965645f7479706573"),
        "s088": bytes.fromhex("44524f50204d4154455249414c495a4544205649455720494620455849535453206e6f5f737563685f6d76"),
        "s089": bytes.fromhex("44524f50204d4154455249414c495a4544205649455720494620455849535453206e6f5f737563685f736368656d612e666f6f"),
        "s090": bytes.fromhex("494e5345525420494e544f2022617574685f67726f7570222028226e616d6522292056414c5545532028276727292052455455524e494e472022617574685f67726f7570222e22696422"),
        "s091": bytes.fromhex("414c544552205441424c452022617574685f757365722220414c54455220434f4c554d4e2022757365726e616d6522205459504520766172636861722831353029"),
        "s092": bytes.fromhex("494e5345525420494e544f202273686f705f6f726465722220282270726f647563745f6964222c2022717479222c2022706c61636564222c20226e6f746522292056414c5545532028312c20312c2027323032362d30312d30312030303a30303a30302b30303a3030273a3a74696d657374616d70747a2c204e554c4c292052455455524e494e47202273686f705f6f72646572222e22696422"),
        "s093": bytes.fromhex("494e5345525420494e544f2022646a616e676f5f636f6e74656e745f74797065222028226170705f6c6162656c222c20226d6f64656c22292053454c454354202a2046524f4d20554e4e4553542828277b73686f702c73686f702c73686f707d27293a3a766172636861725b5d2c2028277b63617465676f72792c70726f647563742c6f726465727d27293a3a766172636861725b5d292052455455524e494e472022646a616e676f5f636f6e74656e745f74797065222e22696422"),
        "s094": bytes.fromhex("494e5345525420494e544f202273686f705f70726f6475637422202822756964222c20227469746c65222c20226465736372697074696f6e222c20227072696365222c202273746f636b222c2022726174696e67222c2022616374697665222c202263726561746564222c2022646179222c20226475726174696f6e222c202264617461222c202274616773222c202263617465676f72795f696422292056414c5545532028276530653064643066363066363435336339326462386533353363643934346262273a3a757569642c202778272c2027272c20322c20302c204e554c4c2c20747275652c2027323032362d31312d33302030323a34353a35302e3230303838302b30303a3030273a3a74696d657374616d70747a2c204e554c4c2c204e554c4c2c20277b7d273a3a6a736f6e622c20277b7d273a3a76617263686172283330295b5d2c203129204f4e20434f4e464c49435428227469746c65222c202263617465676f72795f6964222920444f20555044415445205345542022707269636522203d204558434c554445442e227072696365222052455455524e494e47202273686f705f70726f64756374222e22696422"),
        "s095": bytes.fromhex("435245415445205441424c452022617574685f67726f75705f7065726d697373696f6e732220282269642220626967696e74204e4f54204e554c4c205052494d415259204b45592047454e4552415445442042592044454641554c54204153204944454e544954592c202267726f75705f69642220696e7465676572204e4f54204e554c4c2c20227065726d697373696f6e5f69642220696e7465676572204e4f54204e554c4c29"),
        "s096": bytes.fromhex("414c544552205441424c45202273686f705f70726f647563745f72656c61746564222041444420434f4e53545241494e54202273686f705f70726f647563745f72656c617465645f66726f6d5f70726f647563745f69645f746f5f70726f64755f66326564333264615f756e69712220554e4951554520282266726f6d5f70726f647563745f6964222c2022746f5f70726f647563745f69642229"),
        "s097": bytes.fromhex("414c544552205441424c45202273686f705f70726f64756374222041444420434f4e53545241494e542022756e69715f7469746c655f6361742220554e495155452028227469746c65222c202263617465676f72795f69642229"),
        "s098": bytes.fromhex("494e5345525420494e544f2022646a616e676f5f6d6967726174696f6e7322202822617070222c20226e616d65222c20226170706c69656422292056414c55455320282761757468272c2027303030345f616c7465725f757365725f757365726e616d655f6f707473272c2027323032362d31312d33302030323a34353a31382e3037373335302b30303a3030273a3a74696d657374616d70747a292052455455524e494e472022646a616e676f5f6d6967726174696f6e73222e22696422"),
        "s099": bytes.fromhex("494e5345525420494e544f2022617574685f757365722220282270617373776f7264222c20226c6173745f6c6f67696e222c202269735f737570657275736572222c2022757365726e616d65222c202266697273745f6e616d65222c20226c6173745f6e616d65222c2022656d61696c222c202269735f7374616666222c202269735f616374697665222c2022646174655f6a6f696e656422292056414c55455320282770626b6466325f7368613235362431303030303030246c42387a776f7736764d32704d466e414249353236692452676259764279416b642b45334b42527935435a7479385339326364626e72632f4a67416f63704c4771303d272c204e554c4c2c2066616c73652c2027626f62272c2027272c2027272c202762406578616d706c652e6f7267272c2066616c73652c20747275652c2027323032362d31312d33302030323a34363a30312e3731353637372b30303a3030273a3a74696d657374616d70747a292052455455524e494e472022617574685f75736572222e22696422"),
        "s100": bytes.fromhex("43524541544520494e4445582022617574685f67726f75705f6e616d655f61366561303865635f6c696b6522204f4e2022617574685f67726f7570222028226e616d652220766172636861725f7061747465726e5f6f707329"),
        "s101": bytes.fromhex("43524541544520494e444558202273686f705f63617465676f72795f706172656e745f69645f393031363236633922204f4e202273686f705f63617465676f727922202822706172656e745f69642229"),
        "s102": bytes.fromhex("435245415445205441424c452022646a616e676f5f61646d696e5f6c6f672220282269642220696e7465676572204e4f54204e554c4c205052494d415259204b45592047454e4552415445442042592044454641554c54204153204944454e544954592c2022616374696f6e5f74696d65222074696d657374616d7020776974682074696d65207a6f6e65204e4f54204e554c4c2c20226f626a6563745f6964222074657874204e554c4c2c20226f626a6563745f726570722220766172636861722832303029204e4f54204e554c4c2c2022616374696f6e5f666c61672220736d616c6c696e74204e4f54204e554c4c20434845434b202822616374696f6e5f666c616722203e3d2030292c20226368616e67655f6d657373616765222074657874204e4f54204e554c4c2c2022636f6e74656e745f747970655f69642220696e7465676572204e554c4c2c2022757365725f69642220696e7465676572204e4f54204e554c4c29"),
        "s103": bytes.fromhex("414c544552205441424c452022617574685f67726f75705f7065726d697373696f6e73222041444420434f4e53545241494e542022617574685f67726f75705f7065726d697373696f5f7065726d697373696f6e5f69645f38346335633932655f666b5f617574685f7065726d2220464f524549474e204b45592028227065726d697373696f6e5f69642229205245464552454e4345532022617574685f7065726d697373696f6e22202822696422292044454645525241424c4520494e495449414c4c59204445464552524544"),
        "s104": bytes.fromhex("435245415445205441424c452022617574685f67726f75702220282269642220696e7465676572204e4f54204e554c4c205052494d415259204b45592047454e4552415445442042592044454641554c54204153204944454e544954592c20226e616d6522207661726368617228383029204e4f54204e554c4c20554e4951554529"),
        "s105": bytes.fromhex("53454c4543542022646a616e676f5f636f6e74656e745f74797065222e226964222c2022646a616e676f5f636f6e74656e745f74797065222e226170705f6c6162656c222c2022646a616e676f5f636f6e74656e745f74797065222e226d6f64656c222046524f4d2022646a616e676f5f636f6e74656e745f7479706522205748455245202822646a616e676f5f636f6e74656e745f74797065222e226170705f6c6162656c22203d202773657373696f6e732720414e442022646a616e676f5f636f6e74656e745f74797065222e226d6f64656c2220494e20282773657373696f6e272929"),
        "s106": bytes.fromhex("494e5345525420494e544f202273686f705f70726f6475637422202822756964222c20227469746c65222c20226465736372697074696f6e222c20227072696365222c202273746f636b222c2022726174696e67222c2022616374697665222c202263726561746564222c2022646179222c20226475726174696f6e222c202264617461222c202274616773222c202263617465676f72795f696422292056414c5545532028276262363637616462316533623461663939373632356534313365333439323139273a3a757569642c202778272c2027272c20322c20302c204e554c4c2c20747275652c2027323032362d31312d33302030323a34353a33372e3339373836312b30303a3030273a3a74696d657374616d70747a2c204e554c4c2c204e554c4c2c20277b7d273a3a6a736f6e622c20277b7d273a3a76617263686172283330295b5d2c203129204f4e20434f4e464c49435428227469746c65222c202263617465676f72795f6964222920444f20555044415445205345542022707269636522203d204558434c554445442e227072696365222052455455524e494e47202273686f705f70726f64756374222e22696422"),
        "s107": bytes.fromhex("53454c454354202273686f705f70726f64756374222e226964222c202273686f705f70726f64756374222e22756964222c202273686f705f70726f64756374222e227469746c65222c202273686f705f70726f64756374222e226465736372697074696f6e222c202273686f705f70726f64756374222e227072696365222c202273686f705f70726f64756374222e2273746f636b222c202273686f705f70726f64756374222e22726174696e67222c202273686f705f70726f64756374222e22616374697665222c202273686f705f70726f64756374222e2263726561746564222c202273686f705f70726f64756374222e22646179222c202273686f705f70726f64756374222e226475726174696f6e222c202273686f705f70726f64756374222e2264617461222c202273686f705f70726f64756374222e2274616773222c202273686f705f70726f64756374222e2263617465676f72795f6964222046524f4d202273686f705f70726f6475637422205748455245204e4f5420282273686f705f70726f64756374222e22696422203d203129"),
        "s108": bytes.fromhex("43524541544520494e4445582022646a616e676f5f73657373696f6e5f6578706972655f646174655f613563363236363322204f4e2022646a616e676f5f73657373696f6e222028226578706972655f646174652229"),
        "s109": bytes.fromhex("414c544552205441424c452022646a616e676f5f61646d696e5f6c6f67222041444420434f4e53545241494e542022646a616e676f5f61646d696e5f6c6f675f757365725f69645f63353634656261365f666b5f617574685f757365725f69642220464f524549474e204b4559202822757365725f69642229205245464552454e4345532022617574685f7573657222202822696422292044454645525241424c4520494e495449414c4c59204445464552524544"),
        "s110": bytes.fromhex("53454c4543542031202b"),
        "s111": bytes.fromhex("53454c4543542027616263"),
        "s112": bytes.fromhex("53454c4543542045275c754438303027"),
        "s113": bytes.fromhex("53454c4543542031202f2a2078202f2a2079202a2f"),
        "s114": bytes.fromhex("53454c454354202828282828282828312929292929292929"),
        "s115": bytes.fromhex("53454c4543542061203d2062203d2063"),
        "s116": bytes.fromhex("56414c554553202831292c2028312c203229"),
        "s117": bytes.fromhex("53454c454354205526276421303036317427205545534341504520272127"),
        "s118": bytes.fromhex("53454c4543542024746167247824746167242c20307831462c20315f3030302c202e35652d332c204227303127"),
    }


def sqlmywire_seeds():
    # fuzz_sql_my_wire_ops: byte 0 low nibble the reader, high nibble the capabilities; packets recorded from
    # the mysql 8.0.46 client against MySQL 8.4.13 and MariaDB 11.8.10, and framing and compression cases.
    return {
        "compressed-raw": bytes.fromhex("060d000000000000090000000353454c4543542031"),
        "compressed-zlib": bytes.fromhex("062e000000941300789cedc1310d00200c00b025040708c00bd9b70f0ce0df042af8daf611d17656ae332f00000000f0dd0318d868ee"),
        "frames-mariadb-native": bytes.fromhex("005b0000000a31312e382e31302d4d6172696144422d75627532343034000400000046435b223627623700feff2d0200ff81150000000000003d0000002b727b383f75517579233d48006d7973716c5f6e61746976655f70617373776f726400e5000002000000024000004101343243363939303444334532373431323646423630334132374639463432353430343831434544393043353939334243413336443136393442314131333936439b000e0a6175746f636f6d6d6974024f4e00110974696d655f7a6f6e650653595354454d001d146368617261637465725f7365745f636c69656e7407757466386d62340021186368617261637465725f7365745f636f6e6e656374696f6e07757466386d6234001e156368617261637465725f7365745f726573756c747307757466386d6234000e0c72656469726563745f75726c000104036170700100000101270000020364656600000011404076657273696f6e5f636f6d6d656e74000cff007c000000fd0000270000200000031f6d6172696164622e6f72672062696e61727920646973747269627574696f6e07000004fe00000200000007000001000000020001002e00000100020002000000265265636f7264733a203220204475706c6963617465733a203020205761726e696e67733a20301a000001000000004000000011000f0a6175746f636f6d6d6974034f46460700000100000000000000010000010120000002036465660000000a44415441424153452829000cff0000010000fd0000270000040000030361707007000004fe0000000000000f0000010000000040000000060104"),
        "frames-mysql-sha2": bytes.fromhex("004a0000000a382e342e313300080000006f517675372f670f00ffffff0200ffdf15000000000000000000002b42615049490c3a10671f440063616368696e675f736861325f70617373776f726400020000020104c4010004012d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d494942496a414e42676b71686b6947397730424151454641414f43415138414d49494243674b4341514541727649476d364a38706d645a6c464479717535520a4944616e445942396d716b4c64654e505670414c504230484476447673635449615a4f63547a6e747347433062364f4962556961766649493159544a53544a6d0a76686362496748613130356543694e596d39717976593350716d696344794c6d5a2f674747616b774674705831734c4c3157486c33504c7a6a70714f615850700a516645677872344867327873536841547a4175693964384d3131525a4b712b59784846356c6e75632f4c5a6c656636446e5931784336416e49465131366563680a66704877646c72302f3365357a61547833794e554e5747506e444363497a5071415469694a656c572b626e557637724b39384c6e634c703253576b63336d63350a7331736d6d5666342b2b784f64586a39686f574a54772f44716c46574a57414743367153794c77722b6274386a4e7347326e674d51315766466c664a377553610a6f774944415141420a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a0f0000060000000240000000060104036170700100000101270000020364656600000011404076657273696f6e5f636f6d6d656e74000cff00545501"),
        "real-0": bytes.fromhex("010a31312e382e31302d4d6172696144422d756275323430340003000000687123545d59275400feff2d0200ff81150000000000003d00000053255b7d24382f7d4e4a684d006d7973716c5f6e61746976655f70617373776f726400"),
        "real-1": bytes.fromhex("228da2bf1900000001ff0000000000000000000000000000000000000000000000616c6963650014e7248817b8fd525642b618b2165c978c5474714a617070006d7973716c5f6e61746976655f70617373776f7264007c045f7069640731393933323439095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-10": bytes.fromhex("85036465660361707001740174017301730cff0050000000fd0000000000"),
        "real-11": bytes.fromhex("85036465660361707001740174016401640c3f001a0000000c8000060000"),
        "real-12": bytes.fromhex("328da2bf1900000001ff0000000000000000000000000000000000000000000000616c6963650014e7248817b8fd525642b618b2165c978c5474714a617070006d7973716c5f6e61746976655f70617373776f7264007c045f7069640731393933323439095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-13": bytes.fromhex("85036465660361707001740174016a016a0cff00fffffffffc9000000000"),
        "real-14": bytes.fromhex("1300000000000000"),
        "real-15": bytes.fromhex("040373656c65637420404076657273696f6e5f636f6d6d656e74206c696d69742031"),
        "real-16": bytes.fromhex("0403435245415445205441424c45204946204e4f542045584953545320742028696420424947494e54205052494d415259204b45592c20732056415243484152283230292c2064204441544554494d452836292c206a204a534f4e29"),
        "real-17": bytes.fromhex("04035245504c41434520494e544f20742056414c5545532028312c276f6e65272c27323032362d31312d33302030313a30323a30332e343536373839272c277b2261223a317d27292c28322c4e554c4c2c4e554c4c2c4e554c4c29"),
        "real-18": bytes.fromhex("0403534554206175746f636f6d6d69743d30"),
        "real-19": bytes.fromhex("04035345542040783d35"),
        "real-2": bytes.fromhex("850364656600000011404076657273696f6e5f636f6d6d656e74000cff007c000000fd0000270000"),
        "real-20": bytes.fromhex("040353454c4543542044415441424153452829"),
        "real-21": bytes.fromhex("040353454c454354202a2046524f4d2074"),
        "real-22": bytes.fromhex("0403434f4d4d4954"),
        "real-23": bytes.fromhex("628da2bf1900000001ff0000000000000000000000000000000000000000000000616c6963650014e7248817b8fd525642b618b2165c978c5474714a617070006d7973716c5f6e61746976655f70617373776f7264007c045f7069640731393933323439095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-24": bytes.fromhex("728da2bf1900000001ff0000000000000000000000000000000000000000000000616c6963650014e7248817b8fd525642b618b2165c978c5474714a617070006d7973716c5f6e61746976655f70617373776f7264007c045f7069640731393933323439095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-25": bytes.fromhex("a28da2bf1900000001ff0000000000000000000000000000000000000000000000616c6963650014e7248817b8fd525642b618b2165c978c5474714a617070006d7973716c5f6e61746976655f70617373776f7264007c045f7069640731393933323439095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-26": bytes.fromhex("b28da2bf1900000001ff0000000000000000000000000000000000000000000000616c6963650014e7248817b8fd525642b618b2165c978c5474714a617070006d7973716c5f6e61746976655f70617373776f7264007c045f7069640731393933323439095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-27": bytes.fromhex("e28da2bf1900000001ff0000000000000000000000000000000000000000000000616c6963650014e7248817b8fd525642b618b2165c978c5474714a617070006d7973716c5f6e61746976655f70617373776f7264007c045f7069640731393933323439095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-28": bytes.fromhex("f28da2bf1900000001ff0000000000000000000000000000000000000000000000616c6963650014e7248817b8fd525642b618b2165c978c5474714a617070006d7973716c5f6e61746976655f70617373776f7264007c045f7069640731393933323439095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-29": bytes.fromhex("13000000024000004101313337374435434237363633414633353438334241323641463639364335313843444334413236453944383045393531333046423643393031314535423730339b000e0a6175746f636f6d6d6974024f4e00110974696d655f7a6f6e650653595354454d001d146368617261637465725f7365745f636c69656e7407757466386d62340021186368617261637465725f7365745f636f6e6e656374696f6e07757466386d6234001e156368617261637465725f7365745f726573756c747307757466386d6234000e0c72656469726563745f75726c00010403617070"),
        "real-3": bytes.fromhex("1300000002000000"),
        "real-30": bytes.fromhex("010a382e342e313300080000006f517675372f670f00ffffff0200ffdf15000000000000000000002b42615049490c3a10671f440063616368696e675f736861325f70617373776f726400"),
        "real-31": bytes.fromhex("228da2bf1900000001ff0000000000000000000000000000000000000000000000616c69636500206e5e685d9a4ac53ca0829e9b8f2ac3421c5aa83f2f0e1f729e8884d6da5fa1936170700063616368696e675f736861325f70617373776f7264007c045f7069640731393933323230095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-32": bytes.fromhex("050364656600000011404076657273696f6e5f636f6d6d656e74000cff0054550100fd00001f0000"),
        "real-33": bytes.fromhex("1300000002400000002a0328002662373731303133652d656334392d313166312d393533362d6632373961303332303564343a39"),
        "real-34": bytes.fromhex("1300020002400000265265636f7264733a203220204475706c6963617465733a203020205761726e696e67733a20302b0329002762373731303133652d656334392d313166312d393533362d6632373961303332303564343a3130"),
        "real-35": bytes.fromhex("13000000004000000011000f0a6175746f636f6d6d6974034f4646"),
        "real-36": bytes.fromhex("1300000000000000"),
        "real-37": bytes.fromhex("05036465660000000a44415441424153452829000cff0000010000fd00001f0000"),
        "real-38": bytes.fromhex("13000000004000000006010403617070"),
        "real-39": bytes.fromhex("050364656603617070017401740269640269640c3f0014000000080350000000"),
        "real-4": bytes.fromhex("1300020002000000265265636f7264733a203220204475706c6963617465733a203020205761726e696e67733a2030"),
        "real-40": bytes.fromhex("05036465660361707001740174017301730cff0050000000fd0000000000"),
        "real-41": bytes.fromhex("05036465660361707001740174016401640c3f001a0000000c8000060000"),
        "real-42": bytes.fromhex("328da2bf1900000001ff0000000000000000000000000000000000000000000000616c69636500206e5e685d9a4ac53ca0829e9b8f2ac3421c5aa83f2f0e1f729e8884d6da5fa1936170700063616368696e675f736861325f70617373776f7264007c045f7069640731393933323230095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-43": bytes.fromhex("05036465660361707001740174016a016a0c3f00fffffffff59000000000"),
        "real-44": bytes.fromhex("1300000000000000"),
        "real-45": bytes.fromhex("4403000173656c65637420404076657273696f6e5f636f6d6d656e74206c696d69742031"),
        "real-46": bytes.fromhex("44030001435245415445205441424c45204946204e4f542045584953545320742028696420424947494e54205052494d415259204b45592c20732056415243484152283230292c2064204441544554494d452836292c206a204a534f4e29"),
        "real-47": bytes.fromhex("440300015245504c41434520494e544f20742056414c5545532028312c276f6e65272c27323032362d31312d33302030313a30323a30332e343536373839272c277b2261223a317d27292c28322c4e554c4c2c4e554c4c2c4e554c4c29"),
        "real-48": bytes.fromhex("44030001534554206175746f636f6d6d69743d30"),
        "real-49": bytes.fromhex("440300015345542040783d35"),
        "real-5": bytes.fromhex("13000000004000000011000f0a6175746f636f6d6d6974034f4646"),
        "real-50": bytes.fromhex("4403000153454c4543542044415441424153452829"),
        "real-51": bytes.fromhex("4403000153454c454354202a2046524f4d2074"),
        "real-52": bytes.fromhex("44030001434f4d4d4954"),
        "real-53": bytes.fromhex("628da2bf1900000001ff0000000000000000000000000000000000000000000000616c69636500206e5e685d9a4ac53ca0829e9b8f2ac3421c5aa83f2f0e1f729e8884d6da5fa1936170700063616368696e675f736861325f70617373776f7264007c045f7069640731393933323230095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-54": bytes.fromhex("728da2bf1900000001ff0000000000000000000000000000000000000000000000616c69636500206e5e685d9a4ac53ca0829e9b8f2ac3421c5aa83f2f0e1f729e8884d6da5fa1936170700063616368696e675f736861325f70617373776f7264007c045f7069640731393933323230095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-55": bytes.fromhex("a28da2bf1900000001ff0000000000000000000000000000000000000000000000616c69636500206e5e685d9a4ac53ca0829e9b8f2ac3421c5aa83f2f0e1f729e8884d6da5fa1936170700063616368696e675f736861325f70617373776f7264007c045f7069640731393933323230095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-56": bytes.fromhex("b28da2bf1900000001ff0000000000000000000000000000000000000000000000616c69636500206e5e685d9a4ac53ca0829e9b8f2ac3421c5aa83f2f0e1f729e8884d6da5fa1936170700063616368696e675f736861325f70617373776f7264007c045f7069640731393933323230095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-57": bytes.fromhex("e28da2bf1900000001ff0000000000000000000000000000000000000000000000616c69636500206e5e685d9a4ac53ca0829e9b8f2ac3421c5aa83f2f0e1f729e8884d6da5fa1936170700063616368696e675f736861325f70617373776f7264007c045f7069640731393933323230095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-58": bytes.fromhex("f28da2bf1900000001ff0000000000000000000000000000000000000000000000616c69636500206e5e685d9a4ac53ca0829e9b8f2ac3421c5aa83f2f0e1f729e8884d6da5fa1936170700063616368696e675f736861325f70617373776f7264007c045f7069640731393933323230095f706c6174666f726d067838365f3634035f6f73054c696e75780c5f636c69656e745f6e616d65086c69626d7973716c076f735f757365720b6a6f6e6173736368656e6b0f5f636c69656e745f76657273696f6e06382e302e34360c70726f6772616d5f6e616d65056d7973716c"),
        "real-59": bytes.fromhex("13000000024000000006010403617070"),
        "real-6": bytes.fromhex("1300000000000000"),
        "real-7": bytes.fromhex("85036465660000000a44415441424153452829000cff0000010000fd0000270000"),
        "real-8": bytes.fromhex("13000000004000000006010403617070"),
        "real-9": bytes.fromhex("850364656603617070017401740269640269640c3f0014000000080350000000"),
    }


def sqlmyauth_seeds():
    # fuzz_sql_my_auth_ops: byte 0 the case (bits 0-1), secure (2), a key (3), a cached verifier (4); then
    # a password, NUL, the exchange.
    return {
        "exchange-long": bytes.fromhex("09787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878"),
        "s00": bytes.fromhex("0070656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s01": bytes.fromhex("0170656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s02": bytes.fromhex("0270656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s03": bytes.fromhex("0370656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s04": bytes.fromhex("0470656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s05": bytes.fromhex("0570656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s06": bytes.fromhex("0670656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s07": bytes.fromhex("0770656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s08": bytes.fromhex("0870656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s09": bytes.fromhex("0970656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s10": bytes.fromhex("0a70656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s11": bytes.fromhex("0b70656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s12": bytes.fromhex("0c70656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s13": bytes.fromhex("0d70656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s14": bytes.fromhex("0e70656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s15": bytes.fromhex("0f70656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s16": bytes.fromhex("1070656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s17": bytes.fromhex("1170656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s18": bytes.fromhex("1270656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s19": bytes.fromhex("1370656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s20": bytes.fromhex("1470656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s21": bytes.fromhex("1570656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s22": bytes.fromhex("1670656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s23": bytes.fromhex("1770656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s24": bytes.fromhex("1870656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s25": bytes.fromhex("1970656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s26": bytes.fromhex("1a70656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s27": bytes.fromhex("1b70656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s28": bytes.fromhex("1c70656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s29": bytes.fromhex("1d70656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s30": bytes.fromhex("1e70656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
        "s31": bytes.fromhex("1f70656e63696c2d70617373776f72642d3031323300020400000000000000000000000000000000000000000000000000000000000000000000000000000000"),
    }


def sqlmybinlog_seeds():
    # fuzz_sql_my_binlog_ops: byte 0 the case (bits 0-1), MariaDB (2), CRC-32 (3), with byte 1 where a TABLE_MAP ends;
    # events of binlogs MySQL 8.4.13 and MariaDB 11.8.10 wrote, a TABLE_MAP and its rows, rows alone, binary JSON.
    return {
        "json_arr": bytes.fromhex("03000202000a000401000c0a000178"),
        "json_obj": bytes.fromhex("03000001000e000b00010005010061"),
        "mdb_ev0_t15": bytes.fromhex("0c004ccb0c6b0f07000000fc000000000100000100040031312e382e31302d4d6172696144422d6c6f67000000000000000000000000000000000000000000000000000000000000004ccb0c6b13380d000800120004040404120000e400041a08000000080808020000000a0a1e0000000000000a0a0a0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000041304000d0808080a0a0a0176293d7e"),
        "mdb_ev10_t23": bytes.fromhex("0c004ccb0c6b170700000084000000000000000000120000000000010011ffff010000fe01000000fbffff000000000000008000000000000002c07f439eb1fb2d99bb7c108306f8556b0cbcfb04ce7f3747b27ed50f0668c3a96c6c6f03010203050074747474740b0000007b2261223a5b312c325d7d02050155feffff020000004c1eb146"),
        "mdb_ev11_t16": bytes.fromhex("0c004ccb0c6b10070000001f0000001106000000000700000000000000be283e42"),
        "mdb_ev12_t162": bytes.fromhex("0c004ccb0c6ba2070000002a0000003b06000008000400000000000000000000000c10050000000080839484"),
        "mdb_ev13_t160": bytes.fromhex("0c004ccb0c6ba00700000038000000000000000000555044415445207479205345542076633d276e6577272057484552452069643d314851f1e6"),
        "mdb_ev14_t19": bytes.fromhex("0c004ccb0c6b1307000000ab0000000000000000001200000000000100036170700002747900110301020805f61211130a0ffefcfcfefe1012080c040603025000fe030204f701f8010101feff010101a00308fc00093ffc00092e042f0269640274690273690262690164046465633102647402747301740264640276630162027478016a016501730262740a03fc000905070301780179017a060a030161026262036363630801007e58cddc"),
        "mdb_ev15_t24": bytes.fromhex("0c004ccb0c6b1807000000d7000000000000000000120000000000010011ffff01ffff010000fe01000000fbffff000000000000008000000000000002c07f439eb1fb2d99bb7c108306f8556b0cbcfb04ce7f3747b27ed50f0668c3a96c6c6f03010203050074747474740b0000007b2261223a5b312c325d7d020501550000fe01000000fbffff000000000000008000000000000002c07f439eb1fb2d99bb7c108306f8556b0cbcfb04ce7f3747b27ed50f036e657703010203050074747474740b0000007b2261223a5b312c325d7d0205015511ef87eb"),
        "mdb_ev16_t16": bytes.fromhex("0c004ccb0c6b10070000001f0000001408000000000800000000000000cf585be5"),
        "mdb_ev17_t162": bytes.fromhex("0c004ccb0c6ba2070000002a0000003e08000008000500000000000000000000000c100500000000c3b7706f"),
        "mdb_ev18_t160": bytes.fromhex("0c004ccb0c6ba0070000003000000000000000000044454c4554452046524f4d2074792057484552452069643d32752a0366"),
        "mdb_ev19_t19": bytes.fromhex("0c004ccb0c6b1307000000ab0000000000000000001200000000000100036170700002747900110301020805f61211130a0ffefcfcfefe1012080c040603025000fe030204f701f8010101feff010101a00308fc00093ffc00092e042f0269640274690273690262690164046465633102647402747301740264640276630162027478016a016501730262740a03fc000905070301780179017a060a030161026262036363630801007e58cddc"),
        "mdb_ev1_t163": bytes.fromhex("0c004ccb0c6ba3070000001d0000001d01000000000000000000009cdd5825"),
        "mdb_ev20_t25": bytes.fromhex("0c004ccb0c6b19070000002a000000000000000000120000000000010011ffff01feffff020000006122d60e"),
        "mdb_ev21_t16": bytes.fromhex("0c004ccb0c6b10070000001f00000062090000000009000000000000002779cae6"),
        "mdb_ev2_t161": bytes.fromhex("0c004ccb0c6ba107000000260000004301000000000b0000006d62696e2e3030303030311fd63930"),
        "mdb_ev3_t162": bytes.fromhex("0c004ccb0c6ba2070000002a0000006d01000008000100000000000000000000002910050000000047ff629e"),
        "mdb_ev4_t2": bytes.fromhex("0c004ccb0c6b020700000055000000c2010000080005000000000000000300001a0000000000010100002054000000000603737464040009000900096170700043524541544520444154414241534520617070b2340b03"),
        "mdb_ev5_t162": bytes.fromhex("0c004ccb0c6ba2070000002a000000ec01000008000200000000000000000000002910050000000053d89535"),
        "mdb_ev6_t2": bytes.fromhex("0c004ccb0c6b0207000000620100004e030000000005000000000000000300002300000000000101000020540000000006037374640400090009000981060000000000000061707000435245415445205441424c452074792028696420494e5420554e5349474e4544205052494d415259204b45592c2074692054494e59494e542c20736920534d414c4c494e5420554e5349474e45442c20626920424947494e542c206420444f55424c452c206465633120444543494d414c2831322c34292c206474204441544554494d452836292c2074732054494d455354414d50283329204e554c4c2c20742054494d452832292c20646420444154452c2076632056415243484152283230292c20622042494e4152592833292c20747820544558542c206a204a534f4e2c206520454e554d282761272c276262272c2763636327292c207320534554282778272c2779272c277a27292c206274204249542839292946e6b19e"),
        "mdb_ev7_t162": bytes.fromhex("0c004ccb0c6ba2070000002a0000007803000008000300000000000000000000000c10050000000019de49a8"),
        "mdb_ev8_t160": bytes.fromhex("0c004ccb0c6ba0070000004b010000000000000000494e5345525420494e544f2074792056414c5545532028312c2d352c36353533352c2d393232333337323033363835343737353830382c2d322e32352c2d31323334353637382e313233342c27323032362d31312d33302030313a30323a30332e343536373839272c27323032362d31312d33302030313a30323a30332e313233272c272d31323a33343a35362e3738272c27323032362d31312d3330272c2768c3a96c6c6f272c5827303130323033272c277474747474272c277b2261223a5b312c325d7d272c276262272c27782c7a272c622731303130313031303127292c28322c4e554c4c2c4e554c4c2c4e554c4c2c4e554c4c2c4e554c4c2c4e554c4c2c4e554c4c2c4e554c4c2c4e554c4c2c4e554c4c2c4e554c4c2c4e554c4c2c4e554c4c2c4e554c4c2c4e554c4c2c4e554c4c29bba80ff6"),
        "mdb_ev9_t19": bytes.fromhex("0c004ccb0c6b1307000000ab0000000000000000001200000000000100036170700002747900110301020805f61211130a0ffefcfcfefe1012080c040603025000fe030204f701f8010101feff010101a00308fc00093ffc00092e042f0269640274690273690262690164046465633102647402747301740264640276630162027478016a016501730262740a03fc000905070301780179017a060a030161026262036363630801007e58cddc"),
        "mdb_map_rows10": bytes.fromhex("4d091200000000000100036170700002747900110301020805f61211130a0ffefcfcfefe1012080c040603025000fe030204f701f8010101feff010101a00308fc00093ffc00092e042f0269640274690273690262690164046465633102647402747301740264640276630162027478016a016501730262740a03fc000905070301780179017a060a03016102626203636363080100120000000000010011ffff010000fe01000000fbffff000000000000008000000000000002c07f439eb1fb2d99bb7c108306f8556b0cbcfb04ce7f3747b27ed50f0668c3a96c6c6f03010203050074747474740b0000007b2261223a5b312c325d7d02050155feffff02000000"),
        "mdb_map_rows15": bytes.fromhex("4d091200000000000100036170700002747900110301020805f61211130a0ffefcfcfefe1012080c040603025000fe030204f701f8010101feff010101a00308fc00093ffc00092e042f0269640274690273690262690164046465633102647402747301740264640276630162027478016a016501730262740a03fc000905070301780179017a060a03016102626203636363080100120000000000010011ffff01ffff010000fe01000000fbffff000000000000008000000000000002c07f439eb1fb2d99bb7c108306f8556b0cbcfb04ce7f3747b27ed50f0668c3a96c6c6f03010203050074747474740b0000007b2261223a5b312c325d7d020501550000fe01000000fbffff000000000000008000000000000002c07f439eb1fb2d99bb7c108306f8556b0cbcfb04ce7f3747b27ed50f036e657703010203050074747474740b0000007b2261223a5b312c325d7d02050155"),
        "mdb_map_rows20": bytes.fromhex("4d091200000000000100036170700002747900110301020805f61211130a0ffefcfcfefe1012080c040603025000fe030204f701f8010101feff010101a00308fc00093ffc00092e042f0269640274690273690262690164046465633102647402747301740264640276630162027478016a016501730262740a03fc000905070301780179017a060a03016102626203636363080100120000000000010011ffff01feffff02000000"),
        "my_ev0_t15": bytes.fromhex("080075ca0c6b0f010000007b0000007f00000001000400382e342e313300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000013000d0008000000000400040000006300041a08000000000000020000000a0a0a2a2a001234000a2800000137f09122"),
        "my_ev10_t16": bytes.fromhex("080076ca0c6b10010000001f000000ad0700000000b398050000000000155b452b"),
        "my_ev11_t33": bytes.fromhex("080076ca0c6b21010000004f000000fc070000000000b771013eec4911f19536f279a03205d4e21a0000000000000203000000000000000400000000000000177450ec736106fc8a051d3a0100a73e3ec4"),
        "my_ev12_t2": bytes.fromhex("080076ca0c6b0201000000530000004f08000008001b0000000000000003000026000000000000012000a04500000000060373746404ff00ff00ff0009010000000000000012ff0061707000424547494e8667be64"),
        "my_ev13_t19": bytes.fromhex("080076ca0c6b1301000000f00000003f09000000005d000000000001000361707000027479001c03010209080405f6f612121113130a0d0f0ffefe0ffcfcf5fefe10102004080c041e0a06000302005000b004fe14fe030a00020204f701f80101000101feffff0f0102a0400209fcff00033f043f063f0452026964027469027369026d69026269016601640464656331046465633202647403647430027473017402746e02646401790276630376636c0163016202766202747802626c016a01650173026274036274390a03fcff0005070301780179017a060a030161026262036363630801000c04fffffff0c3a4fa86"),
        "my_ev14_t31": bytes.fromhex("080076ca0c6b1f01000000d9030000180d000000005d0000000000010002001cffffffffffffffff0000000001000000fbffff00008000000000000000800000c03f00000000000002c07f439eb1fb2d8c149aa4350dfb38d200bc614e0999bb7c108306f8559963ff7efb6b0ccb0b04ce7f3747b2b46efb7ed50f7e0668c3a96c6c6f2c017a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a026162030102030200ff050074747474740400deadbeef480000000004004700200001002100010022000100230001000224000c3d000b3f0004010061636e7403001900050100050200000d0001000c000b0001000400006201780000000000000c4002050101550000000001000000fbffff00008000000000000000800000c03f00000000000002c07f439eb1fb2d8c149aa4350dfb38d200bc614e0999bb7c108306f8559963ff7efb6b0ccb0b04ce7f3747b2b46efb7ed50f7e036e65772c017a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a026162030102030200ff050074747474740400deadbeef1800000002030017000501000c0d000f11000374776ff6040201830002050101554e4bd0ee"),
        "my_ev15_t16": bytes.fromhex("080076ca0c6b10010000001f000000370d00000000b4980500000000003f3d292c"),
        "my_ev16_t33": bytes.fromhex("080076ca0c6b21010000004f000000860d0000000000b771013eec4911f19536f279a03205d4e31a0000000000000203000000000000000500000000000000b09450ec736106fcd6011d3a01003c2809a3"),
        "my_ev17_t2": bytes.fromhex("080076ca0c6b02010000004a000000d00d000008001b000000000000000300001d000000000000012000a04500000000060373746404ff00ff00ff0012ff0061707000424547494e026ac192"),
        "my_ev18_t19": bytes.fromhex("080076ca0c6b1301000000f0000000c00e000000005d000000000001000361707000027479001c03010209080405f6f612121113130a0d0f0ffefe0ffcfcf5fefe10102004080c041e0a06000302005000b004fe14fe030a00020204f701f80101000101feffff0f0102a0400209fcff00033f043f063f0452026964027469027369026d69026269016601640464656331046465633202647403647430027473017402746e02646401790276630376636c0163016202766202747802626c016a01650173026274036274390a03fcff0005070301780179017a060a030161026262036363630801000c04fffffff001e5cbf7"),
        "my_ev19_t32": bytes.fromhex("080076ca0c6b20010000002e000000ee0e000000005d0000000000010002001cfffffffffeffff0f020000004316905e"),
        "my_ev1_t35": bytes.fromhex("080075ca0c6b230100000047000000c600000080000100000000000000b771013eec4911f19536f279a03205d401000000000000000100000000000000df1a000000000000c3ba402b"),
        "my_ev20_t16": bytes.fromhex("080076ca0c6b10010000001f0000000d0f00000000b598050000000000c5163ef9"),
        "my_ev2_t33": bytes.fromhex("080076ca0c6b21010000004d00000013010000000001b771013eec4911f19536f279a03205d4df1a00000000000002000000000000000001000000000000000b114fec736106cb1d3a010076d1be79"),
        "my_ev3_t2": bytes.fromhex("080076ca0c6b02010000007e0000009101000004001b0000000000000003000023000000000000012000a04500000000060373746404ff00ff00ff000c016170700012ff006170700044524f50205441424c45204946204558495354532060747960202f2a2067656e65726174656420627920736572766572202a2f36da4851"),
        "my_ev4_t33": bytes.fromhex("080076ca0c6b21010000004f000000e0010000000001b771013eec4911f19536f279a03205d4e01a00000000000002010000000000000002000000000000008c1350ec736106fc4d021d3a01008375f641"),
        "my_ev5_t2": bytes.fromhex("080076ca0c6b0201000000fe010000de03000000001b0000000000000003000030000000000000012000a04500000000060373746404ff00ff00ff000c0161707000100111b29805000000000012ff00130061707000435245415445205441424c452074792028696420494e5420554e5349474e4544205052494d415259204b45592c2074692054494e59494e542c20736920534d414c4c494e5420554e5349474e45442c206d69204d454449554d494e542c20626920424947494e542c206620464c4f41542c206420444f55424c452c206465633120444543494d414c2831322c34292c206465633220444543494d414c2833302c3130292c206474204441544554494d452836292c20647430204441544554494d452c2074732054494d455354414d50283329204e554c4c2c20742054494d452832292c20746e2054494d452c20646420444154452c207920594541522c2076632056415243484152283230292c2076636c205641524348415228333030292c206320434841522835292c20622042494e4152592833292c2076622056415242494e415259283130292c20747820544558542c20626c20424c4f422c206a204a534f4e2c206520454e554d282761272c276262272c2763636327292c207320534554282778272c2779272c277a27292c206274204249542831292c20627439204249542839292940a97b84"),
        "my_ev6_t33": bytes.fromhex("080076ca0c6b21010000004f0000002d040000000000b771013eec4911f19536f279a03205d4e11a00000000000002020000000000000003000000000000005c4e50ec736106fccf031d3a0100c0730a70"),
        "my_ev7_t2": bytes.fromhex("080076ca0c6b0201000000520000007f04000008001b0000000000000003000025000000000000012000a04500000000060373746404ff00ff00ff00050653595354454d12ff0061707000424547494e50a9b5a9"),
        "my_ev8_t19": bytes.fromhex("080076ca0c6b1301000000f00000006f05000000005d000000000001000361707000027479001c03010209080405f6f612121113130a0d0f0ffefe0ffcfcf5fefe10102004080c041e0a06000302005000b004fe14fe030a00020204f701f80101000101feffff0f0102a0400209fcff00033f043f063f0452026964027469027369026d69026269016601640464656331046465633202647403647430027473017402746e02646401790276630376636c0163016202766202747802626c016a01650173026274036274390a03fcff0005070301780179017a060a030161026262036363630801000c04fffffff09cd878bf"),
        "my_ev9_t30": bytes.fromhex("080076ca0c6b1e010000001f0200008e07000000005d0000000000010002001cffffffff0000000001000000fbffff00008000000000000000800000c03f00000000000002c07f439eb1fb2d8c149aa4350dfb38d200bc614e0999bb7c108306f8559963ff7efb6b0ccb0b04ce7f3747b2b46efb7ed50f7e0668c3a96c6c6f2c017a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a026162030102030200ff050074747474740400deadbeef480000000004004700200001002100010022000100230001000224000c3d000b3f0004010061636e7403001900050100050200000d0001000c000b0001000400006201780000000000000c400205010155feffff0f02000000020d3f38"),
        "my_map_rows14": bytes.fromhex("990d5d000000000001000361707000027479001c03010209080405f6f612121113130a0d0f0ffefe0ffcfcf5fefe10102004080c041e0a06000302005000b004fe14fe030a00020204f701f80101000101feffff0f0102a0400209fcff00033f043f063f0452026964027469027369026d69026269016601640464656331046465633202647403647430027473017402746e02646401790276630376636c0163016202766202747802626c016a01650173026274036274390a03fcff0005070301780179017a060a030161026262036363630801000c04fffffff05d0000000000010002001cffffffffffffffff0000000001000000fbffff00008000000000000000800000c03f00000000000002c07f439eb1fb2d8c149aa4350dfb38d200bc614e0999bb7c108306f8559963ff7efb6b0ccb0b04ce7f3747b2b46efb7ed50f7e0668c3a96c6c6f2c017a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a026162030102030200ff050074747474740400deadbeef480000000004004700200001002100010022000100230001000224000c3d000b3f0004010061636e7403001900050100050200000d0001000c000b0001000400006201780000000000000c4002050101550000000001000000fbffff00008000000000000000800000c03f00000000000002c07f439eb1fb2d8c149aa4350dfb38d200bc614e0999bb7c108306f8559963ff7efb6b0ccb0b04ce7f3747b2b46efb7ed50f7e036e65772c017a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a026162030102030200ff050074747474740400deadbeef1800000002030017000501000c0d000f11000374776ff604020183000205010155"),
        "my_map_rows19": bytes.fromhex("990d5d000000000001000361707000027479001c03010209080405f6f612121113130a0d0f0ffefe0ffcfcf5fefe10102004080c041e0a06000302005000b004fe14fe030a00020204f701f80101000101feffff0f0102a0400209fcff00033f043f063f0452026964027469027369026d69026269016601640464656331046465633202647403647430027473017402746e02646401790276630376636c0163016202766202747802626c016a01650173026274036274390a03fcff0005070301780179017a060a030161026262036363630801000c04fffffff05d0000000000010002001cfffffffffeffff0f02000000"),
        "my_map_rows9": bytes.fromhex("990d5d000000000001000361707000027479001c03010209080405f6f612121113130a0d0f0ffefe0ffcfcf5fefe10102004080c041e0a06000302005000b004fe14fe030a00020204f701f80101000101feffff0f0102a0400209fcff00033f043f063f0452026964027469027369026d69026269016601640464656331046465633202647403647430027473017402746e02646401790276630376636c0163016202766202747802626c016a01650173026274036274390a03fcff0005070301780179017a060a030161026262036363630801000c04fffffff05d0000000000010002001cffffffff0000000001000000fbffff00008000000000000000800000c03f00000000000002c07f439eb1fb2d8c149aa4350dfb38d200bc614e0999bb7c108306f8559963ff7efb6b0ccb0b04ce7f3747b2b46efb7ed50f7e0668c3a96c6c6f2c017a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a026162030102030200ff050074747474740400deadbeef480000000004004700200001002100010022000100230001000224000c3d000b3f0004010061636e7403001900050100050200000d0001000c000b0001000400006201780000000000000c400205010155feffff0f02000000"),
        "my_rows14": bytes.fromhex("0a015d0000000000010002001cffffffffffffffff0000000001000000fbffff00008000000000000000800000c03f00000000000002c07f439eb1fb2d8c149aa4350dfb38d200bc614e0999bb7c108306f8559963ff7efb6b0ccb0b04ce7f3747b2b46efb7ed50f7e0668c3a96c6c6f2c017a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a026162030102030200ff050074747474740400deadbeef480000000004004700200001002100010022000100230001000224000c3d000b3f0004010061636e7403001900050100050200000d0001000c000b0001000400006201780000000000000c4002050101550000000001000000fbffff00008000000000000000800000c03f00000000000002c07f439eb1fb2d8c149aa4350dfb38d200bc614e0999bb7c108306f8559963ff7efb6b0ccb0b04ce7f3747b2b46efb7ed50f7e036e65772c017a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a026162030102030200ff050074747474740400deadbeef1800000002030017000501000c0d000f11000374776ff604020183000205010155"),
        "my_rows19": bytes.fromhex("0a025d0000000000010002001cfffffffffeffff0f02000000"),
        "my_rows9": bytes.fromhex("0a005d0000000000010002001cffffffff0000000001000000fbffff00008000000000000000800000c03f00000000000002c07f439eb1fb2d8c149aa4350dfb38d200bc614e0999bb7c108306f8559963ff7efb6b0ccb0b04ce7f3747b2b46efb7ed50f7e0668c3a96c6c6f2c017a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a026162030102030200ff050074747474740400deadbeef480000000004004700200001002100010022000100230001000224000c3d000b3f0004010061636e7403001900050100050200000d0001000c000b0001000400006201780000000000000c400205010155feffff0f02000000"),
    }


def sqlpgserver_seeds():
    # fuzz_sql_pg_server_ops: byte 0 & 3 the mode (0 before sign-in, 1 signed in, 2 binary to text, 3 text to binary),
    # byte 1 & 63 the piece size less one; for 2 and 3 byte 2 picks the type.
    import struct
    def m(t, body): return t + struct.pack(">I", len(body) + 4) + body
    def startup(user, extra=b""):
        body = struct.pack(">I", 196608) + b"user\0" + user + b"\0database\0app\0" + extra + b"\0"
        return struct.pack(">I", len(body) + 4) + body
    q = lambda s: m(b"Q", s + b"\0")
    sync = m(b"S", b"")
    parse = m(b"P", b"\0select $1\0" + struct.pack(">HI", 1, 23))
    bind = m(b"B", b"p\0\0" + struct.pack(">HHH", 1, 1, 1) + struct.pack(">I", 4) + struct.pack(">i", 42) + struct.pack(">HH", 1, 1))
    gs_parse = m(b"P", b"g\0select generate_series(1, 5)\0" + struct.pack(">H", 0))
    gs_bind = m(b"B", b"q\0g\0" + struct.pack(">HHH", 0, 0, 0))
    execute = lambda portal, n: m(b"E", portal + b"\0" + struct.pack(">I", n))
    return {
        "pre_startup_cleartext": b"\x00\x07" + startup(b"app") + m(b"p", b"app-pw\0") + q(b"select 1"),
        "pre_wrong_password": b"\x00\x00" + startup(b"app") + m(b"p", b"nope\0"),
        "pre_unknown_user": b"\x00\x03" + startup(b"ghost") + m(b"p", b"n,,n=,r=abc\0"),
        "pre_ssl_then_startup": b"\x00\x00" + struct.pack(">II", 8, 80877103) + startup(b"app"),
        "pre_gssenc": b"\x00\x00" + struct.pack(">II", 8, 80877104) + startup(b"app"),
        "pre_cancel": b"\x00\x00" + struct.pack(">IIII", 16, 80877102, 1, 2),
        "pre_v32": b"\x00\x0f" + startup(b"app", b"_pq_.x\0y\0").replace(struct.pack(">I", 196608), struct.pack(">I", 196611)),
        "in_simple": b"\x01\x05" + q(b"select 1; select 2") + q(b"") + q(b"select * from nope"),
        "in_tx": b"\x01\x3f" + q(b"begin") + q(b"select * from nope") + q(b"select 1") + q(b"rollback"),
        "in_extended_binary": b"\x01\x02" + parse + bind + m(b"D", b"Pp\0") + execute(b"p", 0) + sync,
        "in_portal_limit": b"\x01\x3f" + gs_parse + gs_bind + execute(b"q", 2) + execute(b"q", 2) + execute(b"q", 2) + sync,
        "in_copy_in": b"\x01\x3f" + q(b"copy t from stdin") + m(b"d", b"1\tone\n") + m(b"c", b""),
        "in_copy_fail": b"\x01\x3f" + q(b"copy t from stdin") + m(b"f", b"no\0") + q(b"select 1"),
        "in_copy_out": b"\x01\x3f" + q(b"copy t to stdout"),
        "in_slow": b"\x01\x03" + q(b"slow") + q(b"select 1"),
        "in_close": b"\x01\x3f" + parse.replace(b"\0select", b"s\0select") + m(b"C", b"Ss\0") + sync,
        "in_bad_length": b"\x01\x3f" + b"Q\x00\x00\x00\x02",
        "in_terminate": b"\x01\x3f" + m(b"X", b""),
        "fmt_int4": b"\x02\x00\x04" + struct.pack(">i", -5),
        "fmt_numeric": b"\x02\x00\x13" + bytes.fromhex("0002000000000002000c1388"),
        "fmt_array": b"\x02\x00\x0a" + bytes.fromhex("0000000100000001000000170000000300000001000000040000000100000004" "00000002ffffffff"),
        "fmt_interval": b"\x02\x00\x11" + bytes.fromhex("000000036c9361a0000000030000000e"),
        "txt_timestamptz": b"\x03\x00\x10" + b"2026-11-30 12:45:07.5+00",
        "txt_text_array": b"\x03\x00\x0b" + b'{"a b",c,"",NULL}',
        "txt_numeric": b"\x03\x00\x13" + b"-123456789012345678901234567890.000001",
        "txt_date_bc": b"\x03\x00\x0d" + b"0044-03-15 BC",
    }


def sqldbpage_seeds():
    # fuzz_sqldb_page_ops: byte 0 odd makes the CRC right (the structure is what is tested), even leaves it; the
    # rest is an 8 KiB page of db_pages' format, here written out by hand.
    import struct
    PAGE, HEAD = 8192, 32
    def page(kind, level, cells, number=7, link=0, lsn=9, used=0, body=b""):
        out = bytearray(PAGE)
        end = PAGE
        offs = []
        for c in cells:
            end -= len(c); out[end:end + len(c)] = c; offs.append(end)
        struct.pack_into("<IBBHIIQHHHH", out, 0, 0, kind, level, len(cells), number, link, lsn, end, 0, used, 0)
        for i, o in enumerate(offs):
            struct.pack_into("<H", out, HEAD + 2 * i, o)
        if body:
            out[HEAD:HEAD + len(body)] = body
        return bytes(out)
    def leaf(key, row, ts=5, overflow=None):
        flags = 1 if overflow else 0
        c = struct.pack("<HHB", len(key), len(row), flags) + struct.pack("<Q", ts)[:6] + key + row
        if overflow:
            c += struct.pack("<II", *overflow)
        return c
    def inner(key, child):
        return struct.pack("<HI", len(key), child) + key
    leaves = [leaf(b"k%04d" % i, b"row %d" % i) for i in range(40)]
    return {
        "leaf": b"\x01" + page(1, 0, leaves),
        "leaf_overflow": b"\x01" + page(1, 0, [leaf(b"big", b"h" * 2048, overflow=(9000, 12))]),
        "inner": b"\x01" + page(2, 1, [inner(b"d", 101), inner(b"m", 102), inner(b"t", 103)], link=100),
        "overflow": b"\x01" + page(3, 0, [], used=100, link=13, body=b"o" * 100),
        "empty_leaf": b"\x01" + page(1, 0, []),
        "keys_out_of_order": b"\x01" + page(1, 0, [leaf(b"b", b""), leaf(b"a", b"")]),
        "bad_crc": b"\x00" + page(1, 0, leaves[:3]),
        "short": b"\x01" + page(1, 0, leaves[:2])[:200],
    }


def sqlpgauth_seeds():
    # fuzz_sql_pg_auth_ops: byte 0 & 3 = 0 raw SASL bodies, 1 a valid exchange with one byte of the final changed
    # (byte 1 how, bytes 2-3 where; the first byte of the rest odd to change), 2 the pooler as a client, 3 cleartext.
    import struct
    initial = b"SCRAM-SHA-256\0" + struct.pack(">I", 32) + b"n,,n=,r=abcdefghijklmnopqrstuvwx"
    return {
        "raw_initial_only": b"\x00\x00\x00\x00" + initial,
        "raw_both": b"\x00\x00\x00\x00" + initial + b"\0c=biws,r=abcdefghijklmnopqrstuvwxSRV,p=" + b"A" * 43 + b"=",
        "raw_plus_unoffered": b"\x00\x00\x00\x00SCRAM-SHA-256-PLUS\0" + struct.pack(">I", 8) + b"p=x,,n=,",
        "raw_short": b"\x00\x00\x00\x00SCRAM-SHA-256\0\0\0",
        "valid": b"\x01\x00\x00\x00\x00",
        "valid_plus": b"\x01\x01\x00\x00\x00",
        "changed_nonce": b"\x01\x02\x0c\x00\x01",
        "changed_proof": b"\x01\x04\x50\x00\x01",
        "changed_last": b"\x01\x06\xff\x00\x01",
        "client_plain": b"\x02\x02\x00\x00SCRAM-SHA-256\0SRV,s=c2FsdA==,i=4096\0v=AAAA",
        "client_plus": b"\x02\x03\x00\x00SCRAM-SHA-256-PLUS,SCRAM-SHA-256\0SRV,s=c2FsdA==,i=100000\0e=invalid-proof",
        "client_too_many": b"\x02\x02\x00\x00SCRAM-SHA-256\0SRV,s=c2FsdA==,i=100001\0v=",
        "client_other_nonce": b"\x02\x00\x00\x00SCRAM-SHA-256\0r=zz,s=c2FsdA==,i=4096\0v=",
        "client_oauth": b"\x02\x00\x00\x00OAUTHBEARER\0\0",
        "cleartext": b"\x03\x00\x00\x00token-123\0",
        "cleartext_empty": b"\x03\x00\x00\x00\0",
        "cleartext_no_nul": b"\x03\x00\x00\x00token",
        "cleartext_two": b"\x03\x00\x00\x00a\0b\0",
    }





def nats_seeds():
    # fuzz_nats: byte 0 even = a connection's bytes (byte 1 where a socket cuts them), odd = pattern NUL subject.
    session = (b"CONNECT {\"verbose\":false,\"pedantic\":false,\"headers\":true,\"user\":\"app\",\"pass\":\"x\"}\r\n"
               b"PING\r\nSUB orders.> 1\r\nSUB work q 2\r\nPUB orders.new 5\r\nhello\r\n"
               b"PUB svc _INBOX.abc.1 0\r\n\r\nHPUB h.x 22 24\r\nNATS/1.0\r\nTrace: t1\r\n\r\nhi\r\n"
               b"UNSUB 1 5\r\nUNSUB 2\r\nPONG\r\n")
    out = {
        "session": b"\x00\x80" + session,
        "session_cut_early": b"\x00\x05" + session,
        "session_cut_late": b"\x00\xf0" + session,
        "lower_case": b"\x00\x40" + b"connect {}\r\nping\r\nsub a 1\r\npub a 2\r\nhi\r\n",
        "pub_partial": b"\x00\x10" + b"PUB a 10\r\nhalf",
        "pub_too_large": b"\x00\x10" + b"PUB a 99999999999\r\n",
        "hpub_header_past": b"\x00\x10" + b"HPUB a 9 4\r\nNATS\r\n",
        "pub_not_a_number": b"\x00\x10" + b"PUB a -1\r\n\r\n",
        "bad_args": b"\x00\x10" + b"SUB a\r\nUNSUB\r\nPUB\r\nUNSUB 1 x\r\nPING\r\n",
        "unknown_and_empty": b"\x00\x10" + b"\r\nINFO {}\r\n  \t \r\nMSG a 1 2\r\nhi\r\n",
        "long_line_whole": b"\x00\xff" + b"SUB " + b"x" * 5000 + b" 1\r\n",
        "long_line_cut": b"\x00\xf0" + b"SUB " + b"x" * 5000 + b" 1\r\n",
        "subjects_star": b"\x01" + b"orders.*\x00orders.new",
        "subjects_gt": b"\x01" + b"a.>\x00a.b.c",
        "subjects_gt_alone": b"\x01" + b">\x00x",
        "subjects_empty_token": b"\x01" + b"a..b\x00a",
        "subjects_gt_inner": b"\x01" + b"a.>.b\x00a.x.b",
        "subjects_jetstream": b"\x01" + b"$JS.API.CONSUMER.CREATE.*.>\x00$JS.API.CONSUMER.CREATE.JOBS.W.jobs.*",
    }
    return out



# ─── fuzz_metrics_syslog ────────────────────────────────────────────────────
# The first byte chooses: 0 a syslog message, 1 a JSON push, 2 a PushRequest's protobuf (the target compresses it),
# 3 a body as sent. Messages as logger, rsyslog, a router and a NAS send them, framed and not, and the cut ones.
def metrics_syslog_seeds():
    sl = lambda m: b"\x00" + m
    pushreq = lambda labels, *lines: _pb_bytes(1, _pb_bytes(1, labels) + b"".join(
        _pb_bytes(2, _pb_bytes(1, _pb_tag(1, 0) + _pb_uv(1700000000) + _pb_tag(2, 0) + _pb_uv(5)) + _pb_bytes(2, l))
        for l in lines))
    return {
        "rfc5424_logger": sl(b'<13>1 2026-12-13T22:10:47.123456+01:00 lima jonas - - [timeQuality tzKnown="1" '
                             b'isSynced="1" syncAccuracy="654000"] hello'),
        "rfc5424_sd_kept": sl(b'<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 '
                              b'[exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"][origin ip="1.2.3.4"]'
                              b' \xef\xbb\xbfAn application event'),
        "rfc5424_escaped": sl(b'<14>1 - - app 12 - [x@1 a="q\\"]uote" b="\\\\"] text after'),
        "rfc5424_nil": sl(b"<14>1 - - - - - -"),
        "rfc3164_full": sl(b"<34>Oct 11 22:14:15 mymachine su[230]: 'su root' failed for lonvick on /dev/pts/8"),
        "rfc3164_nohost": sl(b"<13>Dec 13 22:10:47 sshd[1]: Accepted publickey"),
        "rfc3164_iso": sl(b"<30>2026-12-13T22:10:47.5+00:00 nas kernel: disk 2 warm"),
        "router": sl(b"<190>Dec  1 00:00:00 RT-AX88U dnsmasq-dhcp[1]: DHCPACK(br0) 10.0.0.7"),
        "no_pri": sl(b"just text from a device"),
        "pri_only": sl(b"<191>"),
        "pri_big": sl(b"<999>1 - - - - - - x"),
        "cut_sd": sl(b'<14>1 - h a - - [x@1 k="v'),
        "long_host": sl(b"<14>1 - " + b"h" * 300 + b" app - - - text"),
        "push_json": b"\x01" + json.dumps({"streams": [{"stream": {"app": "web", "env": "prod"},
                                                        "values": [["1700000000000000000", "a line"],
                                                                   ["1700000000000000001", "another"]]}]}).encode(),
        "push_json_bad_value": b"\x01" + json.dumps({"streams": [
            {"stream": {"a": "1"}, "values": [["1", "kept?"]]},
            {"stream": {"b": "2"}, "values": [[1, "a number for a time"]]}]}).encode(),
        "push_json_dup": b"\x01" + b'{"streams":[{"stream":{"a":"1","a":"2"},"values":[["1","x"]]}]}',
        "push_proto": b"\x02" + pushreq(b'{app="api", level="warn"}', b"one", b"two"),
        "push_proto_comma": b"\x02" + pushreq(b'{app="api",}', b"trailing comma"),
        "push_proto_escape": b"\x02" + pushreq(b'{msg="a \\"q\\" b\\n"}', b"escaped"),
        "push_raw_snappy": b"\x03" + b"\x0b\x28" + b'{"x":"y"}\x00\x00',
        # 4: a TCP or TLS stream, its bytes split by the high bits.
        "tcp_octet": b"\x04" + b"".join(b"%d %s" % (len(m), m) for m in (
            b"<13>1 2026-12-13T22:10:47Z lima app - - - one", b"<14>Dec 13 22:10:47 host app[1]: two")),
        "tcp_lines": b"\x44" + b"<13>1 - h a - - - first\n<14>second\x00third line\n",
        "tcp_count_cut": b"\x84" + b"12 <13>1 - - x99999999 too long a count",
        "tcp_digits_line": b"\xc4" + b"12345678\n1234567 \n5 short",
        # 5: an upload's body in the journal's export format.
        "upload_text": b"\x05" + b"__CURSOR=s=1;i=2\n__REALTIME_TIMESTAMP=1700000000000000\n_HOSTNAME=lima\n"
                       b"PRIORITY=3\nSYSLOG_IDENTIFIER=app\n_SYSTEMD_UNIT=app.service\nMESSAGE=hello\n\n"
                       b"__REALTIME_TIMESTAMP=1700000000000001\nMESSAGE=second\n\n",
        "upload_binary": b"\x25" + b"MESSAGE\n" + struct.pack("<Q", 11) + b"two\nlines!!\n_COMM=cat\n\n",
        "upload_no_end": b"\x45" + b"MESSAGE=no empty line after it\nCONTAINER_NAME=web",
        "upload_bad_name": b"\x65" + b"message=a lower name\n\n",
        "upload_short_binary": b"\x85" + b"MESSAGE\n" + struct.pack("<Q", 100) + b"short",
    }


# ─── fuzz_metrics_journal ───────────────────────────────────────────────────
# The first byte: bit 0 fits the header's arena to the file, bits 1-2 the window, bits 3-4 the step's budget. Then a
# journal file, written here as journald lays one out (systemd.io/JOURNAL_FILE_FORMAT): regular and compact, data
# objects shared between entries, entry arrays chained, fields compressed with zstd, lz4 and xz.
def _journal(entries, compact=False, compress=None, per_array=2):
    import lzma
    obj_flag = {"zstd": 4, "lz4": 2, "xz": 1}.get(compress, 0)
    file_flag = {"zstd": 8, "lz4": 2, "xz": 1}.get(compress, 0) | (16 if compact else 0)
    header_size = 272
    body = bytearray()

    def place(b):
        off = header_size + len(body)
        body.extend(b)
        body.extend(b"\0" * (-len(b) % 8))
        return off

    def obj(kind, payload, flags=0):
        return struct.pack("<BB6xQ", kind, flags, 16 + len(payload)) + payload

    def squeeze(v):
        if compress == "zstd":
            # One raw block in a single-segment frame: a frame every zstd opens.
            fcs = struct.pack("<B", len(v)) if len(v) < 256 else struct.pack("<H", len(v) - 256)
            return (struct.pack("<IB", 0xFD2FB528, 0x20 if len(v) < 256 else 0x60) + fcs +
                    struct.pack("<I", 1 | (len(v) << 3))[:3] + v)
        if compress == "lz4":
            n = len(v)
            lit = bytes([min(n, 15) << 4]) + (b"" if n < 15 else b"\xff" * ((n - 15) // 255) + bytes([(n - 15) % 255]))
            return struct.pack("<Q", n) + lit + v
        return lzma.compress(v, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64)

    data = {}

    def datum(field):
        if field not in data:
            flags, payload = 0, field
            if compress and field.startswith(b"MESSAGE="):
                flags, payload = obj_flag, squeeze(field)
            head = struct.pack("<QQQQQQ", 0, 0, 0, 0, 0, 1) + (struct.pack("<II", 0, 0) if compact else b"")
            data[field] = place(obj(1, head + payload, flags))
        return data[field]

    offsets = []
    for i, fields in enumerate(entries):
        items = [datum(f) for f in fields]
        packed = b"".join(struct.pack("<I", o) if compact else struct.pack("<QQ", o, 0) for o in items)
        head = struct.pack("<QQQ", i + 1, 1700000000000000 + i * 1000, 5000 + i) + b"\x11" * 16 + struct.pack("<Q", 0)
        offsets.append(place(obj(3, head + packed)))
    first = 0
    arrays = [offsets[i:i + per_array] for i in range(0, len(offsets), per_array)]
    # Written last first, so each array names the next.
    nxt = 0
    for chunk in reversed(arrays):
        packed = b"".join(struct.pack("<I", o) if compact else struct.pack("<Q", o) for o in chunk)
        nxt = place(obj(6, struct.pack("<Q", nxt) + packed))
    first = nxt
    h = bytearray(header_size)
    h[0:8] = b"LPKSHHRH"
    struct.pack_into("<II", h, 8, 0, file_flag)
    h[16] = 0
    h[24:40] = bytes(range(16))
    struct.pack_into("<QQ", h, 88, header_size, len(body))
    struct.pack_into("<Q", h, 152, len(entries))
    struct.pack_into("<Q", h, 176, first)
    struct.pack_into("<QQ", h, 184, 1700000000000000, 1700000000000000 + 1000 * max(0, len(entries) - 1))
    return bytes(h) + bytes(body)


def metrics_journal_seeds():
    host, unit = b"_HOSTNAME=box", b"_SYSTEMD_UNIT=nginx.service"
    entries = [[b"MESSAGE=started", b"PRIORITY=6", host, unit, b"_COMM=nginx", b"SYSLOG_IDENTIFIER=nginx"],
               [b"MESSAGE=upstream timed out", b"PRIORITY=3", host, unit, b"_COMM=nginx"],
               [b"MESSAGE=hello from a container", b"PRIORITY=5", host, b"CONTAINER_NAME=web-1",
                b"_COMM=python3", b"SYSLOG_IDENTIFIER=app"],
               [b"MESSAGE=" + b"x" * 300, b"PRIORITY=7", host],
               [b"PRIORITY=4", host, b"OTHER=field without a message"]]
    plain = _journal(entries)
    seeds = {
        "plain": b"\x09" + plain,
        "plain_small_windows": b"\x01" + plain,
        "plain_one_step": b"\x03" + plain,
        "compact": b"\x0b" + _journal(entries, compact=True),
        "one_array": b"\x0d" + _journal(entries, per_array=8),
        "zstd": b"\x05" + _journal(entries, compress="zstd"),
        "lz4": b"\x05" + _journal(entries, compress="lz4"),
        "xz": b"\x05" + _journal(entries, compress="xz"),
        "empty": b"\x01" + _journal([]),
        "cut": b"\x00" + plain[:len(plain) * 2 // 3],
    }
    # More entries in the header than the arrays hold, as a file journald is still writing says.
    ahead = bytearray(plain)
    struct.pack_into("<Q", ahead, 152, len(entries) + 3)
    seeds["count_ahead"] = b"\x09" + bytes(ahead)
    return seeds


def main(argv):
    root = argv[1] if len(argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")
    total = 0
    over = 0
    for name, seeds in (("resp", resp_seeds()), ("ws", ws_seeds()),
                        ("http", http_seeds()), ("httpresp", httpresp_seeds()),
                        ("cache", cache_seeds()), ("server", server_seeds()),
                        ("client", client_seeds()), ("proxy", proxy_seeds()),
                        ("proxytunnel", proxytunnel_seeds()),
                        ("eventloop", eventloop_seeds()),
                        ("raftmsg", raftmsg_seeds()),
                        ("s3sigv4", s3sigv4_seeds()),
                        ("bucketpolicy", bucketpolicy_seeds()),
                        ("dns", dns_seeds()),
                        ("dnsresolver", dnsresolver_seeds()),
                        ("dnsval", dnsval_seeds()),
                        ("dnscache", dnscache_seeds()),
                        ("dnsfilter", dnsfilter_seeds()),
                        ("mdns", mdns_seeds()),
                        ("dnsxfr", dnsxfr_seeds()),
                        ("doh", doh_seeds()),
                        ("doq", doq_seeds()),
                        ("quic", quic_seeds()),
                        ("mqtt", mqtt_seeds()),
                        ("mail", mail_seeds()),
                        ("tunnelmux", tunnelmux_seeds()),
                        ("noise", noise_seeds()),
                        ("netlink", netlink_seeds()),
                        ("wgconfig", wgconfig_seeds()),
                        ("meshts2021", meshts2021_seeds()),
                        ("derp", derp_seeds()),
                        ("meshpolicy", meshpolicy_seeds()),
                        ("portmap", portmap_seeds()),
                        ("meshnetmap", meshnetmap_seeds()),
                        ("tlshello", tlshello_seeds()),
                        ("wireguard", wireguard_seeds()),
                        ("sshcert", sshcert_seeds()),
                        ("httpcodecs", httpcodecs_seeds()),
                        ("mailsessions", mailsessions_seeds()),
                        ("h2session", h2session_seeds()),
                        ("h2client", h2client_seeds()),
                        ("statejson", statejson_seeds()),
                        ("editmerge", editmerge_seeds()),
                        ("wsreassembly", wsreassembly_seeds()),
                        ("respdispatch", respdispatch_seeds()),
                        ("sievebudget", sievebudget_seeds()),
                        ("decoders", decoders_seeds()),
                        ("kafka", kafka_seeds()),
                        ("streamcluster", streamcluster_seeds()),
                        ("nats", nats_seeds()),
                        ("sqlpgauth", sqlpgauth_seeds()),
                        ("sqlpgserver", sqlpgserver_seeds()),
                        ("sqldbpage", sqldbpage_seeds()),
                        ("sqlpgwire", sqlpgwire_seeds()),
                        ("sqlpglogical", sqlpglogical_seeds()),
                        ("sqlchange", sqlchange_seeds()),
                        ("sqllex", sqllex_seeds()),
                        ("sqlparse", sqlparse_seeds()),
                        ("sqlmywire", sqlmywire_seeds()),
                        ("sqlmyauth", sqlmyauth_seeds()),
                        ("sqlmybinlog", sqlmybinlog_seeds()),
                        ("decompress", decompress_seeds()),
                        ("protobufwire", protobufwire_seeds()),
                        ("metrics_syslog", metrics_syslog_seeds()),
                        ("metrics_journal", metrics_journal_seeds()),
                        ("searchtokenizer", searchtokenizer_seeds()),
                        ("searchfilter", searchfilter_seeds()),
                        ("searchquery", searchquery_seeds()),
                        ("searchsegment", searchsegment_seeds()),
                        ("jsonpath", jsonpath_seeds()),
                        ("vsetfilter", vsetfilter_seeds()),
                        ("prob", prob_seeds()),
                        ("tslabelfilter", tslabelfilter_seeds()),
                        ("cacherules", cacherules_seeds())):
        d, count, written, stale = write_set(root, name, seeds)
        total += count
        print("%-8s %3d seeds -> %s (%d new/changed)" % (name, count, d, written))
        if stale:
            # Not deleted: a file here is a curated discovery or a reduced crash
            # case someone added by hand, and silently removing those is how a
            # regression corpus rots.  Named so it is a decision rather than an
            # accident.
            print("         %d kept file(s) this script did not generate: %s"
                  % (len(stale), ", ".join(stale[:8])))
        budget = KEPT_BUDGET.get(name, 8)
        if len(stale) > budget:
            print("ERROR: corpus/%s holds %d files this script did not generate, "
                  "budget is %d.\n"
                  "       A fuzz run has written its discoveries into the tracked "
                  "corpus.  They belong in bin/fuzz-corpus/ — check that "
                  "run_fuzz.sh still passes the work directory first.\n"
                  "       If they really are wanted, keep the ones that reach a "
                  "new coverage edge (see the header of this file) and raise the "
                  "budget deliberately."
                  % (name, len(stale), budget), file=sys.stderr)
            over += 1
    if over:
        return 2
    if total == 0:
        print("ERROR: generated no seeds at all", file=sys.stderr)
        return 2
    print("total %d seeds" % total)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
