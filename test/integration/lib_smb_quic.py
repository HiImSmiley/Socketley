#!/usr/bin/env python3
# SMB over QUIC for the drive tests, through aioquic (only ever run by them, never collected by run_all.sh):
#
#   bridge TCP_PORT QUIC_PORT CA   a TCP port on 127.0.0.1 whose every connection is a QUIC connection of its own to
#                                  QUIC_PORT under ALPN "smb", its bytes both ways on the one stream the client opens
#                                  -- the framing is TCP's (MS-SMB2 2.1), so smbclient and smbprotocol run over it
#                                  unchanged. Prints "ready" once it listens.
#   alpn QUIC_PORT CA PROTO        the ALPN the server chose for an offer of PROTO alone, or "refused"
# QUIC_SNI in the environment names the server name every mode asks for (localhost without it).
#   second QUIC_PORT CA            two streams opened; prints what became of the second ("reset <code>") and whether
#                                  the first is still open
import asyncio
import os
import sys

from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, StreamDataReceived, StreamReset


# The server name a client asks for: SNI, which an entrance routes by. QUIC_SNI, or localhost.
SNI = os.environ.get("QUIC_SNI", "localhost")


def config(ca, alpn):
    c = QuicConfiguration(is_client=True, alpn_protocols=[alpn], server_name=SNI)
    c.load_verify_locations(ca)
    c.max_data = 64 << 20
    c.max_stream_data = 32 << 20
    return c


class Pipe(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.writer = None
        self.done = asyncio.Event()
        self.resets = {}

    def quic_event_received(self, e):
        if isinstance(e, StreamDataReceived):
            if self.writer is not None:
                self.writer.write(e.data)
                if e.end_stream:
                    self.writer.close()
                    self.done.set()
        elif isinstance(e, StreamReset):
            self.resets[e.stream_id] = e.error_code
            if self.writer is not None:
                self.writer.close()
                self.done.set()
        elif isinstance(e, ConnectionTerminated):
            if self.writer is not None:
                self.writer.close()
            self.done.set()


async def bridge(tcp_port, quic_port, ca):
    async def one(reader, writer):
        try:
            async with connect("127.0.0.1", quic_port, configuration=config(ca, "smb"), create_protocol=Pipe) as p:
                p.writer = writer
                sid = p._quic.get_next_available_stream_id()
                while not p.done.is_set():
                    d = await reader.read(1 << 20)
                    if not d:
                        p._quic.send_stream_data(sid, b"", end_stream=True)
                        p.transmit()
                        break
                    p._quic.send_stream_data(sid, d)
                    p.transmit()
                try:
                    await asyncio.wait_for(p.done.wait(), 5)
                except asyncio.TimeoutError:
                    pass
        except Exception as e:  # a refused handshake ends the TCP side, as a refused SMB connection would
            print("bridge: %s" % type(e).__name__, file=sys.stderr, flush=True)
        finally:
            writer.close()

    server = await asyncio.start_server(one, "127.0.0.1", tcp_port)
    print("ready", flush=True)
    async with server:
        await server.serve_forever()


async def alpn(quic_port, ca, proto):
    try:
        # Pipe, which reads no stream: HTTP/3's own streams from the server are let be.
        async with connect("127.0.0.1", quic_port, configuration=config(ca, proto), create_protocol=Pipe) as p:
            print(p._quic.tls.alpn_negotiated)
    except Exception:
        print("refused")


async def second(quic_port, ca):
    async with connect("127.0.0.1", quic_port, configuration=config(ca, "smb"), create_protocol=Pipe) as p:
        first = p._quic.get_next_available_stream_id()
        # Half a frame's length on the first, which makes it the conversation and asks for nothing yet.
        p._quic.send_stream_data(first, b"\x00")
        p.transmit()
        await asyncio.sleep(0.2)
        other = p._quic.get_next_available_stream_id()
        p._quic.send_stream_data(other, b"\x00\x00\x00\x44")
        p.transmit()
        for _ in range(50):
            if other in p.resets:
                break
            await asyncio.sleep(0.1)
        print("reset %s" % p.resets.get(other, "-"), "first open" if first not in p.resets and not p.done.is_set()
              else "first gone")


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "bridge":
        asyncio.run(bridge(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]))
    elif mode == "alpn":
        asyncio.run(asyncio.wait_for(alpn(int(sys.argv[2]), sys.argv[3], sys.argv[4]), 10))
    elif mode == "second":
        asyncio.run(asyncio.wait_for(second(int(sys.argv[2]), sys.argv[3]), 15))
