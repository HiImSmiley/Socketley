# lib_quic_ecn_relay.py <port> <ca> [4|6]: four HTTP/3 GETs by aioquic through a relay of UDP that marks every datagram of
# the client's ECT(0) and reads the ECN bits of the server's, over IPv4 or IPv6; prints "<status> <server datagrams
# marked ECT or CE> <of all> <ACK_ECN frames the client got> <the most ECT(0) datagrams such a frame counted>".
#
# aioquic reads an ACK's ECN counts and keeps none of them, so its handler is wrapped to see them: a server that reads
# the marks says so in ACK_ECN frames, and one that marks its own datagrams shows in the relay's reads.
import asyncio, socket, sys, threading
from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import QuicFrameType, pull_ack_frame

v6 = len(sys.argv) > 3 and sys.argv[3] == "6"
fam, here = (socket.AF_INET6, "::1") if v6 else (socket.AF_INET, "127.0.0.1")
server = (here, int(sys.argv[1]))
seen = {"marked": 0, "all": 0, "ack_ecn": 0, "ect0": 0}
up = socket.socket(fam, socket.SOCK_DGRAM)
if v6:
    up.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_TCLASS, 2)
    up.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVTCLASS, 1)
else:
    up.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, 2)
    up.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
down = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
down.bind(("127.0.0.1", 0))
peer = {}
def to_server():
    while True:
        d, a = down.recvfrom(65536)
        peer["c"] = a
        up.sendto(d, server)
def to_client():
    while True:
        d, anc, _, _ = up.recvmsg(65536, socket.CMSG_SPACE(4))
        tos = 0
        for level, kind, data in anc:
            if level == socket.IPPROTO_IP and kind == socket.IP_TOS and data:
                tos = data[0]
            elif level == socket.IPPROTO_IPV6 and kind == socket.IPV6_TCLASS and len(data) >= 4:
                tos = int.from_bytes(data[:4], sys.byteorder)
        seen["all"] += 1
        seen["marked"] += 1 if tos & 3 else 0
        if "c" in peer:
            down.sendto(d, peer["c"])
threading.Thread(target=to_server, daemon=True).start()
threading.Thread(target=to_client, daemon=True).start()

original = QuicConnection._handle_ack_frame
def counting(self, context, frame_type, buf):
    if frame_type == QuicFrameType.ACK_ECN:
        at = buf.tell()
        pull_ack_frame(buf)
        ect0 = buf.pull_uint_var(); buf.pull_uint_var(); buf.pull_uint_var()
        buf.seek(at)
        seen["ack_ecn"] += 1
        seen["ect0"] = max(seen["ect0"], ect0)
    return original(self, context, frame_type, buf)
QuicConnection._handle_ack_frame = counting

class P(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.h3 = H3Connection(self._quic); self.status = "none"; self.ev = asyncio.Event()
    def quic_event_received(self, e):
        for ev in self.h3.handle_event(e):
            if isinstance(ev, HeadersReceived):
                self.status = dict(ev.headers).get(b":status", b"").decode(); self.ev.set()
async def main():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost")
    cfg.load_verify_locations(sys.argv[2])
    async with connect("127.0.0.1", down.getsockname()[1], configuration=cfg, create_protocol=P) as c:
        for i in range(4):
            sid = c._quic.get_next_available_stream_id()
            c.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"),
                                    (b":path", b"/")], end_stream=True)
            c.transmit()
            try:
                await asyncio.wait_for(c.ev.wait(), 5)
            except asyncio.TimeoutError:
                pass
            c.ev.clear()
            await asyncio.sleep(0.2)
        print(c.status, seen["marked"], seen["all"], seen["ack_ecn"], seen["ect0"])
asyncio.run(main())
