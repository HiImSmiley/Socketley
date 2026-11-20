// Fuzz target: the HTTP/2 client role (socketley/shared/http/h2_client.cpp) reading what a server sends.
//
// A resolver's DoH upstream is a server on the internet, and every byte it sends after the handshake reaches this
// reader: the frames, the HPACK blocks, the windows it gives. An input is one byte of how many requests are open
// before the first read (low four bits) and whether an empty SETTINGS comes first (bit 4), one byte of how the bytes are
// cut into reads, then the server's bytes.
//
// What must hold, beside no report from the sanitizers:
//
//   * Every stream finished is one this side opened, and finished once; a body is no longer than body_max.
//   * Everything written is whole frames of types a client sends, DATA only on streams it opened, and no more DATA
//     than the server's windows allowed: its initial window and every WINDOW_UPDATE it sent.
//   * Once the connection is dead no request is opened, and every stream that was open has been finished.

#include <set>
#include <string>
#include <string_view>

#include "fuzz_common.h"

#include "../../socketley/shared/http/h2_client.h"

namespace
{

namespace h2 = socketley::h2;

struct written
{
    std::string buf;
    uint64_t data_bytes{0};
    std::set<uint32_t> data_sids;
};

// The client's writes read back as frames: whole ones, of the types a client sends.
void check_out(written& w, std::string_view out, const std::set<uint32_t>& opened, bool first)
{
    w.buf.append(out);
    size_t at = 0;
    if (first)
    {
        FUZZ_CHECK(w.buf.starts_with(h2::preface), "a client that does not begin with the preface");
        at = h2::preface.size();
        w.buf.erase(0, at);
        at = 0;
    }
    while (w.buf.size() - at >= h2::head_len)
    {
        const h2::frame_head h = h2::parse_head(w.buf.data() + at);
        if (w.buf.size() - at - h2::head_len < h.len)
            break;
        FUZZ_CHECK(h.type == h2::DATA || h.type == h2::HEADERS || h.type == h2::CONTINUATION || h.type == h2::SETTINGS ||
                       h.type == h2::PING || h.type == h2::WINDOW_UPDATE || h.type == h2::RST_STREAM ||
                       h.type == h2::GOAWAY,
                   "a frame a client does not send");
        if (h.type == h2::DATA)
        {
            FUZZ_CHECK(opened.count(h.sid) == 1, "DATA on a stream the client never opened");
            w.data_bytes += h.len;
        }
        at += h2::head_len + h.len;
    }
    w.buf.erase(0, at);
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;
    fuzz::set_current(data, size);
    const unsigned opening = data[0] & 0x0f;
    const bool settings_first = data[0] & 0x10;
    const size_t cut = 1 + data[1] % 61;
    std::string in(reinterpret_cast<const char*>(data + 2), size - 2);
    if (settings_first)
        in.insert(0, std::string("\x00\x00\x00\x04\x00\x00\x00\x00\x00", 9));

    h2::client c;
    std::set<uint32_t> opened, finished;
    written w;
    bool first = true;
    // The connection's window this side may use: the default, and every WINDOW_UPDATE of the connection the server
    // sent, read off its frames as the client reads them.
    uint64_t granted = 65535;
    for (size_t p = 0; in.size() - p >= h2::head_len;)
    {
        const h2::frame_head h = h2::parse_head(in.data() + p);
        if (in.size() - p - h2::head_len < h.len)
            break;
        if (h.type == h2::WINDOW_UPDATE && h.sid == 0 && h.len == 4)
            granted += h2::rd32(in.data() + p + h2::head_len) & 0x7fffffffu;
        p += h2::head_len + h.len;
    }
    const std::string body(300, 'q');
    for (unsigned i = 0; i < opening; ++i)
        if (const uint32_t sid = c.request("POST", "doh.example", "/dns-query",
                                           {{"content-type", "application/dns-message"}}, body))
            opened.insert(sid);
    check_out(w, c.take_out(), opened, first);
    first = false;

    for (size_t at = 0; at < in.size(); at += cut)
    {
        const std::string_view part = std::string_view(in).substr(at, cut);
        const bool alive = c.feed(part);
        for (auto& d : c.take_done())
        {
            FUZZ_CHECK(opened.count(d.sid) == 1, "a stream finished that the client never opened");
            FUZZ_CHECK(finished.insert(d.sid).second, "a stream finished twice");
            FUZZ_CHECK(d.body.size() <= h2::client::body_max, "a body past body_max");
        }
        check_out(w, c.take_out(), opened, first);
        if (!alive)
        {
            FUZZ_CHECK(c.dead(), "feed said the connection ended and it is not dead");
            FUZZ_CHECK(c.request("POST", "x", "/", {}, "y") == 0, "a request opened on a dead connection");
            FUZZ_CHECK(c.open_streams() == 0, "streams still open on a dead connection");
            break;
        }
        // A request opened midway, as a resolver sends one while others are out.
        if ((data[0] & 0x20) && at == cut)
            if (const uint32_t sid = c.request("POST", "doh.example", "/dns-query", {}, body))
                opened.insert(sid);
    }
    FUZZ_CHECK(w.data_bytes <= granted, "more DATA written than any window allows");
    return 0;
}
