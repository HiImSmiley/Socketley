// Fuzz target: the NATS client protocol as a stream's --nats reads it (socketley/runtime/stream/stream_nats_wire.h):
// control lines and PUB/HPUB payloads off a connection, and subjects with their wildcards.
//
// The first byte picks the part: 0 a connection's bytes (the second byte cuts them in two, as a socket may deliver
// them), 1 a pattern and a subject (split at the first NUL).
//
// Properties checked, beyond "did it crash":
//   * every operation lies within what was read and takes at least one byte, so reading a connection ends; a fatal
//     one or need_more takes none;
//   * a PUB/HPUB's header and payload are the sizes its line gave, the header within the payload, both within the
//     input, its subject a field of its line;
//   * the operations of bytes read in two pieces (the first, then both) are those of the bytes read at once;
//   * a subject's tokens joined by '.' are the subject; a valid literal subject matches itself, > matches it, and *
//     matches it exactly when it is one token; a subject valid without wildcards is valid with them.
//
// WHAT THIS TARGET DOES NOT COVER: what an operation does (sign-in, ACL, delivery, JetStream's API) -- the
// integration tests test_stream_nats, test_stream_nats_close and test_stream_nats_kv drive those with nats-py.

#include "fuzz_common.h"
#include "runtime/stream/stream_nats_wire.h"

#include <string>
#include <vector>

namespace nw = socketley::stream::nats_wire;

namespace
{

constexpr size_t max_line = 4096;
constexpr uint64_t max_payload = 1u << 20;

// What an operation was, comparable across two readings.
std::string describe(const nw::op& o)
{
    std::string d = std::to_string(static_cast<int>(o.k)) + "|" + o.verb + "|" + std::string(o.subject) + "|" +
                    std::string(o.reply) + "|" + std::string(o.queue) + "|" + std::string(o.sid) + "|" +
                    std::string(o.json) + "|" + std::string(o.header) + "|" + std::string(o.payload) + "|" +
                    std::to_string(o.max) + (o.max_ok ? "+" : "-");
    return d;
}

bool terminal(nw::kind k)
{
    return k == nw::kind::need_more || k == nw::kind::line_too_long || k == nw::kind::payload_too_large;
}

// Every operation of `buf` until one that takes nothing; that last one's kind in `end`.
std::vector<std::string> read_all(std::string_view buf, nw::kind& end)
{
    std::vector<std::string> out;
    for (;;)
    {
        const nw::op o = nw::next(buf, max_line, max_payload);
        if (terminal(o.k))
        {
            FUZZ_CHECK(o.used == 0, "a fatal operation or need_more takes bytes");
            end = o.k;
            return out;
        }
        FUZZ_CHECK(o.used > 0 && o.used <= buf.size(), "an operation takes no bytes or more than were read");
        const auto within = [&](std::string_view v) {
            return v.empty() || (v.data() >= buf.data() && v.data() + v.size() <= buf.data() + o.used);
        };
        FUZZ_CHECK(within(o.subject) && within(o.reply) && within(o.queue) && within(o.sid) && within(o.json) &&
                       within(o.header) && within(o.payload),
                   "an operation's field lies outside the bytes it took");
        if (o.k == nw::kind::pub)
        {
            const size_t nl = buf.find("\r\n");
            FUZZ_CHECK(nl != std::string_view::npos && !o.subject.empty(), "a PUB without its line or subject");
            const auto f = nw::split_ws(buf.substr(0, nl));
            bool ok = true;
            const uint64_t total = nw::to_u64(f.back(), ok);
            const uint64_t hsize = o.verb == "HPUB" ? nw::to_u64(f[f.size() - 2], ok) : 0;
            FUZZ_CHECK(ok && o.header.size() == hsize && o.header.size() + o.payload.size() == total &&
                           o.used == nl + 2 + total + 2 && o.subject == f[1],
                       "a PUB's header, payload or subject is not what its line gave");
            FUZZ_CHECK(total <= max_payload, "a PUB past the payload limit read");
            if (!o.header.empty() || !o.payload.empty())
                FUZZ_CHECK((o.header.empty() || o.header.data() == buf.data() + nl + 2) &&
                               (o.payload.data() == buf.data() + nl + 2 + hsize),
                           "a PUB's payload is not the bytes after its line");
        }
        out.push_back(describe(o));
        buf.remove_prefix(o.used);
    }
}

void wire(std::string_view in)
{
    if (in.empty())
        return;
    const size_t cut = static_cast<uint8_t>(in[0]) * (in.size() - 1) / 255;
    const std::string_view bytes = in.substr(1);
    nw::kind end_all{};
    const auto all = read_all(bytes, end_all);

    // The first piece read until it has nothing whole, then the rest put after what was left.
    nw::kind end_first{};
    std::string_view first = bytes.substr(0, std::min(cut, bytes.size()));
    const auto a = read_all(first, end_first);
    if (end_first != nw::kind::need_more)
    {
        // A fatal operation within the first piece is the same one at once.
        FUZZ_CHECK(a == all && end_first == end_all, "a fatal operation in the first piece is not the one read at once");
        return;
    }
    size_t taken = 0;
    for (std::string_view rest = first;;)
    {
        const nw::op o = nw::next(rest, max_line, max_payload);
        if (terminal(o.k))
            break;
        taken += o.used;
        rest.remove_prefix(o.used);
    }
    nw::kind end_rest{};
    auto b = a;
    const auto more = read_all(bytes.substr(taken), end_rest);
    b.insert(b.end(), more.begin(), more.end());
    FUZZ_CHECK(b == all && end_rest == end_all, "bytes read in two pieces give other operations than read at once");
}

void subjects(std::string_view in)
{
    const size_t z = in.find('\0');
    const std::string_view pattern = in.substr(0, z), subject = z == std::string_view::npos ? in : in.substr(z + 1);
    for (const auto s : {pattern, subject})
    {
        const auto t = nw::tokens(s);
        std::string joined;
        for (size_t i = 0; i < t.size(); ++i)
            joined.append(i ? "." : "").append(t[i]);
        FUZZ_CHECK(joined == s, "a subject's tokens do not join to it");
        if (nw::valid_subject(s, false))
        {
            FUZZ_CHECK(nw::valid_subject(s, true), "a literal subject is not valid with wildcards allowed");
            FUZZ_CHECK(nw::matches(s, s), "a literal subject does not match itself");
            FUZZ_CHECK(nw::matches(">", s), "> does not match a subject");
            FUZZ_CHECK(nw::matches("*", s) == (t.size() == 1), "* matches other than a subject of one token");
        }
    }
    (void)nw::matches(pattern, subject);
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ::fuzz::set_current(data, size);
    if (size < 1)
        return 0;
    const std::string_view rest(reinterpret_cast<const char*>(data) + 1, size - 1);
    if (data[0] % 2 == 0)
        wire(rest);
    else
        subjects(rest);
    return 0;
}
