// Fuzz target: what a DoH client's bytes meet on the way the entrance hands its connection to the resolver
// (socketley/shared/net/tls_hello.h, shared/dns/doh_box.h, shared/http/doh_h2.h over shared/http/h2_driver.h).
//
// Reachable by anyone who can open a connection to an entrance: the entrance reads the ClientHello's name and ALPN
// from the raw bytes before OpenSSL has seen them, the hello crosses to the resolver inside a mailbox message, and the
// resolver reads every frame after the handshake and takes each stream's request to its DNS question.
//
// The first byte says which, the second how the bytes are cut into reads; the rest is the client's:
//
//   mode 0  a ClientHello as the entrance reads it: a name and the protocols it asks for, or nothing
//   mode 1  a mailbox message as the resolver reads it: a connection handed over, a question, an answer
//   mode 2  an HTTP/2 session as the resolver answers it, every stream's request taken to its question
//           (bit 2 of the first byte puts the preface and an empty SETTINGS before the bytes)
//
// What must hold, beside no report from the sanitizers:
//
//   * A name the hello reader gives lies inside the bytes it read, and so does every part of a mailbox message, the
//     parts adding up to the message.
//   * A stream's request taken to a question has a method of GET or POST and a DNS message of a header at least and
//     at most 65535 bytes; anything else is answered with a status.
//   * No stream is answered twice, and none is answered that the client never opened.
//   * Everything written is whole frames of the types a server sends, DATA within the windows the client gave, and an
//     answer's content-length is the DATA its stream carried.

#include <algorithm>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "fuzz_common.h"

#include "../../socketley/shared/dns/doh_box.h"
#include "../../socketley/shared/http/doh_h2.h"
#include "../../socketley/shared/net/tls_hello.h"

namespace
{

namespace h2 = socketley::h2;
namespace mux = socketley::mux;
namespace doh = socketley::http::doh;
namespace box = socketley::dns::doh_box;

bool inside(std::string_view part, const uint8_t* d, size_t n)
{
    const auto* p = reinterpret_cast<const uint8_t*>(part.data());
    return part.empty() || (p >= d && p + part.size() <= d + n);
}

void hello(const uint8_t* d, size_t n)
{
    socketley::tls_hello::hello h;
    if (!socketley::tls_hello::read(d, n, h))
        return;
    FUZZ_CHECK(inside(h.sni, d, n), "a server name outside the bytes the hello was read from");
    FUZZ_CHECK(h.sni.size() < n, "a server name as long as the hello it came in");
}

void mailbox(const uint8_t* d, size_t n)
{
    std::string_view alt, backlog;
    if (box::take_connection(d, n, alt, backlog))
    {
        FUZZ_CHECK(inside(alt, d, n) && inside(backlog, d, n), "a handed connection's part outside its message");
        FUZZ_CHECK(box::connection_head + alt.size() + backlog.size() == n, "a handed connection's parts not its message");
    }
    box::question q;
    if (box::take_question(d, n, q))
    {
        FUZZ_CHECK(inside(q.device, d, n), "a question's device outside its message");
        FUZZ_CHECK(q.msg >= d && q.msg + q.len == d + n && q.len >= 12, "a question's DNS message not the rest of it");
        FUZZ_CHECK(q.client.ss_family == AF_INET || q.client.ss_family == AF_INET6 || q.client.ss_family == AF_UNIX,
                   "a question naming a client of no family");
    }
    uint32_t ticket = 0;
    box::verdict v{};
    if (box::take_answer(d, n, ticket, v))
        FUZZ_CHECK(n >= box::answer_head && static_cast<uint8_t>(v) <= static_cast<uint8_t>(box::verdict::no_answer),
                   "an answer of a verdict no version has");
    FUZZ_CHECK(!(box::says_takes_connections(d, n) && box::take_answer(d, n, ticket, v)),
               "the mailbox's word read as an answer as well");
}

// ─── An HTTP/2 session as the resolver answers it ───────────────────────────

struct node
{
    std::unique_ptr<h2::stream> h2s{new h2::stream};
    std::string head, body;
    bool asked{false};
    bool gone{false};
};
using handle = std::shared_ptr<node>;
using session = h2::session<handle>;

struct host
{
    session& s;
    bool erred{false};
    bool closed{false};
    std::set<uint32_t> opened, answered;

    explicit host(session& of) : s(of) {}

    bool gone() const { return closed; }
    void close_now() { closed = true; }
    void want_more() {}
    void conn_error(uint32_t code)
    {
        erred = true;
        if (!s.goaway_sent)
            h2::put_goaway(s.ctl, s.last_sid, code);
        s.goaway_sent = true;
        if (code != h2::NO_ERROR)
        {
            s.close_when_flushed = true;
            s.dying = true;
        }
    }
    void stream_gone(const handle& h)
    {
        if (h->gone)
            return;
        h->gone = true;
        s.streams.erase(h->h2s->sid);
    }
    handle make(uint32_t) { return std::make_shared<node>(); }

    void answer(const handle& h, int status, std::string_view body)
    {
        h->asked = true;
        if (doh::frame_stream_answer(s, *h->h2s, status, status == 200 ? doh::media_type : "text/plain", body,
                                     status == 200 ? 300 : -1, "h3=\":443\"; ma=86400"))
            FUZZ_CHECK(answered.insert(h->h2s->sid).second, "a stream answered twice");
    }
    // As the resolver asks a stream that is whole: its question, answered here with the question itself.
    void ask(const handle& h)
    {
        if (h->asked)
            return;
        doh::stream_question q;
        const int status = doh::take_stream(h->head, h->body, q);
        if (status == 0)
        {
            FUZZ_CHECK(h->head.starts_with("GET ") || h->head.starts_with("POST "), "a question taken from no GET or POST");
            FUZZ_CHECK(q.msg.size() >= 12 && q.msg.size() <= 65535, "a question that is no DNS message");
            answer(h, 200, q.msg);
        }
        else
        {
            FUZZ_CHECK(status >= 400 && status < 500, "a request refused with a status that is not the client's");
            answer(h, status, "refused\n");
        }
    }
    void start(const handle& h, mux::request& mr, int answer_status)
    {
        opened.insert(h->h2s->sid);
        if (answer_status != 0)
        {
            answer(h, answer_status, "the request could not be read\n");
            return;
        }
        h->head = std::move(mr.line);
        if (h->h2s->remote_closed)
            ask(h);
    }
    void body(const handle& h, std::string_view d)
    {
        h2::give_back(s, static_cast<uint32_t>(d.size()));
        if (h->asked)
            return;
        if (h->body.size() + d.size() > 65535)
        {
            answer(h, 413, "a DNS message is at most 65535 bytes\n");
            return;
        }
        h->body.append(d);
        if (h->h2s->remote_closed)
            ask(h);
    }
    void body_end(const handle& h) { ask(h); }
    void count(h2::event) {}
};

// What the client's connection-level WINDOW_UPDATEs add up to, which bounds the DATA this side may send.
uint64_t credit_of(std::string_view in)
{
    uint64_t credit = h2::default_window;
    while (in.size() >= h2::head_len)
    {
        const h2::frame_head f = h2::parse_head(in.data());
        if (in.size() < h2::head_len + f.len)
            break;
        if (f.type == h2::WINDOW_UPDATE && f.sid == 0 && f.len == 4)
            credit += h2::rd32(in.data() + h2::head_len) & 0x7fffffffu;
        in.remove_prefix(h2::head_len + f.len);
    }
    return credit;
}

void http2(uint8_t how, size_t cut, const uint8_t* d, size_t n)
{
    std::string in;
    if (how & 4)
    {
        in.assign(h2::preface);
        h2::put_settings(in, {});
    }
    in.append(reinterpret_cast<const char*>(d), n);
    const bool spoke = std::string_view(in).starts_with(h2::preface);
    const uint64_t credit = spoke ? credit_of(std::string_view(in).substr(h2::preface.size())) : h2::default_window;

    session s;
    s.began = s.window_start = std::chrono::steady_clock::now();
    host h(s);
    std::string frag, wire;
    const auto turn = [&] {
        h2::drain(s, wire, 0, s.out_high, [](const handle&) {}, [&](const handle& st) { h.stream_gone(st); },
                  [](const handle&) {});
    };
    for (size_t at = 0; at < in.size() && !h.closed; at += cut)
    {
        const size_t k = std::min(cut, in.size() - at);
        if (h2::feed(s, frag, in.data() + at, k, 8192, h))
            turn();
        FUZZ_CHECK(s.streams.size() <= s.max_live, "more streams open than the session allows");
    }
    for (int i = 0; i < 4 && !h.closed; ++i)
        turn();

    // Whole frames of a server's types; DATA within the client's windows, on its streams, and as long as each answer's
    // content-length says.
    std::map<uint32_t, uint64_t> data_of, length_of;
    std::set<uint32_t> ended;
    socketley::hpack::decoder dec{4096};
    uint64_t data_out = 0;
    for (std::string_view w = wire; !w.empty();)
    {
        FUZZ_CHECK(w.size() >= h2::head_len, "a frame written with no whole head");
        const h2::frame_head f = h2::parse_head(w.data());
        FUZZ_CHECK(w.size() >= h2::head_len + f.len, "a frame written shorter than its length");
        FUZZ_CHECK(f.type == h2::DATA || f.type == h2::HEADERS || f.type == h2::CONTINUATION ||
                       f.type == h2::RST_STREAM || f.type == h2::SETTINGS || f.type == h2::PING || f.type == h2::GOAWAY ||
                       f.type == h2::WINDOW_UPDATE,
                   "a frame written of a type no server sends");
        const std::string_view pl(w.data() + h2::head_len, f.len);
        if (f.type == h2::DATA || f.type == h2::HEADERS)
            FUZZ_CHECK(h.opened.count(f.sid) == 1, "an answer on a stream the client never opened");
        if (f.type == h2::DATA)
        {
            data_out += f.len;
            data_of[f.sid] += f.len;
            if (f.flags & h2::END_STREAM)
                ended.insert(f.sid);
        }
        // This side's blocks fit one frame each (a DoH answer's fields are short), so each is read whole.
        if (f.type == h2::HEADERS && (f.flags & h2::END_HEADERS))
        {
            std::string block(pl);
            std::vector<socketley::hpack::header> fields;
            FUZZ_CHECK(dec.decode(block, fields, 64 * 1024) == socketley::hpack::decoder::result::ok,
                       "an answer's header block this side cannot read back");
            FUZZ_CHECK(!fields.empty() && fields.front().name == ":status", "an answer whose first field is no status");
            for (const auto& fl : fields)
                if (fl.name == "content-length")
                    length_of[f.sid] = std::stoull(fl.value);
        }
        w.remove_prefix(h2::head_len + f.len);
    }
    FUZZ_CHECK(data_out <= credit, "more DATA sent than the windows the client gave");
    for (const uint32_t sid : ended)
        if (const auto it = length_of.find(sid); it != length_of.end())
            FUZZ_CHECK(data_of[sid] == it->second, "an answer's DATA not as long as its content-length");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::current_data() = data;
    fuzz::current_size() = size;
    if (size < 2 || size > (128u << 10))
        return 0;
    const uint8_t how = data[0];
    const size_t cut = 1 + data[1] * 37u;
    const uint8_t* d = data + 2;
    const size_t n = size - 2;
    switch (how & 3)
    {
        case 0: hello(d, n); break;
        case 1: mailbox(d, n); break;
        default: http2(how, cut, d, n); break;
    }
    return 0;
}
