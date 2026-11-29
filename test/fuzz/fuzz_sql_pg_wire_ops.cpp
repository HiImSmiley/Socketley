// Fuzz target: the Postgres wire codec (socketley/shared/sql/pg_wire.h) -- what a client sends the sql pooler before
// and after it signs in, and what a server sends back.
//
// The first byte picks the mode (low two bits) and, for the streams, where the bytes are cut (the next byte):
//   * 0, a client's messages after the startup, each handed to the reader of its type;
//   * 1, a server's messages, the same;
//   * 2, a startup-phase packet: classify, its length, read_startup or read_cancel;
//   * 3, fields split at NUL built into messages by every builder and read back.
//
// Properties checked, beyond "did it crash":
//   * the same bytes frame into the same messages whole, cut at one point, or a byte at a time;
//   * every view a reader hands back lies inside the body it was given;
//   * a startup packet read_startup takes is built back byte for byte from what it read;
//   * whatever a builder writes, the reader of its message takes back field for field, and its head counts its size.
//
// WHAT THIS TARGET DOES NOT COVER: the sql runtime's adapter (sessions, the answer queue, renaming of prepared
// statements), TLS, and SCRAM (fuzz_sql_pg_auth_ops).

#include "fuzz_common.h"
#include "shared/sql/pg_wire.h"

#include <string>
#include <string_view>
#include <vector>

namespace pg = socketley::sql::pg;

namespace
{

bool inside(std::string_view v, std::string_view body)
{
    return v.empty() || (v.data() >= body.data() && v.data() + v.size() <= body.data() + body.size());
}

#define IN(v) FUZZ_CHECK(inside((v), body), "a reader's view lies outside its body")

struct framed
{
    char type;
    std::string bytes;
};

// The messages of `in`, as one buffer would frame them; stops at a head whose length is under 4.
std::vector<framed> frame_whole(std::string_view in)
{
    std::vector<framed> out;
    while (true)
    {
        const auto h = pg::peek(in);
        if (!h || h->len < 4 || in.size() < h->total())
            break;
        out.push_back({h->type, std::string(in.substr(0, h->total()))});
        in.remove_prefix(h->total());
    }
    return out;
}

// The same, fed in pieces of `cut` bytes into a buffer that keeps what is not whole yet.
std::vector<framed> frame_cut(std::string_view in, size_t cut)
{
    std::vector<framed> out;
    std::string pending;
    bool broken = false;
    while (!in.empty() && !broken)
    {
        const size_t take = cut < in.size() ? cut : in.size();
        pending.append(in.substr(0, take));
        in.remove_prefix(take);
        std::string_view view(pending);
        size_t used = 0;
        while (true)
        {
            const auto h = pg::peek(view);
            if (!h)
                break;
            if (h->len < 4)
            {
                broken = true;
                break;
            }
            if (view.size() < h->total())
                break;
            out.push_back({h->type, std::string(view.substr(0, h->total()))});
            view.remove_prefix(h->total());
            used += h->total();
        }
        pending.erase(0, used);
    }
    return out;
}

void read_front(char type, std::string_view body)
{
    std::string_view a, b;
    uint32_t n = 0;
    pg::parse_view pv;
    pg::bind_view bv;
    pg::target_view tv;
    switch (type)
    {
    case 'Q':
        if (pg::read_query(body, a))
            IN(a);
        break;
    case 'P':
        if (pg::read_parse(body, pv))
        {
            IN(pv.name);
            IN(pv.query);
            IN(pv.param_types);
            FUZZ_CHECK(pv.param_types.size() == size_t(pv.param_count) * 4, "Parse's types are not count * 4 bytes");
        }
        break;
    case 'B':
        if (pg::read_bind(body, bv))
        {
            IN(bv.portal);
            IN(bv.statement);
            FUZZ_CHECK(bv.rest_at <= body.size(), "Bind's rest begins past its body");
            FUZZ_CHECK(bv.rest_at == bv.portal.size() + 1 + bv.statement.size() + 1, "Bind's rest is not after the names");
        }
        break;
    case 'D':
    case 'C':
        if (type == 'D' ? pg::read_describe(body, tv) : pg::read_close(body, tv))
        {
            IN(tv.name);
            FUZZ_CHECK(tv.kind == 'S' || tv.kind == 'P', "a target of another kind");
        }
        break;
    case 'E':
        if (pg::read_execute(body, a, n))
            IN(a);
        break;
    default:
        break;
    }
    (void)b;
}

void read_back(char type, std::string_view body)
{
    std::string_view a, b;
    uint32_t n = 0;
    uint64_t rows = 0;
    char status = 0;
    pg::error_view ev;
    switch (type)
    {
    case 'Z':
        if (pg::read_ready(body, status))
            FUZZ_CHECK(status == 'I' || status == 'T' || status == 'E', "a ReadyForQuery of another status");
        break;
    case 'E':
    case 'N':
        if (pg::read_error(body, ev))
        {
            IN(ev.severity);
            IN(ev.severity_v);
            IN(ev.sqlstate);
            IN(ev.message);
            IN(ev.detail);
            IN(ev.hint);
            IN(ev.position);
            IN(ev.where);
        }
        break;
    case 'S':
        if (pg::read_param_status(body, a, b))
        {
            IN(a);
            IN(b);
        }
        break;
    case 'K':
        if (pg::read_backend_key(body, n, a))
        {
            IN(a);
            FUZZ_CHECK(a.size() >= 4 && a.size() <= pg::max_cancel_secret, "a cancel secret out of bounds");
        }
        break;
    case 'C':
        if (pg::read_command_complete(body, a, rows))
            IN(a);
        break;
    case 'A':
        if (pg::read_notification(body, n, a, b))
        {
            IN(a);
            IN(b);
        }
        break;
    case 'R':
        if (pg::read_auth(body, n, a))
            IN(a);
        break;
    default:
        break;
    }
}

void streams(std::string_view in, uint8_t cut, bool front)
{
    const auto whole = frame_whole(in);
    const auto pieces = frame_cut(in, size_t(cut % 64) + 1);
    const auto bytes = frame_cut(in, 1);
    FUZZ_CHECK(whole.size() == pieces.size() && whole.size() == bytes.size(), "cutting changed how many messages framed");
    for (size_t i = 0; i < whole.size(); ++i)
    {
        FUZZ_CHECK(whole[i].bytes == pieces[i].bytes && whole[i].bytes == bytes[i].bytes, "cutting changed a message");
        const std::string_view body = std::string_view(whole[i].bytes).substr(pg::head_size);
        if (front)
            read_front(whole[i].type, body);
        else
            read_back(whole[i].type, body);
    }
}

void startup(std::string_view in)
{
    const pg::first_packet k = pg::classify(in);
    const uint32_t len = pg::startup_length(in);
    if (k == pg::first_packet::need_more || k == pg::first_packet::direct_tls || k == pg::first_packet::bad)
        return;
    FUZZ_CHECK(len >= 8 && len <= pg::max_startup_packet, "a packet classified with a length out of bounds");
    if (in.size() < len)
        return;
    const std::string_view body = in.substr(0, len);
    if (k == pg::first_packet::cancel)
    {
        pg::cancel_view c;
        if (pg::read_cancel(body, c))
        {
            IN(c.secret);
            FUZZ_CHECK(c.secret.size() >= 4 && c.secret.size() <= pg::max_cancel_secret, "a cancel secret out of bounds");
        }
        return;
    }
    if (k != pg::first_packet::startup)
        return;
    pg::startup_view v;
    std::string why;
    if (!pg::read_startup(body, v, why))
    {
        FUZZ_CHECK(!why.empty(), "a refused startup packet says no why");
        return;
    }
    for (size_t i = 0; i < v.count; ++i)
    {
        IN(v.params[i].key);
        IN(v.params[i].value);
    }
    // What was read builds back the same bytes.
    std::string again;
    pg::build_startup(again, v.version, v.params.data(), v.count);
    FUZZ_CHECK(again == body, "a startup packet does not build back from what was read");
}

std::string_view field(std::vector<std::string_view>& f, size_t i)
{
    return i < f.size() ? f[i] : std::string_view{};
}

void round_trip(std::string_view in, uint8_t pick)
{
    std::vector<std::string_view> f;
    for (size_t at = 0; at <= in.size();)
    {
        const size_t nul = in.find('\0', at);
        const size_t end = nul == std::string_view::npos ? in.size() : nul;
        f.push_back(in.substr(at, end - at));
        at = end + 1;
    }
    socketley::arena a;
    {
        std::string types(field(f, 2).substr(0, field(f, 2).size() & ~size_t(3)));
        const uint16_t count = static_cast<uint16_t>(types.size() / 4);
        const std::string_view m = pg::build_parse(a, field(f, 0), field(f, 1), types, count);
        const auto h = pg::peek(m);
        FUZZ_CHECK(h && h->total() == m.size() && h->type == 'P', "Parse's head does not count it");
        pg::parse_view pv;
        FUZZ_CHECK(pg::read_parse(m.substr(pg::head_size), pv), "a built Parse is not read back");
        FUZZ_CHECK(pv.name == field(f, 0) && pv.query == field(f, 1) && pv.param_types == types &&
                       pv.param_count == count,
                   "a built Parse reads back other fields");
    }
    {
        const std::string_view rest = field(f, 3);
        const std::string_view head = pg::build_bind_head(a, field(f, 0), field(f, 1), rest.size());
        const std::string m = std::string(head) + std::string(rest);
        const auto h = pg::peek(m);
        FUZZ_CHECK(h && h->total() == m.size() && h->type == 'B', "Bind's head does not count its rest");
        pg::bind_view bv;
        FUZZ_CHECK(pg::read_bind(std::string_view(m).substr(pg::head_size), bv), "a built Bind is not read back");
        FUZZ_CHECK(bv.portal == field(f, 0) && bv.statement == field(f, 1) &&
                       std::string_view(m).substr(pg::head_size + bv.rest_at) == rest,
                   "a built Bind reads back other fields");
    }
    {
        const char kind = pick & 4 ? 'S' : 'P';
        const std::string_view m = pick & 8 ? pg::build_describe(a, kind, field(f, 0)) : pg::build_close(a, kind, field(f, 0));
        pg::target_view tv;
        const bool ok = pick & 8 ? pg::read_describe(m.substr(pg::head_size), tv) : pg::read_close(m.substr(pg::head_size), tv);
        FUZZ_CHECK(ok && tv.kind == kind && tv.name == field(f, 0), "a built Describe or Close reads back other fields");
        std::string_view text;
        FUZZ_CHECK(pg::read_query(pg::build_query(a, field(f, 1)).substr(pg::head_size), text) && text == field(f, 1),
                   "a built Query reads back another text");
    }
    {
        std::string out;
        pg::build_error(out, field(f, 0), field(f, 1), field(f, 2), field(f, 3));
        const auto h = pg::peek(out);
        FUZZ_CHECK(h && h->total() == out.size() && h->type == 'E', "ErrorResponse's head does not count it");
        pg::error_view ev;
        FUZZ_CHECK(pg::read_error(std::string_view(out).substr(pg::head_size), ev), "a built ErrorResponse is not read back");
        FUZZ_CHECK(ev.severity == field(f, 0) && ev.severity_v == field(f, 0) && ev.sqlstate == field(f, 1) &&
                       ev.message == field(f, 2) && ev.detail == field(f, 3),
                   "a built ErrorResponse reads back other fields");
        out.clear();
        pg::build_param_status(out, field(f, 0), field(f, 1));
        std::string_view n, v;
        FUZZ_CHECK(pg::read_param_status(std::string_view(out).substr(pg::head_size), n, v) && n == field(f, 0) &&
                       v == field(f, 1),
                   "a built ParameterStatus reads back other fields");
    }
    {
        std::vector<pg::kv> params;
        for (size_t i = 0; i + 1 < f.size() && params.size() < pg::max_startup_params; i += 2)
            if (!f[i].empty())
                params.push_back({f[i], f[i + 1]});
        std::string out;
        pg::build_startup(out, pg::version_3_0, params.data(), params.size());
        if (out.size() <= pg::max_startup_packet)
        {
            pg::startup_view v;
            std::string why;
            FUZZ_CHECK(pg::read_startup(out, v, why) && v.count == params.size(), "a built startup packet is not read back");
            for (size_t i = 0; i < params.size(); ++i)
                FUZZ_CHECK(v.params[i].key == params[i].key && v.params[i].value == params[i].value,
                           "a built startup packet reads back other parameters");
        }
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;
    fuzz::set_current(data, size);
    const std::string_view rest(reinterpret_cast<const char*>(data + 2), size - 2);
    switch (data[0] & 3)
    {
    case 0: streams(rest, data[1], true); break;
    case 1: streams(rest, data[1], false); break;
    case 2: startup(rest); break;
    default: round_trip(rest, data[0]); break;
    }
    return 0;
}
