// Fuzz target: the MySQL/MariaDB wire readers of socketley/shared/sql/my_wire.h -- what a client sends a sql runtime
// before and after it signs in, and what a server sends back through the pooler.
//
// The first byte picks the reader and the capability set (low nibble: reader; high nibble: caps), the rest is one
// payload, or for the framing readers a stream of packets.
//
// Properties checked, beyond "did it crash":
//   * every view a reader gives points inside the payload it was given;
//   * what a reader took, built again and read again, gives the same fields (greeting, client answer, OK, ERR,
//     column definition, text row);
//   * whole_packet and payload_of agree on the payload's length, and the bytes they say a packet takes are there;
//   * a compressed packet never opens to more than the limit or to other than the length its head names.
//
// WHAT THIS TARGET DOES NOT COVER: the plugins' exchanges (fuzz_sql_my_auth_ops), the pooler's state around the
// packets, TLS.

#include "fuzz_common.h"
#include "shared/sql/my_wire.h"

#include <array>
#include <string>
#include <string_view>
#include <vector>

namespace my = socketley::sql::my;

namespace
{

std::string_view g_in;

bool inside(std::string_view v)
{
    if (v.empty())
        return true;
    return v.data() >= g_in.data() && v.data() + v.size() <= g_in.data() + g_in.size();
}

uint64_t caps_of(uint8_t hi)
{
    uint64_t c = my::cap::protocol_41 | my::cap::secure_connection | my::cap::plugin_auth;
    if (hi & 1)
        c |= my::cap::session_track | my::cap::transactions;
    if (hi & 2)
        c |= my::cap::deprecate_eof | my::cap::optional_metadata;
    if (hi & 4)
        c |= my::cap::query_attributes | my::cap::plugin_auth_lenenc | my::cap::connect_attrs | my::cap::connect_with_db;
    if (hi & 8)
        c = (c & ~my::cap::long_password) | my::cap::mariadb_extended_type_info | my::cap::mariadb_cache_metadata;
    else
        c |= my::cap::long_password;
    return c;
}

void framing(std::string_view in)
{
    size_t len = 0;
    uint8_t seq = 0;
    const size_t n = my::whole_packet(in, len, seq);
    FUZZ_CHECK(n <= in.size(), "whole_packet says a packet takes more bytes than there are");
    if (n == 0)
        return;
    FUZZ_CHECK(len <= n, "a payload longer than the packets that carry it");
    std::string scratch;
    const std::string_view p = my::payload_of(in, scratch);
    FUZZ_CHECK(p.size() == len, "whole_packet and payload_of disagree on the payload's length");
    // Framed again, the payload opens to itself.
    std::string again;
    my::append_packet(again, p, seq);
    size_t len2 = 0;
    uint8_t seq2 = 0;
    FUZZ_CHECK(my::whole_packet(again, len2, seq2) == again.size() && len2 == len && seq2 == seq,
               "a payload framed again is not one whole packet of the same length");
}

void greeting(std::string_view in)
{
    my::handshake h;
    std::string why;
    if (!my::read_handshake(in, h, why))
        return;
    FUZZ_CHECK(inside(h.server_version) && inside(h.plugin), "a greeting's view points outside it");
    FUZZ_CHECK(h.nonce_len <= h.nonce_bytes.size(), "a nonce longer than its buffer");
    if (!(h.caps & my::cap::secure_connection) || !(h.caps & my::cap::plugin_auth) || h.nonce_len != 20 ||
        h.nonce().find('\0') != std::string_view::npos || h.plugin.find('\0') != std::string_view::npos ||
        h.server_version.find('\0') != std::string_view::npos)
        return;
    std::string p;
    my::build_handshake(p, h);
    my::handshake r;
    FUZZ_CHECK(my::read_handshake(p, r, why), "a greeting built from one that was read is refused");
    FUZZ_CHECK(r.server_version == h.server_version && r.connection_id == h.connection_id && r.nonce() == h.nonce() &&
                   r.caps == h.caps && r.charset == h.charset && r.status == h.status && r.plugin == h.plugin,
               "a greeting read, built and read again changed");
}

void answer(std::string_view in, uint64_t server_caps)
{
    my::handshake_response r;
    std::string why;
    if (!my::read_handshake_response(in, server_caps, r, why))
        return;
    FUZZ_CHECK(inside(r.user) && inside(r.auth) && inside(r.database) && inside(r.plugin) && inside(r.attrs),
               "an answer's view points outside it");
    if (r.ssl_request)
        return;
    std::string p;
    my::build_handshake_response(p, r);
    my::handshake_response b;
    FUZZ_CHECK(my::read_handshake_response(p, server_caps, b, why), "an answer built from one that was read is refused");
    FUZZ_CHECK(b.caps == r.caps && b.user == r.user && b.database == r.database && b.plugin == r.plugin &&
                   b.attrs == r.attrs && (b.auth == r.auth || r.auth.size() > 255),
               "a client's answer read, built and read again changed");
}

void ok_err_eof(std::string_view in, uint64_t caps)
{
    my::ok_packet ok;
    if (my::read_ok(in, caps, ok))
    {
        FUZZ_CHECK(inside(ok.info) && inside(ok.session_state), "an OK's view points outside it");
        std::string_view s = ok.session_state, d, a, b;
        my::track t;
        while (my::next_track(s, t, d))
        {
            FUZZ_CHECK(inside(d), "a tracked entry points outside the OK");
            if (t == my::track::system_variables && my::read_track_variable(d, a, b))
                FUZZ_CHECK(inside(a) && inside(b), "a tracked variable points outside the OK");
        }
        FUZZ_CHECK(s.empty(), "read_ok took a session state its entries do not fill");
        if ((caps & my::cap::session_track) && in[0] == 0)
        {
            std::string p;
            my::build_ok(p, caps, ok);
            my::ok_packet r;
            FUZZ_CHECK(my::read_ok(p, caps, r), "an OK built from one that was read is refused");
            FUZZ_CHECK(r.affected_rows == ok.affected_rows && r.last_insert_id == ok.last_insert_id &&
                           r.status == ok.status && r.warnings == ok.warnings && r.info == ok.info &&
                           ((ok.status & my::status::session_state_changed) ? r.session_state == ok.session_state
                                                                            : true),
                       "an OK read, built and read again changed");
        }
    }
    my::err_packet e;
    if (my::read_err(in, caps, e))
    {
        FUZZ_CHECK(inside(e.sqlstate) && inside(e.message), "an ERR's view points outside it");
        if (e.sqlstate.size() == 5)
        {
            std::string p;
            my::build_err(p, my::cap::protocol_41, e.code, e.sqlstate, e.message);
            my::err_packet r;
            FUZZ_CHECK(my::read_err(p, my::cap::protocol_41, r) && r.code == e.code && r.sqlstate == e.sqlstate &&
                           r.message == e.message,
                       "an ERR read, built and read again changed");
        }
    }
    uint16_t w = 0, st = 0;
    if (my::read_eof(in, w, st))
        FUZZ_CHECK(my::ends_rows(in, caps), "an EOF that does not end rows");
}

void commands(std::string_view in, uint64_t caps)
{
    my::query_view q;
    if (my::read_query(in, caps, q))
        FUZZ_CHECK(inside(q.text) && inside(q.attrs) && q.text.data() + q.text.size() == in.data() + in.size(),
                   "a query's text is not the rest of the packet");
    my::prepare_ok po;
    if (my::read_prepare_ok(in, caps, po))
    {
        std::string p;
        my::build_prepare_ok(p, caps, po);
        my::prepare_ok r;
        FUZZ_CHECK(my::read_prepare_ok(p, caps, r) && r.stmt_id == po.stmt_id && r.columns == po.columns &&
                       r.params == po.params && r.warnings == po.warnings,
                   "a PREPARE OK read, built and read again changed");
    }
    if (in.size() < 2)
        return;
    const uint16_t params = static_cast<uint8_t>(in[in.size() - 1]) % 8;
    my::execute_view e;
    std::string why;
    if (my::read_stmt_execute(in, caps, params, {}, e, why))
    {
        FUZZ_CHECK(inside(e.null_bitmap) && inside(e.types) && inside(e.values), "an execute's view points outside it");
        std::string_view ts = e.types, name;
        uint16_t t = 0;
        uint64_t n = 0;
        while (my::next_param_type(ts, e.named, t, name))
            ++n;
        FUZZ_CHECK(!e.types_bound || (n == e.param_count && ts.empty()), "an execute's types are not its count");
        // Walking the values never runs past the packet.
        std::string_view vs = e.values;
        ts = e.types;
        for (uint64_t i = 0; i < n && my::next_param_type(ts, e.named, t, name); ++i)
        {
            if (my::param_is_null(e.null_bitmap, i))
                continue;
            const int64_t sz = my::binary_value_size(static_cast<my::field_type>(t & 0xff), vs);
            if (sz < 0)
                break;
            FUZZ_CHECK(static_cast<size_t>(sz) <= vs.size(), "a binary value longer than what is left");
            vs.remove_prefix(static_cast<size_t>(sz));
        }
    }
}

void results(std::string_view in, uint64_t caps)
{
    uint64_t columns = 0;
    bool follows = true;
    if (my::read_column_count(in, caps, columns, follows))
        FUZZ_CHECK(columns > 0 && columns <= 65535, "a column count out of range");
    my::column_def c;
    if (my::read_column_def(in, caps, c))
    {
        FUZZ_CHECK(inside(c.catalog) && inside(c.schema) && inside(c.table) && inside(c.org_table) &&
                       inside(c.name) && inside(c.org_name) && inside(c.extended),
                   "a column definition's view points outside it");
        std::string p;
        my::build_column_def(p, caps, c);
        my::column_def r;
        FUZZ_CHECK(my::read_column_def(p, caps, r) && r.schema == c.schema && r.table == c.table &&
                       r.org_table == c.org_table && r.name == c.name && r.org_name == c.org_name &&
                       r.extended == c.extended && r.charset == c.charset && r.length == c.length &&
                       r.type == c.type && r.flags == c.flags && r.decimals == c.decimals,
                   "a column definition read, built and read again changed");
    }
    if (in.empty())
        return;
    const size_t n = static_cast<uint8_t>(in[0]) % 9;
    std::array<my::value_view, 8> vals;
    if (my::read_text_row(in, std::span(vals.data(), n)))
    {
        for (size_t i = 0; i < n; ++i)
            FUZZ_CHECK(inside(vals[i].bytes), "a text value points outside its row");
        std::string p;
        my::build_text_row(p, std::span<const my::value_view>(vals.data(), n));
        std::array<my::value_view, 8> back;
        FUZZ_CHECK(my::read_text_row(p, std::span(back.data(), n)), "a text row built from the values read is refused");
        for (size_t i = 0; i < n; ++i)
            FUZZ_CHECK(back[i].null == vals[i].null && back[i].bytes == vals[i].bytes,
                       "a text row read, built and read again changed");
    }
    std::array<my::field_type, 8> types;
    for (size_t i = 0; i < 8; ++i)
        types[i] = static_cast<my::field_type>(i < in.size() ? static_cast<uint8_t>(in[in.size() - 1 - i]) : 0);
    if (my::read_binary_row(in, std::span(types.data(), n), std::span(vals.data(), n)))
        for (size_t i = 0; i < n; ++i)
            FUZZ_CHECK(inside(vals[i].bytes), "a binary value points outside its row");
}

void compressed(std::string_view in)
{
    my::compressed_head h;
    if (!my::peek_compressed(in, h))
        return;
    const std::string_view body = in.substr(my::compressed_header_bytes);
    std::string out;
    constexpr size_t limit = 1 << 16;
    if (my::open_compressed(h, body, out, limit))
    {
        FUZZ_CHECK(out.size() <= limit, "a compressed packet opened past the limit");
        FUZZ_CHECK(h.raw_len == 0 ? out == body : out.size() == h.raw_len, "a compressed packet opened to another length");
    }
    // Whatever went in, compressed and opened again, is itself.
    std::string z;
    my::append_compressed(z, body, 0);
    std::string back;
    std::string_view rest = z;
    while (!rest.empty())
    {
        FUZZ_CHECK(my::peek_compressed(rest, h), "a compressed packet written without its head");
        FUZZ_CHECK(rest.size() >= my::compressed_header_bytes + h.len, "a compressed packet written short");
        FUZZ_CHECK(my::open_compressed(h, rest.substr(my::compressed_header_bytes, h.len), back, 1 << 24),
                   "a compressed packet written does not open");
        rest.remove_prefix(my::compressed_header_bytes + h.len);
    }
    FUZZ_CHECK(back == body, "bytes compressed and opened again changed");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;
    data = fuzz::never_null(data);
    const uint8_t sel = data[0];
    const std::string payload(reinterpret_cast<const char*>(data + 1), size - 1);
    g_in = payload;
    const uint64_t caps = caps_of(sel >> 4);
    switch (sel & 0x0f)
    {
    case 0: framing(payload); break;
    case 1: greeting(payload); break;
    case 2: answer(payload, caps); break;
    case 3: ok_err_eof(payload, caps); break;
    case 4: commands(payload, caps); break;
    case 5: results(payload, caps); break;
    case 6: compressed(payload); break;
    default:
        // Every reader over the same bytes.
        framing(payload);
        greeting(payload);
        answer(payload, caps);
        ok_err_eof(payload, caps);
        commands(payload, caps);
        results(payload, caps);
        break;
    }
    return 0;
}
