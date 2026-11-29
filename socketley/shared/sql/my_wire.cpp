#include "my_wire.h"

#include <algorithm>
#include <cstring>

#include "../util/byte_codec.h"
#include "../util/zlib.h"

namespace socketley::sql::my
{

namespace
{

inline uint8_t u8(std::string_view in, size_t at) { return static_cast<uint8_t>(in[at]); }

bool take(std::string_view in, size_t& at, size_t n, std::string_view& out)
{
    if (at > in.size() || in.size() - at < n)
        return false;
    out = in.substr(at, n);
    at += n;
    return true;
}

bool take16(std::string_view in, size_t& at, uint16_t& v)
{
    if (at > in.size() || in.size() - at < 2)
        return false;
    v = bytes::load16(in.data() + at);
    at += 2;
    return true;
}

bool take32(std::string_view in, size_t& at, uint32_t& v)
{
    if (at > in.size() || in.size() - at < 4)
        return false;
    v = bytes::load32(in.data() + at);
    at += 4;
    return true;
}

void zeros(std::string& out, size_t n) { out.append(n, '\0'); }

// The longest user name and schema name any server takes, with room for four bytes a character.
constexpr size_t name_cap = 512;
// A connection-attribute block is at most 64 KiB in MySQL.
constexpr size_t attrs_cap = 65536;
// MySQL's limit of parameters a statement takes.
constexpr uint64_t param_cap = 65535;

}   // namespace

// ---- Framing ----

bool peek(std::string_view in, head& out)
{
    if (in.size() < header_bytes)
        return false;
    out.len = bytes::load24(in.data());
    out.seq = u8(in, 3);
    return true;
}

size_t whole_packet(std::string_view in, size_t& payload_len, uint8_t& seq)
{
    size_t at = 0, total = 0;
    bool first = true;
    for (;;)
    {
        head h;
        if (!peek(in.substr(at), h))
            return 0;
        if (in.size() - at - header_bytes < h.len)
            return 0;
        if (first)
            seq = h.seq;
        first = false;
        total += h.len;
        at += header_bytes + h.len;
        if (h.len < max_payload)
        {
            payload_len = total;
            return at;
        }
    }
}

std::string_view payload_of(std::string_view in, std::string& scratch)
{
    head h;
    if (!peek(in, h))
        return {};
    if (h.len < max_payload)
        return in.substr(header_bytes, h.len);
    scratch.clear();
    size_t at = 0;
    for (;;)
    {
        if (!peek(in.substr(at), h) || in.size() - at - header_bytes < h.len)
            return {};
        scratch.append(in.substr(at + header_bytes, h.len));
        at += header_bytes + h.len;
        if (h.len < max_payload)
            return scratch;
    }
}

void put_head(char* at, uint32_t len, uint8_t seq)
{
    bytes::store24(at, len);
    at[3] = static_cast<char>(seq);
}

uint8_t append_packet(std::string& out, std::string_view payload, uint8_t seq)
{
    for (;;)
    {
        const size_t n = std::min<size_t>(payload.size(), max_payload);
        bytes::append24(out, static_cast<uint32_t>(n));
        out += static_cast<char>(seq++);
        out.append(payload.substr(0, n));
        payload.remove_prefix(n);
        if (n < max_payload)
            return seq;
    }
}

// ---- Length-encoded integers and strings ----

bool read_lenenc(std::string_view in, size_t& at, uint64_t& v)
{
    if (at >= in.size())
        return false;
    const uint8_t b = u8(in, at);
    int n = 0;
    if (b < 0xfb)
    {
        v = b;
        ++at;
        return true;
    }
    if (b == 0xfc)
        n = 2;
    else if (b == 0xfd)
        n = 3;
    else if (b == 0xfe)
        n = 8;
    else
        return false;
    if (in.size() - at - 1 < static_cast<size_t>(n))
        return false;
    v = 0;
    for (int i = 0; i < n; ++i)
        v |= static_cast<uint64_t>(u8(in, at + 1 + i)) << (8 * i);
    at += 1 + n;
    return true;
}

bool read_lenenc_str(std::string_view in, size_t& at, std::string_view& out, size_t cap)
{
    size_t p = at;
    uint64_t n = 0;
    if (!read_lenenc(in, p, n) || n > cap || n > in.size() - p)
        return false;
    out = in.substr(p, n);
    at = p + n;
    return true;
}

bool read_nul_str(std::string_view in, size_t& at, std::string_view& out, size_t cap)
{
    if (at > in.size())
        return false;
    const size_t nul = in.find('\0', at);
    if (nul == std::string_view::npos || nul - at > cap)
        return false;
    out = in.substr(at, nul - at);
    at = nul + 1;
    return true;
}

size_t lenenc_size(uint64_t v)
{
    return v < 0xfb ? 1 : v <= 0xffff ? 3 : v <= 0xffffff ? 4 : 9;
}

void append_lenenc(std::string& out, uint64_t v)
{
    if (v < 0xfb)
    {
        out += static_cast<char>(v);
        return;
    }
    const int n = v <= 0xffff ? 2 : v <= 0xffffff ? 3 : 8;
    out += static_cast<char>(n == 2 ? 0xfc : n == 3 ? 0xfd : 0xfe);
    for (int i = 0; i < n; ++i)
        out += static_cast<char>(v >> (8 * i));
}

void append_lenenc_str(std::string& out, std::string_view s)
{
    append_lenenc(out, s.size());
    out.append(s);
}

// ---- Connection phase ----

bool read_handshake(std::string_view in, handshake& out, std::string& why)
{
    out = handshake{};
    if (in.empty())
    {
        why = "the server's greeting is empty";
        return false;
    }
    if (u8(in, 0) == 0xff)
    {
        err_packet e;
        why = read_err(in, cap::protocol_41, e) ? "the server refused the connection: " + std::string(e.message)
                                                : "the server refused the connection";
        return false;
    }
    if (u8(in, 0) != 10)
    {
        why = "the server speaks protocol " + std::to_string(u8(in, 0)) + ", not 10";
        return false;
    }
    size_t at = 1;
    std::string_view part1;
    uint16_t lower = 0;
    if (!read_nul_str(in, at, out.server_version, 255) || !take32(in, at, out.connection_id) ||
        !take(in, at, 8, part1) || at >= in.size() || !take16(in, ++at, lower))
    {
        why = "the server's greeting is cut short";
        return false;
    }
    std::memcpy(out.nonce_bytes.data(), part1.data(), 8);
    out.nonce_len = 8;
    out.caps = lower;
    if (at == in.size())
        return true;
    uint16_t upper = 0;
    std::string_view auth_len_byte, reserved;
    if (at + 1 > in.size())
    {
        why = "the server's greeting is cut short";
        return false;
    }
    out.charset = u8(in, at++);
    if (!take16(in, at, out.status) || !take16(in, at, upper) || !take(in, at, 1, auth_len_byte) ||
        !take(in, at, 10, reserved))
    {
        why = "the server's greeting is cut short";
        return false;
    }
    out.caps |= static_cast<uint64_t>(upper) << 16;
    if (out.mariadb())
        out.caps |= static_cast<uint64_t>(bytes::load32(reserved.data() + 6)) << 32;
    const size_t auth_len = static_cast<uint8_t>(auth_len_byte[0]);
    if (out.caps & cap::secure_connection)
    {
        const size_t n = std::max<size_t>(13, auth_len > 8 ? auth_len - 8 : 0);
        std::string_view part2;
        if (!take(in, at, n, part2))
        {
            // A server may end its greeting with the nonce's last byte and no NUL when it names no plugin.
            if (at < in.size() && !(out.caps & cap::plugin_auth))
                part2 = in.substr(at);
            else
            {
                why = "the server's greeting is cut short in its nonce";
                return false;
            }
            at = in.size();
        }
        if (!part2.empty() && part2.back() == '\0')
            part2.remove_suffix(1);
        if (part2.size() > out.nonce_bytes.size() - 8)
        {
            why = "the server's nonce is longer than 32 bytes";
            return false;
        }
        std::memcpy(out.nonce_bytes.data() + 8, part2.data(), part2.size());
        out.nonce_len = static_cast<uint8_t>(8 + part2.size());
    }
    if (out.caps & cap::plugin_auth)
    {
        // MySQL 5.5.7 to 5.5.9 left the NUL off the plugin's name.
        if (!read_nul_str(in, at, out.plugin, 64))
        {
            out.plugin = in.substr(std::min(at, in.size()));
            if (out.plugin.size() > 64)
            {
                why = "the server's plugin name is longer than 64 bytes";
                return false;
            }
        }
    }
    return true;
}

void build_handshake(std::string& out, const handshake& h)
{
    out += '\x0a';
    out.append(h.server_version);
    out += '\0';
    bytes::append32(out, h.connection_id);
    const std::string_view nonce = h.nonce();
    std::string_view part1 = nonce.substr(0, 8);
    out.append(part1);
    zeros(out, 8 - part1.size());
    out += '\0';
    bytes::append16(out, static_cast<uint16_t>(h.caps));
    out += static_cast<char>(h.charset);
    bytes::append16(out, h.status);
    bytes::append16(out, static_cast<uint16_t>(h.caps >> 16));
    out += static_cast<char>((h.caps & cap::plugin_auth) ? nonce.size() + 1 : 0);
    zeros(out, 6);
    if (h.mariadb())
        bytes::append32(out, static_cast<uint32_t>(h.caps >> 32));
    else
        zeros(out, 4);
    if (h.caps & cap::secure_connection)
    {
        const std::string_view part2 = nonce.size() > 8 ? nonce.substr(8) : std::string_view();
        out.append(part2);
        // At least 13 bytes, the nonce's NUL among them.
        zeros(out, std::max<size_t>(1, 13 - std::min<size_t>(12, part2.size())));
    }
    if (h.caps & cap::plugin_auth)
    {
        out.append(h.plugin);
        out += '\0';
    }
}

bool read_handshake_response(std::string_view in, uint64_t server_caps, handshake_response& out, std::string& why)
{
    out = handshake_response{};
    uint32_t lower = 0;
    size_t at = 0;
    if (!take32(in, at, lower))
    {
        why = "the client's answer is cut short";
        return false;
    }
    out.caps = lower;
    if (!(out.caps & cap::protocol_41))
    {
        why = "the client speaks the protocol of MySQL 4.0, which is not served";
        return false;
    }
    std::string_view charset, filler;
    if (!take32(in, at, out.max_packet) || !take(in, at, 1, charset) || !take(in, at, 23, filler))
    {
        why = "the client's answer is cut short";
        return false;
    }
    out.charset = static_cast<uint8_t>(charset[0]);
    // A MariaDB client of a MariaDB server puts its own bits in the last four bytes of the filler.
    if (!(server_caps & cap::long_password) && !(out.caps & cap::long_password))
        out.caps |= static_cast<uint64_t>(bytes::load32(filler.data() + 19)) << 32;
    if (at == in.size() && (out.caps & cap::ssl))
    {
        out.ssl_request = true;
        return true;
    }
    if (!read_nul_str(in, at, out.user, name_cap))
    {
        why = "the client's user name is not ended, or is longer than 512 bytes";
        return false;
    }
    bool ok = true;
    if (out.caps & cap::plugin_auth_lenenc)
        ok = read_lenenc_str(in, at, out.auth, 65535);
    else if (out.caps & cap::secure_connection)
    {
        ok = at < in.size();
        if (ok)
        {
            const size_t n = u8(in, at++);
            ok = take(in, at, n, out.auth);
        }
    }
    else
        ok = read_nul_str(in, at, out.auth, 255);
    if (!ok)
    {
        why = "the client's authentication data is cut short";
        return false;
    }
    if ((out.caps & cap::connect_with_db) && at < in.size() && !read_nul_str(in, at, out.database, name_cap))
    {
        why = "the client's database name is not ended, or is longer than 512 bytes";
        return false;
    }
    if ((out.caps & cap::plugin_auth) && at < in.size() && !read_nul_str(in, at, out.plugin, 64))
    {
        // Some clients end the plugin's name with the packet.
        out.plugin = in.substr(at);
        if (out.plugin.size() > 64 || out.plugin.find('\0') != std::string_view::npos)
        {
            why = "the client's plugin name is longer than 64 bytes";
            return false;
        }
        at = in.size();
    }
    if ((out.caps & cap::connect_attrs) && at < in.size())
    {
        if (!read_lenenc_str(in, at, out.attrs, attrs_cap))
        {
            why = "the client's connection attributes are cut short or longer than 64 KiB";
            return false;
        }
        std::string_view a = out.attrs, k, v;
        while (next_attr(a, k, v))
        {
        }
        if (!a.empty())
        {
            why = "the client's connection attributes are malformed";
            return false;
        }
    }
    if ((out.caps & cap::zstd) && at < in.size())
        out.zstd_level = u8(in, at++);
    if (at != in.size())
    {
        why = "bytes follow the client's answer";
        return false;
    }
    return true;
}

namespace
{

void response_head(std::string& out, uint64_t caps, uint32_t max_packet, uint8_t charset)
{
    bytes::append32(out, static_cast<uint32_t>(caps));
    bytes::append32(out, max_packet);
    out += static_cast<char>(charset);
    zeros(out, 19);
    bytes::append32(out, static_cast<uint32_t>(caps >> 32));
}

}   // namespace

void build_ssl_request(std::string& out, uint64_t caps, uint32_t max_packet, uint8_t charset)
{
    response_head(out, caps | cap::ssl, max_packet, charset);
}

void build_handshake_response(std::string& out, const handshake_response& r)
{
    response_head(out, r.caps, r.max_packet, r.charset);
    out.append(r.user);
    out += '\0';
    if (r.caps & cap::plugin_auth_lenenc)
        append_lenenc_str(out, r.auth);
    else if (r.caps & cap::secure_connection)
    {
        out += static_cast<char>(std::min<size_t>(r.auth.size(), 255));
        out.append(r.auth.substr(0, 255));
    }
    else
    {
        out.append(r.auth);
        out += '\0';
    }
    if (r.caps & cap::connect_with_db)
    {
        out.append(r.database);
        out += '\0';
    }
    if (r.caps & cap::plugin_auth)
    {
        out.append(r.plugin);
        out += '\0';
    }
    if (r.caps & cap::connect_attrs)
        append_lenenc_str(out, r.attrs);
    if (r.caps & cap::zstd)
        out += static_cast<char>(r.zstd_level);
}

bool next_attr(std::string_view& attrs, std::string_view& key, std::string_view& value)
{
    size_t at = 0;
    if (attrs.empty() || !read_lenenc_str(attrs, at, key) || !read_lenenc_str(attrs, at, value))
        return false;
    attrs.remove_prefix(at);
    return true;
}

bool read_auth_switch(std::string_view in, auth_switch& out)
{
    // A lone 0xfe asks for the pre-4.1 password hash, which is never answered.
    if (in.size() < 2 || u8(in, 0) != 0xfe)
        return false;
    size_t at = 1;
    if (!read_nul_str(in, at, out.plugin, 64))
        return false;
    out.data = in.substr(at);
    return true;
}

void build_auth_switch(std::string& out, std::string_view plugin, std::string_view data)
{
    out += '\xfe';
    out.append(plugin);
    out += '\0';
    out.append(data);
}

bool read_auth_more(std::string_view in, std::string_view& data)
{
    if (in.empty() || u8(in, 0) != 0x01)
        return false;
    data = in.substr(1);
    return true;
}

void build_auth_more(std::string& out, std::string_view data)
{
    out += '\x01';
    out.append(data);
}

// ---- OK, ERR, EOF ----

bool is_ok(std::string_view in) { return !in.empty() && u8(in, 0) == 0x00; }

bool is_err(std::string_view in) { return !in.empty() && u8(in, 0) == 0xff; }

bool read_ok(std::string_view in, uint64_t caps, ok_packet& out)
{
    out = ok_packet{};
    if (in.empty() || (u8(in, 0) != 0x00 && u8(in, 0) != 0xfe))
        return false;
    size_t at = 1;
    if (!read_lenenc(in, at, out.affected_rows) || !read_lenenc(in, at, out.last_insert_id))
        return false;
    if (caps & (cap::protocol_41 | cap::transactions))
    {
        if (!take16(in, at, out.status))
            return false;
        if ((caps & cap::protocol_41) && !take16(in, at, out.warnings))
            return false;
    }
    if (at == in.size())
        return true;
    // Servers write the info length-encoded whatever the capabilities, though the manual says it runs to the end.
    const size_t info_at = at;
    if (!read_lenenc_str(in, at, out.info))
    {
        if (caps & cap::session_track)
            return false;
        out.info = in.substr(info_at);
        return true;
    }
    if (!(caps & cap::session_track))
    {
        if (at != in.size())
            out.info = in.substr(info_at);
        return true;
    }
    if ((out.status & status::session_state_changed) && at < in.size())
    {
        if (!read_lenenc_str(in, at, out.session_state))
            return false;
        std::string_view s = out.session_state, d;
        track t;
        while (next_track(s, t, d))
        {
        }
        if (!s.empty())
            return false;
    }
    return at == in.size();
}

bool read_err(std::string_view in, uint64_t, err_packet& out)
{
    out = err_packet{};
    if (in.size() < 3 || u8(in, 0) != 0xff)
        return false;
    out.code = bytes::load16(in.data() + 1);
    size_t at = 3;
    if (at < in.size() && in[at] == '#')
    {
        if (in.size() - at < 6)
            return false;
        out.sqlstate = in.substr(at + 1, 5);
        at += 6;
    }
    out.message = in.substr(at);
    return true;
}

bool read_eof(std::string_view in, uint16_t& warnings, uint16_t& st)
{
    if (in.empty() || u8(in, 0) != 0xfe || in.size() >= 9)
        return false;
    warnings = st = 0;
    if (in.size() >= 5)
    {
        warnings = bytes::load16(in.data() + 1);
        st = bytes::load16(in.data() + 3);
    }
    return in.size() == 1 || in.size() == 5;
}

bool ends_rows(std::string_view in, uint64_t caps)
{
    if (in.empty() || u8(in, 0) != 0xfe)
        return false;
    return (caps & cap::deprecate_eof) ? in.size() < max_payload : in.size() < 9;
}

void build_ok(std::string& out, uint64_t caps, const ok_packet& ok, uint8_t header)
{
    out += static_cast<char>(header);
    append_lenenc(out, ok.affected_rows);
    append_lenenc(out, ok.last_insert_id);
    if (caps & (cap::protocol_41 | cap::transactions))
        bytes::append16(out, ok.status);
    if (caps & cap::protocol_41)
        bytes::append16(out, ok.warnings);
    const bool state = (caps & cap::session_track) && (ok.status & status::session_state_changed);
    if (state || !ok.info.empty())
        append_lenenc_str(out, ok.info);
    if (state)
        append_lenenc_str(out, ok.session_state);
}

void build_err(std::string& out, uint64_t caps, uint16_t code, std::string_view sqlstate, std::string_view message)
{
    out += '\xff';
    bytes::append16(out, code);
    if (caps & cap::protocol_41)
    {
        out += '#';
        if (sqlstate.size() == 5)
            out.append(sqlstate);
        else
            out.append("HY000");
    }
    out.append(message);
}

void build_eof(std::string& out, uint64_t caps, uint16_t warnings, uint16_t st)
{
    out += '\xfe';
    if (caps & cap::protocol_41)
    {
        bytes::append16(out, warnings);
        bytes::append16(out, st);
    }
}

bool next_track(std::string_view& state, track& type, std::string_view& data)
{
    if (state.empty())
        return false;
    size_t at = 1;
    if (!read_lenenc_str(state, at, data))
        return false;
    type = static_cast<track>(u8(state, 0));
    state.remove_prefix(at);
    return true;
}

bool read_track_variable(std::string_view data, std::string_view& name, std::string_view& value)
{
    size_t at = 0;
    return read_lenenc_str(data, at, name) && read_lenenc_str(data, at, value) && at == data.size();
}

bool read_track_string(std::string_view data, std::string_view& value)
{
    size_t at = 0;
    return read_lenenc_str(data, at, value) && at == data.size();
}

bool read_track_gtids(std::string_view data, std::string_view& gtids)
{
    size_t at = 1;
    return !data.empty() && read_lenenc_str(data, at, gtids) && at == data.size();
}

void append_track(std::string& state, track type, std::string_view data)
{
    state += static_cast<char>(type);
    append_lenenc_str(state, data);
}

// ---- Commands ----

namespace
{

// Parameter types and names, then values, of a COM_QUERY's attributes or a COM_STMT_EXECUTE's parameters: `count`
// types after `at`, each named where `named`; the values after them walked when `walk_values`.
bool read_params(std::string_view in, size_t& at, uint64_t count, bool named, bool walk_values,
                 std::string_view null_bitmap, std::string_view& types)
{
    const size_t from = at;
    for (uint64_t i = 0; i < count; ++i)
    {
        std::string_view t, name;
        if (!take(in, at, 2, t))
            return false;
        if (named && !read_lenenc_str(in, at, name, 65535))
            return false;
    }
    types = in.substr(from, at - from);
    if (!walk_values)
        return true;
    std::string_view ts = types;
    for (uint64_t i = 0; i < count; ++i)
    {
        uint16_t type = 0;
        std::string_view name;
        next_param_type(ts, named, type, name);
        if (param_is_null(null_bitmap, i))
            continue;
        const int64_t n = binary_value_size(static_cast<field_type>(type & 0xff), in.substr(at));
        if (n < 0)
            return false;
        at += static_cast<size_t>(n);
    }
    return true;
}

}   // namespace

bool read_query(std::string_view in, uint64_t caps, query_view& out)
{
    out = query_view{};
    if (in.empty() || u8(in, 0) != static_cast<uint8_t>(command::query))
        return false;
    size_t at = 1;
    if (caps & cap::query_attributes)
    {
        uint64_t sets = 0;
        if (!read_lenenc(in, at, out.attr_count) || !read_lenenc(in, at, sets) || sets != 1 ||
            out.attr_count > param_cap)
            return false;
        if (out.attr_count > 0)
        {
            std::string_view bitmap, flag, types;
            if (!take(in, at, (out.attr_count + 7) / 8, bitmap) || !take(in, at, 1, flag) || flag[0] != 1 ||
                !read_params(in, at, out.attr_count, true, true, bitmap, types))
                return false;
        }
        out.attrs = in.substr(1, at - 1);
    }
    out.text = in.substr(at);
    return true;
}

bool stmt_id_of(std::string_view in, uint32_t& id)
{
    if (in.size() < 5)
        return false;
    id = bytes::load32(in.data() + 1);
    return true;
}

void set_stmt_id(char* payload, uint32_t id) { bytes::store32(payload + 1, id); }

bool read_prepare_ok(std::string_view in, uint64_t caps, prepare_ok& out)
{
    out = prepare_ok{};
    if (in.size() < 12 || u8(in, 0) != 0x00 || u8(in, 9) != 0)
        return false;
    out.stmt_id = bytes::load32(in.data() + 1);
    out.columns = bytes::load16(in.data() + 5);
    out.params = bytes::load16(in.data() + 7);
    out.warnings = bytes::load16(in.data() + 10);
    if ((caps & cap::optional_metadata) && in.size() >= 13)
        out.metadata_follows = u8(in, 12) != 0;
    return in.size() <= 13;
}

void build_prepare_ok(std::string& out, uint64_t caps, const prepare_ok& p)
{
    out += '\0';
    bytes::append32(out, p.stmt_id);
    bytes::append16(out, p.columns);
    bytes::append16(out, p.params);
    out += '\0';
    bytes::append16(out, p.warnings);
    if (caps & cap::optional_metadata)
        out += static_cast<char>(p.metadata_follows ? 1 : 0);
}

bool read_stmt_execute(std::string_view in, uint64_t caps, uint16_t params, std::string_view earlier_types,
                       execute_view& out, std::string& why)
{
    out = execute_view{};
    if (in.size() < 10 || u8(in, 0) != static_cast<uint8_t>(command::stmt_execute))
    {
        why = "COM_STMT_EXECUTE is shorter than its head";
        return false;
    }
    out.stmt_id = bytes::load32(in.data() + 1);
    out.flags = u8(in, 5);
    out.iterations = bytes::load32(in.data() + 6);
    out.param_count = params;
    out.named = (caps & cap::query_attributes) != 0;
    size_t at = 10;
    const bool block = params > 0 || ((caps & cap::query_attributes) && (out.flags & execute_parameter_count_available));
    if (!block || at == in.size())
    {
        if (params > 0 && at == in.size())
        {
            why = "COM_STMT_EXECUTE carries none of the statement's parameters";
            return false;
        }
        out.values = in.substr(at);
        return at == in.size() || params == 0;
    }
    if (caps & cap::query_attributes)
    {
        if (!read_lenenc(in, at, out.param_count) || out.param_count > param_cap || out.param_count < params)
        {
            why = "COM_STMT_EXECUTE's parameter count is not the statement's";
            return false;
        }
    }
    if (out.param_count == 0)
    {
        out.values = in.substr(at);
        return true;
    }
    std::string_view flag;
    if (!take(in, at, (out.param_count + 7) / 8, out.null_bitmap) || !take(in, at, 1, flag) || u8(flag, 0) > 1)
    {
        why = "COM_STMT_EXECUTE is cut short in its NULL bitmap";
        return false;
    }
    out.types_bound = flag[0] == 1;
    if (out.types_bound)
    {
        if (!read_params(in, at, out.param_count, out.named, false, out.null_bitmap, out.types))
        {
            why = "COM_STMT_EXECUTE is cut short in its parameter types";
            return false;
        }
    }
    else
    {
        out.types = earlier_types;
        std::string_view ts = earlier_types, name;
        uint16_t t = 0;
        uint64_t n = 0;
        while (next_param_type(ts, out.named, t, name))
            ++n;
        if (n != out.param_count || !ts.empty())
        {
            why = "COM_STMT_EXECUTE binds no types and none were bound before";
            return false;
        }
    }
    out.values = in.substr(at);
    return true;
}

bool next_param_type(std::string_view& types, bool named, uint16_t& type, std::string_view& name)
{
    if (types.size() < 2)
        return false;
    size_t at = 2;
    name = {};
    if (named && !read_lenenc_str(types, at, name))
        return false;
    type = bytes::load16(types.data());
    types.remove_prefix(at);
    return true;
}

// ---- Result sets ----

bool read_column_count(std::string_view in, uint64_t caps, uint64_t& columns, bool& metadata_follows)
{
    size_t at = 0;
    metadata_follows = true;
    if (!read_lenenc(in, at, columns) || columns == 0 || columns > param_cap)
        return false;
    if ((caps & (cap::optional_metadata | cap::mariadb_cache_metadata)) && at < in.size())
        metadata_follows = u8(in, at++) != 0;
    return at == in.size();
}

void build_column_count(std::string& out, uint64_t caps, uint64_t columns)
{
    append_lenenc(out, columns);
    if (caps & (cap::optional_metadata | cap::mariadb_cache_metadata))
        out += '\x01';
}

bool read_column_def(std::string_view in, uint64_t caps, column_def& out)
{
    out = column_def{};
    size_t at = 0;
    uint64_t fixed = 0;
    std::string_view f;
    if (!read_lenenc_str(in, at, out.catalog) || !read_lenenc_str(in, at, out.schema) ||
        !read_lenenc_str(in, at, out.table) || !read_lenenc_str(in, at, out.org_table) ||
        !read_lenenc_str(in, at, out.name) || !read_lenenc_str(in, at, out.org_name))
        return false;
    if ((caps & cap::mariadb_extended_type_info) && !read_lenenc_str(in, at, out.extended))
        return false;
    if (!read_lenenc(in, at, fixed) || fixed < 0x0c || !take(in, at, static_cast<size_t>(fixed), f))
        return false;
    out.charset = bytes::load16(f.data());
    out.length = bytes::load32(f.data() + 2);
    out.type = static_cast<field_type>(u8(f, 6));
    out.flags = bytes::load16(f.data() + 7);
    out.decimals = u8(f, 9);
    // COM_FIELD_LIST's definitions carry the column's default after the fixed fields.
    return true;
}

void build_column_def(std::string& out, uint64_t caps, const column_def& c)
{
    append_lenenc_str(out, c.catalog);
    append_lenenc_str(out, c.schema);
    append_lenenc_str(out, c.table);
    append_lenenc_str(out, c.org_table);
    append_lenenc_str(out, c.name);
    append_lenenc_str(out, c.org_name);
    if (caps & cap::mariadb_extended_type_info)
        append_lenenc_str(out, c.extended);
    out += '\x0c';
    bytes::append16(out, c.charset);
    bytes::append32(out, c.length);
    out += static_cast<char>(c.type);
    bytes::append16(out, c.flags);
    out += static_cast<char>(c.decimals);
    zeros(out, 2);
}

bool read_text_row(std::string_view in, std::span<value_view> out)
{
    size_t at = 0;
    for (value_view& v : out)
    {
        if (at < in.size() && u8(in, at) == 0xfb)
        {
            v = {{}, true};
            ++at;
            continue;
        }
        v.null = false;
        if (!read_lenenc_str(in, at, v.bytes))
            return false;
    }
    return at == in.size();
}

void build_text_row(std::string& out, std::span<const value_view> values)
{
    for (const value_view& v : values)
    {
        if (v.null)
            out += '\xfb';
        else
            append_lenenc_str(out, v.bytes);
    }
}

int64_t binary_value_size(field_type type, std::string_view in)
{
    size_t n = 0;
    switch (type)
    {
    case field_type::null:
        return 0;
    case field_type::tiny:
        n = 1;
        break;
    case field_type::short_:
    case field_type::year:
        n = 2;
        break;
    case field_type::long_:
    case field_type::int24:
    case field_type::float_:
        n = 4;
        break;
    case field_type::longlong:
    case field_type::double_:
        n = 8;
        break;
    case field_type::date:
    case field_type::newdate:
    case field_type::datetime:
    case field_type::timestamp:
    case field_type::datetime2:
    case field_type::timestamp2:
    {
        if (in.empty())
            return -1;
        const uint8_t len = u8(in, 0);
        if (len != 0 && len != 4 && len != 7 && len != 11)
            return -1;
        n = 1 + len;
        break;
    }
    case field_type::time:
    case field_type::time2:
    {
        if (in.empty())
            return -1;
        const uint8_t len = u8(in, 0);
        if (len != 0 && len != 8 && len != 12)
            return -1;
        n = 1 + len;
        break;
    }
    case field_type::decimal:
    case field_type::newdecimal:
    case field_type::varchar:
    case field_type::bit:
    case field_type::enum_:
    case field_type::set:
    case field_type::tiny_blob:
    case field_type::medium_blob:
    case field_type::long_blob:
    case field_type::blob:
    case field_type::var_string:
    case field_type::string:
    case field_type::geometry:
    case field_type::json:
    case field_type::vector:
    {
        size_t at = 0;
        std::string_view s;
        if (!read_lenenc_str(in, at, s))
            return -1;
        return static_cast<int64_t>(at);
    }
    default:
        return -1;
    }
    return n <= in.size() ? static_cast<int64_t>(n) : -1;
}

bool read_binary_row(std::string_view in, std::span<const field_type> types, std::span<value_view> out)
{
    if (in.empty() || u8(in, 0) != 0x00 || types.size() != out.size())
        return false;
    const size_t bitmap_len = (types.size() + 7 + 2) / 8;
    if (in.size() - 1 < bitmap_len)
        return false;
    const std::string_view bitmap = in.substr(1, bitmap_len);
    size_t at = 1 + bitmap_len;
    for (size_t i = 0; i < types.size(); ++i)
    {
        const size_t bit = i + 2;
        if (static_cast<uint8_t>(bitmap[bit / 8]) >> (bit % 8) & 1)
        {
            out[i] = {{}, true};
            continue;
        }
        const int64_t n = binary_value_size(types[i], in.substr(at));
        if (n < 0)
            return false;
        out[i] = {in.substr(at, static_cast<size_t>(n)), false};
        at += static_cast<size_t>(n);
    }
    return at == in.size();
}

// ---- Compression ----

bool peek_compressed(std::string_view in, compressed_head& out)
{
    if (in.size() < compressed_header_bytes)
        return false;
    out.len = bytes::load24(in.data());
    out.seq = u8(in, 3);
    out.raw_len = bytes::load24(in.data() + 4);
    return true;
}

bool open_compressed(const compressed_head& h, std::string_view payload, std::string& out, size_t limit)
{
    if (payload.size() != h.len)
        return false;
    if (h.raw_len == 0)
    {
        if (payload.size() > limit)
            return false;
        out.append(payload);
        return true;
    }
    if (h.raw_len > limit)
        return false;
    const size_t from = out.size();
    if (zlib::decompress(payload, out, h.raw_len) != zlib::status::ok)
        return false;
    return out.size() - from == h.raw_len;
}

uint8_t append_compressed(std::string& out, std::string_view packets, uint8_t seq)
{
    // Below this, compressing costs more than it saves, as MySQL's MIN_COMPRESS_LENGTH has it.
    constexpr size_t min_compress = 50;
    std::string z;
    while (!packets.empty())
    {
        const std::string_view piece = packets.substr(0, max_payload);
        packets.remove_prefix(piece.size());
        z.clear();
        if (piece.size() >= min_compress)
            zlib::compress(piece, z);
        const bool packed = !z.empty() && z.size() < piece.size();
        const std::string_view body = packed ? std::string_view(z) : piece;
        bytes::append24(out, static_cast<uint32_t>(body.size()));
        out += static_cast<char>(seq++);
        bytes::append24(out, packed ? static_cast<uint32_t>(piece.size()) : 0);
        out.append(body);
    }
    return seq;
}

}   // namespace socketley::sql::my
