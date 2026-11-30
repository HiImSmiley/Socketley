#include "pg_wire.h"

#include <cstring>

#include "../util/byte_codec.h"

namespace socketley::sql::pg
{

namespace
{

uint32_t be32(const char* p)
{
    return socketley::bytes::load_be32(p);
}

// A nul-terminated string at `at` in `b`: its view, and `at` past the nul; false where no nul is left.
bool take_cstr(std::string_view b, size_t& at, std::string_view& out)
{
    if (at > b.size())
        return false;
    const size_t nul = b.find('\0', at);
    if (nul == std::string_view::npos)
        return false;
    out = b.substr(at, nul - at);
    at = nul + 1;
    return true;
}

bool take_u16(std::string_view b, size_t& at, uint16_t& v)
{
    if (b.size() < 2 || at > b.size() - 2)
        return false;
    v = socketley::bytes::load_be16(b.data() + at);
    at += 2;
    return true;
}

bool take_u32(std::string_view b, size_t& at, uint32_t& v)
{
    if (b.size() < 4 || at > b.size() - 4)
        return false;
    v = be32(b.data() + at);
    at += 4;
    return true;
}

// A message's head written in place: its type and the length of everything after the type.
void put_head(char* p, char type, size_t body)
{
    p[0] = type;
    socketley::bytes::store_be32(p + 1, static_cast<uint32_t>(body + 4));
}

void begin(std::string& out, char type, size_t& at)
{
    at = out.size();
    out.push_back(type);
    out.append(4, '\0');
}

void end(std::string& out, size_t at)
{
    socketley::bytes::store_be32(out.data() + at + 1, static_cast<uint32_t>(out.size() - at - 1));
}

void cstr(std::string& out, std::string_view s)
{
    out.append(s);
    out.push_back('\0');
}

void u16(std::string& out, uint16_t v)
{
    socketley::bytes::append_be16(out, v);
}

void u32(std::string& out, uint32_t v)
{
    socketley::bytes::append_be32(out, v);
}

char* arena_bytes(arena& a, size_t n)
{
    return static_cast<char*>(a.alloc(n, 1));
}

}   // namespace

first_packet classify(std::string_view head)
{
    // A TLS ClientHello's record starts 0x16 0x03: direct TLS (Postgres 17's sslnegotiation=direct).
    if (!head.empty() && static_cast<uint8_t>(head[0]) == 0x16)
        return first_packet::direct_tls;
    if (head.size() < 8)
        return first_packet::need_more;
    const uint32_t len = be32(head.data());
    const uint32_t code = be32(head.data() + 4);
    if (len < 8 || len > max_startup_packet)
        return first_packet::bad;
    if (code == ssl_request_code)
        return len == 8 ? first_packet::ssl_request : first_packet::bad;
    if (code == gssenc_request_code)
        return len == 8 ? first_packet::gssenc_request : first_packet::bad;
    if (code == cancel_request_code)
        return len >= 16 && len <= 12 + max_cancel_secret ? first_packet::cancel : first_packet::bad;
    if ((code >> 16) == 3)
        return first_packet::startup;
    return first_packet::bad;
}

uint32_t startup_length(std::string_view head)
{
    return head.size() < 4 ? 0 : be32(head.data());
}

std::string_view startup_view::get(std::string_view key) const
{
    for (size_t i = 0; i < count; ++i)
        if (params[i].key == key)
            return params[i].value;
    return {};
}

bool read_startup(std::string_view packet, startup_view& out, std::string& why)
{
    out = startup_view{};
    if (packet.size() < 8 || be32(packet.data()) != packet.size() || packet.size() > max_startup_packet)
    {
        why = "invalid length of startup packet";
        return false;
    }
    out.version = be32(packet.data() + 4);
    size_t at = 8;
    // Pairs of nul-terminated strings, and one more nul at the end.
    while (at < packet.size())
    {
        if (packet[at] == '\0')
        {
            if (at + 1 != packet.size())
            {
                why = "invalid startup packet layout: expected terminator as last byte";
                return false;
            }
            return true;
        }
        std::string_view k, v;
        if (!take_cstr(packet, at, k) || !take_cstr(packet, at, v))
        {
            why = "invalid startup packet layout: expected terminator as last byte";
            return false;
        }
        if (out.count == max_startup_params)
        {
            why = "too many parameters in startup packet";
            return false;
        }
        out.params[out.count++] = kv{k, v};
    }
    why = "invalid startup packet layout: expected terminator as last byte";
    return false;
}

bool read_cancel(std::string_view packet, cancel_view& out)
{
    if (packet.size() < 16 || be32(packet.data()) != packet.size() || be32(packet.data() + 4) != cancel_request_code ||
        packet.size() > 12 + max_cancel_secret)
        return false;
    out.pid = be32(packet.data() + 8);
    out.secret = packet.substr(12);
    return true;
}

std::optional<head> peek(std::string_view in)
{
    if (in.size() < head_size)
        return std::nullopt;
    return head{in[0], be32(in.data() + 1)};
}

bool read_parse(std::string_view body, parse_view& out)
{
    size_t at = 0;
    if (!take_cstr(body, at, out.name) || !take_cstr(body, at, out.query) || !take_u16(body, at, out.param_count))
        return false;
    const size_t types = size_t(out.param_count) * 4;
    if (body.size() - at != types)
        return false;
    out.param_types = body.substr(at, types);
    return true;
}

bool read_bind(std::string_view body, bind_view& out)
{
    size_t at = 0;
    if (!take_cstr(body, at, out.portal) || !take_cstr(body, at, out.statement))
        return false;
    out.rest_at = at;
    return at <= body.size();
}

namespace
{

bool read_target(std::string_view body, target_view& out)
{
    if (body.empty() || (body[0] != 'S' && body[0] != 'P'))
        return false;
    out.kind = body[0];
    size_t at = 1;
    return take_cstr(body, at, out.name) && at == body.size();
}

}   // namespace

bool read_describe(std::string_view body, target_view& out)
{
    return read_target(body, out);
}

bool read_close(std::string_view body, target_view& out)
{
    return read_target(body, out);
}

bool read_execute(std::string_view body, std::string_view& portal, uint32_t& max_rows)
{
    size_t at = 0;
    return take_cstr(body, at, portal) && take_u32(body, at, max_rows) && at == body.size();
}

bool read_query(std::string_view body, std::string_view& text)
{
    size_t at = 0;
    return take_cstr(body, at, text) && at == body.size();
}

bool read_ready(std::string_view body, char& status)
{
    if (body.size() != 1 || (body[0] != 'I' && body[0] != 'T' && body[0] != 'E'))
        return false;
    status = body[0];
    return true;
}

bool read_error(std::string_view body, error_view& out)
{
    out = error_view{};
    size_t at = 0;
    while (at < body.size())
    {
        const char code = body[at++];
        if (code == '\0')
            return at == body.size();
        std::string_view v;
        if (!take_cstr(body, at, v))
            return false;
        switch (code)
        {
            case 'S': out.severity = v; break;
            case 'V': out.severity_v = v; break;
            case 'C': out.sqlstate = v; break;
            case 'M': out.message = v; break;
            case 'D': out.detail = v; break;
            case 'H': out.hint = v; break;
            case 'P': out.position = v; break;
            case 'W': out.where = v; break;
            default: break;
        }
    }
    return false;
}

bool read_param_status(std::string_view body, std::string_view& name, std::string_view& value)
{
    size_t at = 0;
    return take_cstr(body, at, name) && take_cstr(body, at, value) && at == body.size();
}

bool read_backend_key(std::string_view body, uint32_t& pid, std::string_view& secret)
{
    size_t at = 0;
    if (!take_u32(body, at, pid) || body.size() - at < 4 || body.size() - at > max_cancel_secret)
        return false;
    secret = body.substr(at);
    return true;
}

bool read_command_complete(std::string_view body, std::string_view& tag, uint64_t& rows)
{
    size_t at = 0;
    if (!take_cstr(body, at, tag) || at != body.size())
        return false;
    rows = 0;
    // The count is the tag's last word where it is a number: "SELECT 5", "INSERT 0 1", "UPDATE 3", "COPY 7".
    const size_t sp = tag.rfind(' ');
    if (sp == std::string_view::npos)
        return true;
    uint64_t n = 0;
    for (size_t i = sp + 1; i < tag.size(); ++i)
    {
        if (tag[i] < '0' || tag[i] > '9' || n > (UINT64_MAX - 9) / 10)
            return true;
        n = n * 10 + uint64_t(tag[i] - '0');
    }
    rows = sp + 1 < tag.size() ? n : 0;
    return true;
}

bool read_notification(std::string_view body, uint32_t& pid, std::string_view& channel, std::string_view& payload)
{
    size_t at = 0;
    return take_u32(body, at, pid) && take_cstr(body, at, channel) && take_cstr(body, at, payload) &&
           at == body.size();
}

bool read_auth(std::string_view body, uint32_t& code, std::string_view& data)
{
    size_t at = 0;
    if (!take_u32(body, at, code))
        return false;
    data = body.substr(at);
    return true;
}

// ── builders into an arena ──────────────────────────────────────────────────

std::string_view build_parse(arena& a, std::string_view name, std::string_view query, std::string_view param_types,
                             uint16_t param_count)
{
    const size_t body = name.size() + 1 + query.size() + 1 + 2 + param_types.size();
    char* p = arena_bytes(a, head_size + body);
    put_head(p, 'P', body);
    char* w = p + head_size;
    if (!name.empty())
        std::memcpy(w, name.data(), name.size());
    w += name.size();
    *w++ = '\0';
    if (!query.empty())
        std::memcpy(w, query.data(), query.size());
    w += query.size();
    *w++ = '\0';
    socketley::bytes::store_be16(w, param_count);
    w += 2;
    if (!param_types.empty())
        if (!param_types.empty())
            std::memcpy(w, param_types.data(), param_types.size());
    return {p, head_size + body};
}

std::string_view build_bind_head(arena& a, std::string_view portal, std::string_view statement, size_t rest_len)
{
    const size_t own = portal.size() + 1 + statement.size() + 1;
    char* p = arena_bytes(a, head_size + own);
    put_head(p, 'B', own + rest_len);
    char* w = p + head_size;
    if (!portal.empty())
        std::memcpy(w, portal.data(), portal.size());
    w += portal.size();
    *w++ = '\0';
    if (!statement.empty())
        std::memcpy(w, statement.data(), statement.size());
    w += statement.size();
    *w = '\0';
    return {p, head_size + own};
}

namespace
{

std::string_view build_target(arena& a, char type, char kind, std::string_view name)
{
    const size_t body = 1 + name.size() + 1;
    char* p = arena_bytes(a, head_size + body);
    put_head(p, type, body);
    p[head_size] = kind;
    if (!name.empty())
        std::memcpy(p + head_size + 1, name.data(), name.size());
    p[head_size + 1 + name.size()] = '\0';
    return {p, head_size + body};
}

}   // namespace

std::string_view build_describe(arena& a, char kind, std::string_view name)
{
    return build_target(a, 'D', kind, name);
}

std::string_view build_close(arena& a, char kind, std::string_view name)
{
    return build_target(a, 'C', kind, name);
}

std::string_view build_query(arena& a, std::string_view text)
{
    const size_t body = text.size() + 1;
    char* p = arena_bytes(a, head_size + body);
    put_head(p, 'Q', body);
    if (!text.empty())
        std::memcpy(p + head_size, text.data(), text.size());
    p[head_size + text.size()] = '\0';
    return {p, head_size + body};
}

std::string_view build_sync(arena& a)
{
    char* p = arena_bytes(a, head_size);
    put_head(p, 'S', 0);
    return {p, head_size};
}

// ── builders into a string ──────────────────────────────────────────────────

namespace
{

void fields(std::string& out, char type, std::string_view severity, std::string_view sqlstate, std::string_view message,
            std::string_view detail)
{
    size_t at;
    begin(out, type, at);
    out.push_back('S');
    cstr(out, severity);
    out.push_back('V');
    cstr(out, severity);
    out.push_back('C');
    cstr(out, sqlstate);
    out.push_back('M');
    cstr(out, message);
    if (!detail.empty())
    {
        out.push_back('D');
        cstr(out, detail);
    }
    out.push_back('\0');
    end(out, at);
}

}   // namespace

void build_error(std::string& out, std::string_view severity, std::string_view sqlstate, std::string_view message,
                 std::string_view detail)
{
    fields(out, 'E', severity, sqlstate, message, detail);
}

void build_notice(std::string& out, std::string_view severity, std::string_view sqlstate, std::string_view message)
{
    fields(out, 'N', severity, sqlstate, message, {});
}

void build_ready(std::string& out, char status)
{
    size_t at;
    begin(out, 'Z', at);
    out.push_back(status);
    end(out, at);
}

void build_param_status(std::string& out, std::string_view name, std::string_view value)
{
    size_t at;
    begin(out, 'S', at);
    cstr(out, name);
    cstr(out, value);
    end(out, at);
}

void build_backend_key(std::string& out, uint32_t pid, std::string_view secret)
{
    size_t at;
    begin(out, 'K', at);
    u32(out, pid);
    out.append(secret);
    end(out, at);
}

void build_negotiate_version(std::string& out, uint32_t newest_version, std::string_view unknown_options_nul_list,
                             uint32_t unknown_count)
{
    size_t at;
    begin(out, 'v', at);
    u32(out, newest_version);
    u32(out, unknown_count);
    out.append(unknown_options_nul_list);
    end(out, at);
}

void build_auth_ok(std::string& out)
{
    size_t at;
    begin(out, 'R', at);
    u32(out, 0);
    end(out, at);
}

void build_auth_cleartext(std::string& out)
{
    size_t at;
    begin(out, 'R', at);
    u32(out, 3);
    end(out, at);
}

void build_auth_sasl(std::string& out, std::string_view mech1, std::string_view mech2)
{
    size_t at;
    begin(out, 'R', at);
    u32(out, 10);
    cstr(out, mech1);
    if (!mech2.empty())
        cstr(out, mech2);
    out.push_back('\0');
    end(out, at);
}

void build_auth_sasl_continue(std::string& out, std::string_view data)
{
    size_t at;
    begin(out, 'R', at);
    u32(out, 11);
    out.append(data);
    end(out, at);
}

void build_auth_sasl_final(std::string& out, std::string_view data)
{
    size_t at;
    begin(out, 'R', at);
    u32(out, 12);
    out.append(data);
    end(out, at);
}

void build_command_complete(std::string& out, std::string_view tag)
{
    size_t at;
    begin(out, 'C', at);
    cstr(out, tag);
    end(out, at);
}

void build_empty_query(std::string& out)
{
    size_t at;
    begin(out, 'I', at);
    end(out, at);
}

void build_row_desc_text(std::string& out, const std::string_view* names, size_t n)
{
    size_t at;
    begin(out, 'T', at);
    u16(out, static_cast<uint16_t>(n));
    for (size_t i = 0; i < n; ++i)
    {
        cstr(out, names[i]);
        u32(out, 0);      // table OID
        u16(out, 0);      // column number
        u32(out, 25);     // text
        u16(out, 0xffff); // typlen -1
        u32(out, 0xffffffff);
        u16(out, 0);      // text format
    }
    end(out, at);
}

void build_data_row(std::string& out, const std::string_view* values, const bool* nulls, size_t n)
{
    size_t at;
    begin(out, 'D', at);
    u16(out, static_cast<uint16_t>(n));
    for (size_t i = 0; i < n; ++i)
    {
        if (nulls && nulls[i])
        {
            u32(out, 0xffffffff);
            continue;
        }
        u32(out, static_cast<uint32_t>(values[i].size()));
        out.append(values[i]);
    }
    end(out, at);
}

void build_startup(std::string& out, uint32_t version, const kv* params, size_t n)
{
    const size_t at = out.size();
    out.append(4, '\0');
    u32(out, version);
    for (size_t i = 0; i < n; ++i)
    {
        cstr(out, params[i].key);
        cstr(out, params[i].value);
    }
    out.push_back('\0');
    socketley::bytes::store_be32(out.data() + at, static_cast<uint32_t>(out.size() - at));
}

void build_password(std::string& out, std::string_view password)
{
    size_t at;
    begin(out, 'p', at);
    cstr(out, password);
    end(out, at);
}

void build_sasl_initial(std::string& out, std::string_view mechanism, std::string_view data)
{
    size_t at;
    begin(out, 'p', at);
    cstr(out, mechanism);
    u32(out, static_cast<uint32_t>(data.size()));
    out.append(data);
    end(out, at);
}

void build_sasl_response(std::string& out, std::string_view data)
{
    size_t at;
    begin(out, 'p', at);
    out.append(data);
    end(out, at);
}

void build_cancel(std::string& out, uint32_t pid, std::string_view secret)
{
    u32(out, static_cast<uint32_t>(12 + secret.size()));
    u32(out, cancel_request_code);
    u32(out, pid);
    out.append(secret);
}

void build_bind_text(std::string& out, std::string_view portal, std::string_view statement,
                     const std::string_view* values, const bool* nulls, size_t n)
{
    size_t at;
    begin(out, 'B', at);
    cstr(out, portal);
    cstr(out, statement);
    // No format codes either way: all text.
    u16(out, 0);
    u16(out, static_cast<uint16_t>(n));
    for (size_t i = 0; i < n; ++i)
    {
        if (nulls && nulls[i])
        {
            u32(out, 0xffffffffu);
            continue;
        }
        u32(out, static_cast<uint32_t>(values[i].size()));
        out.append(values[i]);
    }
    u16(out, 0);
    end(out, at);
}

void build_execute(std::string& out, std::string_view portal, uint32_t max_rows)
{
    size_t at;
    begin(out, 'E', at);
    cstr(out, portal);
    u32(out, max_rows);
    end(out, at);
}

void build_ssl_request(std::string& out)
{
    u32(out, 8);
    u32(out, ssl_request_code);
}

void build_terminate(std::string& out)
{
    size_t at;
    begin(out, 'X', at);
    end(out, at);
}

}   // namespace socketley::sql::pg
