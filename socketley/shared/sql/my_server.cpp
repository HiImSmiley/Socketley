#include "my_server.h"
#include "pg_types.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstring>

#include "sql_lex.h"
#include "sql_token.h"
#include "../crypto/ed25519.h"
#include "../util/byte_codec.h"
#include "../util/random_id.h"

namespace socketley::sql::my
{

namespace
{

// The connection's character set as the greeting and text columns name it: utf8mb4_0900_ai_ci.
constexpr uint8_t utf8mb4 = 255;

constexpr uint64_t offered_caps = cap::long_password | cap::found_rows | cap::long_flag | cap::connect_with_db |
                                  cap::ignore_space | cap::protocol_41 | cap::interactive | cap::ignore_sigpipe |
                                  cap::transactions | cap::reserved | cap::secure_connection | cap::multi_statements |
                                  cap::multi_results | cap::ps_multi_results | cap::plugin_auth | cap::connect_attrs |
                                  cap::plugin_auth_lenenc | cap::can_handle_expired | cap::session_track |
                                  cap::deprecate_eof | cap::remember_options;

pg::sql_error err(std::string state, std::string message)
{
    pg::sql_error e;
    e.sqlstate = std::move(state);
    e.message = std::move(message);
    return e;
}

// The text between the first pair of double quotes of `m` after `after`, empty for none.
std::string name_in_quotes(std::string_view m, std::string_view after = {})
{
    size_t at = after.empty() ? 0 : m.find(after);
    if (at == std::string_view::npos)
        return {};
    at = m.find('"', at + after.size());
    if (at == std::string_view::npos)
        return {};
    const size_t end = m.find('"', at + 1);
    return end == std::string_view::npos ? std::string() : std::string(m.substr(at + 1, end - at - 1));
}

// The value of a unique violation's detail, "Key (a)=(x) already exists.", as MySQL's entry names it ("x", "x-y").
std::string key_value(std::string_view detail)
{
    const size_t eq = detail.find(")=(");
    if (eq == std::string_view::npos)
        return {};
    const size_t end = detail.rfind(") ");
    if (end == std::string_view::npos || end < eq + 3)
        return {};
    // The key's columns apart by "-", as MySQL writes them; a blank inside a value stays.
    const std::string_view in = detail.substr(eq + 3, end - eq - 3);
    std::string v;
    for (size_t i = 0; i < in.size(); ++i)
    {
        if (in[i] == ',' && i + 1 < in.size() && in[i + 1] == ' ')
        {
            v += '-';
            ++i;
        }
        else
            v += in[i];
    }
    return v;
}

// 1-based characters to a byte offset, for a parse error's "near '...'".
size_t byte_at(std::string_view text, uint32_t position)
{
    size_t chars = 0;
    for (size_t i = 0; i < text.size(); ++i)
        if ((static_cast<unsigned char>(text[i]) & 0xc0) != 0x80 && ++chars == position)
            return i;
    return text.size();
}

bool parse_u(std::string_view s, uint64_t& v)
{
    return !s.empty() && std::from_chars(s.data(), s.data() + s.size(), v).ec == std::errc{};
}

bool parse_i(std::string_view s, int64_t& v)
{
    return !s.empty() && std::from_chars(s.data(), s.data() + s.size(), v).ec == std::errc{};
}

// "YYYY-MM-DD[ HH:MM:SS[.ffffff]]" into its parts, false for anything else.
bool date_parts(std::string_view s, uint16_t& y, uint8_t& mo, uint8_t& d, uint8_t& h, uint8_t& mi, uint8_t& se,
                uint32_t& us, bool& has_time)
{
    const auto num = [&](size_t at, size_t n, uint32_t& out) {
        if (at + n > s.size())
            return false;
        out = 0;
        for (size_t i = 0; i < n; ++i)
        {
            const char c = s[at + i];
            if (c < '0' || c > '9')
                return false;
            out = out * 10 + static_cast<uint32_t>(c - '0');
        }
        return true;
    };
    uint32_t a, b, c;
    if (s.size() < 10 || s[4] != '-' || s[7] != '-' || !num(0, 4, a) || !num(5, 2, b) || !num(8, 2, c))
        return false;
    y = static_cast<uint16_t>(a);
    mo = static_cast<uint8_t>(b);
    d = static_cast<uint8_t>(c);
    h = mi = se = 0;
    us = 0;
    has_time = s.size() > 10;
    if (!has_time)
        return true;
    if (s.size() < 19 || (s[10] != ' ' && s[10] != 'T') || s[13] != ':' || s[16] != ':' || !num(11, 2, a) ||
        !num(14, 2, b) || !num(17, 2, c))
        return false;
    h = static_cast<uint8_t>(a);
    mi = static_cast<uint8_t>(b);
    se = static_cast<uint8_t>(c);
    if (s.size() > 19)
    {
        if (s[19] != '.')
            return false;
        uint32_t f = 0;
        size_t digits = 0;
        for (size_t i = 20; i < s.size() && digits < 6; ++i, ++digits)
        {
            if (s[i] < '0' || s[i] > '9')
                return false;
            f = f * 10 + static_cast<uint32_t>(s[i] - '0');
        }
        for (; digits < 6; ++digits)
            f *= 10;
        us = f;
    }
    return true;
}

void put_le(std::string& out, uint64_t v, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        out += static_cast<char>(v >> (8 * i) & 0xff);
}

uint64_t get_le(std::string_view in, size_t at, size_t n)
{
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i)
        v |= static_cast<uint64_t>(static_cast<unsigned char>(in[at + i])) << (8 * i);
    return v;
}

void two(std::string& out, unsigned v)
{
    out += static_cast<char>('0' + v / 10 % 10);
    out += static_cast<char>('0' + v % 10);
}

void micros(std::string& out, uint32_t us)
{
    if (us == 0)
        return;
    char b[8];
    b[0] = '.';
    for (int i = 6; i >= 1; --i, us /= 10)
        b[i] = static_cast<char>('0' + us % 10);
    out.append(b, 7);
}

}   // namespace

error_info error_of(const pg::sql_error& e, std::string_view schema)
{
    const std::string_view s = e.sqlstate;
    const std::string& m = e.message;
    error_info r;
    r.message = m;
    const auto set = [&](uint16_t code, const char* state, std::string text = {}) {
        r.code = code;
        r.sqlstate = state;
        if (!text.empty())
            r.message = std::move(text);
    };
    // A refusal of MySQL's own: "MY<code>", its SQLSTATE in the detail.
    if (s.size() > 2 && s.substr(0, 2) == "MY")
    {
        uint64_t code = 0;
        if (parse_u(s.substr(2), code) && code <= UINT16_MAX)
        {
            r.code = static_cast<uint16_t>(code);
            r.sqlstate = e.detail.size() == 5 ? e.detail : std::string("HY000");
            return r;
        }
    }
    const auto table = [&](std::string t) {
        // Postgres names a relation of the search path by itself; MySQL's message names its database too.
        if (t.find('.') == std::string::npos && !schema.empty())
            t = std::string(schema) + "." + t;
        return t;
    };
    if (s == "42601")
        set(1064, "42000");
    else if (s == "42P01")
        set(1146, "42S02", "Table '" + table(name_in_quotes(m)) + "' doesn't exist");
    else if (s == "42703")
        set(1054, "42S22", "Unknown column '" + name_in_quotes(m) + "' in 'field list'");
    else if (s == "42P07")
        set(1050, "42S01", "Table '" + name_in_quotes(m) + "' already exists");
    else if (s == "42701")
        set(1060, "42S21", "Duplicate column name '" + name_in_quotes(m) + "'");
    else if (s == "42710" && m.find("index") != std::string::npos)
        set(1061, "42000", "Duplicate key name '" + name_in_quotes(m) + "'");
    else if (s == "3D000" || s == "3F000")
        set(1049, "42000", "Unknown database '" + name_in_quotes(m) + "'");
    else if (s == "42P04" || s == "42P06")
        set(1007, "HY000", "Can't create database '" + name_in_quotes(m) + "'; database exists");
    else if (s == "23505")
        set(1062, "23000", "Duplicate entry '" + key_value(e.detail) + "' for key '" + name_in_quotes(m, "constraint") + "'");
    else if (s == "23502")
        set(1048, "23000", "Column '" + name_in_quotes(m) + "' cannot be null");
    else if (s == "23503")
        set(m.find("update or delete") == 0 ? 1451 : 1452, "23000",
            std::string(m.find("update or delete") == 0 ? "Cannot delete or update a parent row"
                                                         : "Cannot add or update a child row") +
                ": a foreign key constraint fails (" + name_in_quotes(m, "constraint") + ")");
    else if (s == "23514" && m.starts_with("value for domain ") && !e.column.empty())
    {
        // A type of MySQL's held by its domain: the range of an integer, the length of a text, an enum's values.
        const size_t end = m.find(" violates check constraint");
        const std::string d = m.substr(17, end == std::string::npos ? std::string::npos : end - 17);
        const std::string col = "'" + e.column + "' at row " + std::to_string(e.row ? e.row : 1);
        if (d.starts_with("enum") || d.starts_with("set"))
            set(1265, "01000", "Data truncated for column " + col);
        else if (d.find("text") != std::string::npos || d.find("blob") != std::string::npos ||
                 d.find("char") != std::string::npos ||
                 d.find("binary") != std::string::npos)
            set(1406, "22001", "Data too long for column " + col);
        else
            set(1264, "22003", "Out of range value for column " + col);
    }
    else if (s == "23514")
        set(3819, "HY000", "Check constraint '" + name_in_quotes(m, "constraint") + "' is violated.");
    else if (s == "22001")
        set(1406, "22001");
    else if (s == "22003")
        set(1264, "22003");
    else if (s == "22012")
        set(1365, "22012", "Division by 0");
    else if (s == "22P02" || s == "22018")
        set(1366, "HY000");
    else if (s == "22007" || s == "22008")
        set(1292, "22007");
    else if (s == "28P01" || s == "28000")
        set(1045, "28000");
    else if (s == "42501")
        set(1142, "42000");
    else if (s == "40001" || s == "40P01")
        set(1213, "40001", "Deadlock found when trying to get lock; try restarting transaction");
    else if (s == "55P03")
        set(1205, "HY000", "Lock wait timeout exceeded; try restarting transaction");
    else if (s == "57014")
        set(m.find("statement timeout") != std::string::npos ? 3024 : 1317,
            m.find("statement timeout") != std::string::npos ? "HY000" : "70100",
            m.find("statement timeout") != std::string::npos
                ? "Query execution was interrupted, maximum statement execution time exceeded"
                : "Query execution was interrupted");
    else if (s == "42P10" && m.find("DISTINCT") != std::string::npos)
        set(3065, "HY000", "Expression #1 of ORDER BY clause is not in SELECT list; this is incompatible with DISTINCT");
    else if (s == "42803" && m.starts_with("In aggregated query"))
        set(1140, "42000");
    else if (s == "42803" && m.starts_with("Expression #"))
        set(1055, "42000");
    else if (s == "0A000")
        set(1235, "42000");
    else if (s == "42883")
        set(1305, "42000");
    else if (s == "25006" || s == "25001")
        set(1792, "25006", "Cannot execute statement in a READ ONLY transaction.");
    else if (s == "2D000" || s == "25P01")
        set(1179, "25000");
    else if (s == "54000" || s == "53200")
        set(1041, "HY000");
    else if (s == "53300")
        set(1040, "08004", "Too many connections");
    return r;
}

namespace
{

// Whether a DECIMAL's text has other than `scale` digits after its point.
bool decimals_differ(std::string_view t, int scale)
{
    if (t.empty() || !(t.back() >= '0' && t.back() <= '9'))
        return false;
    const size_t dot = t.find('.');
    return dot == std::string_view::npos ? scale != 0 : static_cast<int>(t.size() - dot - 1) != scale;
}

// The text rounded half away from zero (or padded) to `scale` digits after the point.
void round_decimal(std::string_view t, int scale, std::string& out)
{
    const bool neg = !t.empty() && t[0] == '-';
    const std::string_view body = neg ? t.substr(1) : t;
    const size_t dot = body.find('.');
    std::string digits(body.substr(0, dot));
    std::string_view frac = dot == std::string_view::npos ? std::string_view() : body.substr(dot + 1);
    const size_t keep = static_cast<size_t>(scale);
    const bool up = frac.size() > keep && frac[keep] >= '5';
    digits.append(frac.substr(0, std::min(keep, frac.size())));
    digits.append(keep > frac.size() ? keep - frac.size() : 0, '0');
    if (up)
    {
        size_t k = digits.size();
        while (k > 0 && digits[k - 1] == '9')
            digits[--k] = '0';
        if (k == 0)
            digits.insert(digits.begin(), '1');
        else
            ++digits[k - 1];
    }
    const size_t int_len = digits.size() - keep;
    out.clear();
    bool zero = true;
    for (const char c : digits)
        zero = zero && c == '0';
    if (neg && !zero)
        out += '-';
    out.append(digits, 0, int_len);
    if (keep)
    {
        out += '.';
        out.append(digits, int_len, keep);
    }
}

}   // namespace

server_session::server_session(server_io& io) : m_io(io) {}

server_session::~server_session()
{
    *m_alive = false;
}

void server_session::start()
{
    m_nonce = auth::make_nonce();
    if (m_nonce.size() != auth::nonce_bytes)
    {
        m_phase = phase::closed;
        m_io.close();
        return;
    }
    handshake h;
    h.server_version = server_version;
    h.connection_id = m_io.connection_id();
    std::memcpy(h.nonce_bytes.data(), m_nonce.data(), m_nonce.size());
    h.nonce_len = static_cast<uint8_t>(m_nonce.size());
    h.caps = offered_caps | (m_io.tls_available() && !m_io.is_tls() ? cap::ssl : 0);
    h.charset = utf8mb4;
    h.status = status::autocommit;
    h.plugin = auth::caching_sha2_password;
    m_caps = h.caps;
    m_payload.clear();
    build_handshake(m_payload, h);
    m_seq = 0;
    send_payload(m_payload);
}

void server_session::refuse(const pg::sql_error& e)
{
    const error_info i = error_of(e, {});
    m_payload.clear();
    // No capabilities agreed yet, so no SQLSTATE: a client reads all after the code as the message.
    build_err(m_payload, 0, i.code, i.sqlstate, i.message);
    m_seq = 0;
    send_payload(m_payload);
    m_phase = phase::closed;
    m_io.close();
}

size_t server_session::feed(std::string_view bytes)
{
    size_t used = 0;
    while (used < bytes.size())
    {
        if (m_phase == phase::closed)
            return bytes.size();
        // Moved: what is left is the other shard's to read.
        if (m_phase == phase::moved)
            return used;
        // While a statement runs, a password is checked or TLS begins, the client's next packets wait where they are.
        if (m_phase == phase::running || m_phase == phase::checking || m_phase == phase::opening || m_tls_asked)
            return used;
        const std::string_view rest = bytes.substr(used);
        head h;
        if (!peek(rest, h))
            return used;
        size_t len = 0;
        uint8_t seq = 0;
        const size_t whole = whole_packet(rest.substr(0, std::min(rest.size(), max_packet + 2 * header_bytes)), len,
                                          seq);
        if (len > max_packet || (whole == 0 && rest.size() > max_packet + 2 * header_bytes))
        {
            m_seq = static_cast<uint8_t>(h.seq + 1);
            send_err(1153, "08S01", "Got a packet bigger than 'max_allowed_packet' bytes");
            m_phase = phase::closed;
            m_io.close();
            return bytes.size();
        }
        if (whole == 0)
            return used;
        used += whole;
        const bool command = m_phase == phase::ready;
        if (command && m_keep)
            m_command.assign(rest.substr(0, whole));
        const std::string_view payload = payload_of(rest, m_scratch);
        if (!packet(payload, seq))
            return m_phase == phase::closed ? bytes.size() : used;
        if (command && m_phase == phase::ready)
            m_io.command_done();
    }
    return used;
}

bool server_session::packet(std::string_view payload, uint8_t seq)
{
    m_seq = static_cast<uint8_t>(seq + 1);
    switch (m_phase)
    {
    case phase::greeting:
        return handshake_response(payload);
    case phase::auth:
        auth_data(payload);
        return m_phase != phase::closed;
    case phase::ready:
        return command(payload);
    default:
        return false;
    }
}

bool server_session::handshake_response(std::string_view payload)
{
    my::handshake_response r;
    std::string why;
    if (!read_handshake_response(payload, m_caps, r, why))
    {
        send_err(1043, "08S01", "Bad handshake");
        m_phase = phase::closed;
        m_io.close();
        return false;
    }
    if (r.ssl_request)
    {
        if (!(m_caps & cap::ssl) || m_io.is_tls() || !m_io.start_tls())
        {
            m_phase = phase::closed;
            m_io.close();
            return false;
        }
        m_tls_asked = false;
        return true;
    }
    // A client that requires TLS the server does not offer said so itself; one without asks for nothing more.
    m_caps &= r.caps | cap::long_password;
    m_user.assign(r.user);
    m_database.assign(r.caps & cap::connect_with_db ? r.database : std::string_view());
    m_plugin.assign(r.plugin.empty() ? auth::native_password : r.plugin);
    if (!m_io.may_sign_in())
    {
        send_err(1129, "HY000", "Host is blocked because of many connection errors");
        m_phase = phase::closed;
        m_io.close();
        return false;
    }
    const pg::account a = m_io.account_of(m_user);
    m_phase = phase::auth;
    if (a.known && a.trust)
    {
        signed_in_ok();
        return m_phase != phase::closed;
    }
    if (switch_ed25519(a))
        return true;
    const bool secure = m_io.is_tls() || m_io.is_local();
    if (m_plugin == auth::clear_password && secure)
    {
        std::string pw;
        if (!auth::from_clear_text(r.auth, pw))
        {
            deny();
            return false;
        }
        check(std::move(pw));
        return m_phase != phase::closed;
    }
    m_sha2 = std::make_unique<auth::sha2_server>(m_nonce, secure, m_io.rsa());
    if (m_plugin != auth::caching_sha2_password)
    {
        // mysql_native_password's verifier is SHA1(SHA1(password)), which no account here keeps: the client is moved
        // to caching_sha2_password with the same nonce.
        m_switched = true;
        m_payload.clear();
        std::string data = m_nonce;
        data += '\0';
        build_auth_switch(m_payload, auth::caching_sha2_password, data);
        send_payload(m_payload);
        return true;
    }
    sha2_next(m_sha2->first(r.auth, a.known ? m_io.sha2_cached(m_user) : nullptr));
    return m_phase != phase::closed;
}

bool server_session::switch_ed25519(const pg::account& a)
{
    if (!a.known || a.ed25519.size() != 32)
        return false;
    m_ed_key = a.ed25519;
    m_ed_nonce.assign(32, '\0');
    if (!random_bytes(m_ed_nonce.data(), m_ed_nonce.size()))
    {
        deny();
        return true;
    }
    m_sha2.reset();
    m_payload.clear();
    build_auth_switch(m_payload, auth::client_ed25519, m_ed_nonce);
    send_payload(m_payload);
    return true;
}

void server_session::auth_data(std::string_view payload)
{
    if (!m_ed_key.empty())
    {
        const bool ok = payload.size() == 64 && ed25519::verify(m_ed_key, m_ed_nonce, payload);
        m_ed_key.clear();
        m_ed_nonce.clear();
        if (!ok)
            return deny(auth::client_ed25519);
        return signed_in_ok();
    }
    if (!m_sha2)
    {
        deny();
        return;
    }
    if (m_switched)
    {
        m_switched = false;
        const pg::account a = m_io.account_of(m_user);
        sha2_next(m_sha2->first(payload, a.known ? m_io.sha2_cached(m_user) : nullptr));
        return;
    }
    sha2_next(m_sha2->more(payload));
}

void server_session::sha2_next(auth::sha2_server::next n)
{
    using next = auth::sha2_server::next;
    switch (n)
    {
    case next::fast_ok:
        m_payload.clear();
        build_auth_more(m_payload, std::string_view(&auth::sha2_fast_ok, 1));
        send_payload(m_payload);
        signed_in_ok();
        return;
    case next::full:
        m_payload.clear();
        build_auth_more(m_payload, std::string_view(&auth::sha2_full, 1));
        send_payload(m_payload);
        return;
    case next::key:
    {
        const auth::rsa_key* k = m_io.rsa();
        if (!k)
        {
            deny();
            return;
        }
        m_payload.clear();
        build_auth_more(m_payload, k->public_pem());
        send_payload(m_payload);
        return;
    }
    case next::check:
        if (m_sha2->empty_password())
        {
            deny();
            return;
        }
        check(m_sha2->password());
        return;
    case next::refuse:
        deny();
        return;
    }
}

void server_session::check(std::string password)
{
    m_phase = phase::checking;
    std::weak_ptr<bool> alive = m_alive;
    std::string pw = password;
    m_io.check_password(m_user, password, [this, alive, pw = std::move(pw)](bool ok) {
        const auto a = alive.lock();
        if (!a || !*a)
            return;
        if (!ok)
        {
            deny();
            return;
        }
        m_io.sha2_cache(m_user, auth::sha2_verifier(pw));
        signed_in_ok();
        if (m_phase == phase::ready)
            m_io.wake();
    });
}

void server_session::deny(std::string_view method)
{
    m_io.sign_in_failed(m_user, method);
    send_err(1045, "28000", "Access denied for user '" + m_user + "'@'" +
                                std::string(m_io.is_local() ? "localhost" : "%") + "' (using password: YES)");
    m_phase = phase::closed;
    m_io.close();
}

void server_session::signed_in_ok()
{
    m_sha2.reset();
    m_phase = phase::opening;
    std::weak_ptr<bool> alive = m_alive;
    m_io.open(m_user, m_database, [this, alive](std::unique_ptr<executor> exec, pg::sql_error refusal) {
        const auto a = alive.lock();
        if (!a || !*a)
            return;
        if (!exec)
        {
            if (refusal.message.empty())
                refusal = err("3D000", "database \"" + m_database + "\" does not exist");
            send_error(refusal);
            m_phase = phase::closed;
            m_io.close();
            return;
        }
        m_exec = std::move(exec);
        m_exec->found_rows(m_caps & cap::found_rows);
        m_changing = false;
        m_phase = phase::ready;
        send_ok(0, {});
        m_io.wake();
    });
}

// ── commands ────────────────────────────────────────────────────────────────

bool server_session::command(std::string_view payload)
{
    if (payload.empty())
    {
        send_err(1047, "08S01", "Unknown command");
        return true;
    }
    const auto c = static_cast<my::command>(static_cast<uint8_t>(payload[0]));
    const std::string_view rest = payload.substr(1);
    switch (c)
    {
    case command::quit:
        m_phase = phase::closed;
        m_io.close();
        return false;
    case command::query:
    {
        query_view q;
        if (!read_query(payload, m_caps, q))
        {
            send_err(1047, "08S01", "Malformed packet");
            return true;
        }
        query(q.text);
        return m_phase == phase::ready;
    }
    case command::ping:
        send_ok(0, {});
        return true;
    case command::init_db:
    {
        pg::sql_error e;
        if (!m_exec->use(rest, e))
        {
            send_error(e);
            return true;
        }
        m_database.assign(rest);
        std::string state;
        if (m_caps & cap::session_track)
        {
            std::string name;
            append_lenenc_str(name, rest);
            append_track(state, track::schema, name);
        }
        ok_packet ok;
        ok.status = static_cast<uint16_t>(status() | (state.empty() ? 0 : status::session_state_changed));
        ok.session_state = state;
        m_payload.clear();
        build_ok(m_payload, m_caps, ok);
        send_payload(m_payload);
        return true;
    }
    case command::stmt_prepare:
        prepare(rest);
        return m_phase == phase::ready;
    case command::stmt_execute:
        execute(payload);
        return m_phase == phase::ready;
    case command::stmt_close:
    {
        uint32_t id = 0;
        if (stmt_id_of(payload, id))
            if (const auto it = m_stmts.find(id); it != m_stmts.end())
            {
                m_exec->close('S', it->second.name);
                m_stmts.erase(it);
            }
        return true;   // no answer
    }
    case command::stmt_reset:
    {
        uint32_t id = 0;
        const auto it = stmt_id_of(payload, id) ? m_stmts.find(id) : m_stmts.end();
        if (it == m_stmts.end())
        {
            send_err(1243, "HY000", "Unknown prepared statement handler (" + std::to_string(id) + ") given to mysqld_stmt_reset");
            return true;
        }
        it->second.long_data.clear();
        send_ok(0, {});
        return true;
    }
    case command::stmt_send_long_data:
    {
        uint32_t id = 0;
        if (payload.size() < 7 || !stmt_id_of(payload, id))
            return true;
        const auto it = m_stmts.find(id);
        if (it == m_stmts.end())
            return true;
        const auto p = static_cast<uint16_t>(get_le(payload, 5, 2));
        if (p >= it->second.params)
            return true;
        auto& ld = it->second.long_data;
        if (ld.size() < it->second.params)
            ld.resize(it->second.params);
        if (ld[p].size() + payload.size() - 7 > max_packet)
            return true;
        ld[p].append(payload.substr(7));
        return true;
    }
    case command::stmt_fetch:
        send_err(1421, "HY000", "The statement (" + std::to_string(get_le(payload.size() >= 5 ? payload : "\0\0\0\0\0", 1, 4)) +
                                    ") has no open cursor.");
        return true;
    case command::reset_connection:
        for (auto& [id, st] : m_stmts)
            m_exec->close('S', st.name);
        m_stmts.clear();
        m_exec->reset();
        send_ok(0, {});
        return true;
    case command::set_option:
        if (rest.size() >= 2 && get_le(rest, 0, 2) <= 1)
        {
            if (get_le(rest, 0, 2) == 0)
                m_caps |= cap::multi_statements;
            else
                m_caps &= ~cap::multi_statements;
            send_eof();
        }
        else
            send_err(1047, "08S01", "Unknown command");
        return true;
    case command::field_list:
        field_list(rest);
        return m_phase == phase::ready;
    case command::statistics:
        m_payload.assign("Uptime: 1  Threads: 1  Questions: 0  Slow queries: 0  Opens: 0  Flush tables: 1  "
                         "Open tables: 0  Queries per second avg: 0.000");
        send_payload(m_payload);
        return true;
    case command::process_kill:
    {
        if (rest.size() < 4)
        {
            send_err(1094, "HY000", "Unknown thread id: 0");
            return true;
        }
        // The connection may be another shard's: answered when that shard has said so.
        const auto id = static_cast<uint32_t>(get_le(rest, 0, 4));
        m_phase = phase::running;
        std::weak_ptr<bool> alive = m_alive;
        m_io.kill(id, false, [this, alive, id](bool found) {
            const auto a = alive.lock();
            if (!a || !*a || m_phase != phase::running)
                return;
            if (found)
                send_ok(0, {});
            else
                send_err(1094, "HY000", "Unknown thread id: " + std::to_string(id));
            m_phase = phase::ready;
            m_io.command_done();
            m_io.wake();
        });
        return m_phase == phase::ready;
    }
    case command::change_user:
        change_user(rest);
        return m_phase == phase::ready;
    case command::debug:
    case command::refresh:
        send_ok(0, {});
        return true;
    default:
        send_err(1047, "08S01", "Unknown command");
        return true;
    }
}

void server_session::query(std::string_view text)
{
    // Without CLIENT_MULTI_STATEMENTS a second statement is a syntax error at its start, as MySQL's parser finds it.
    if (!(m_caps & cap::multi_statements) && text.find(';') != std::string_view::npos)
    {
        statement_info si;
        if (analyze(text, dialect::mysql, si) && si.statements > 1)
        {
            lex::lexer lx(text, dialect::mysql);
            lex::tok t{};
            size_t semi = text.size();
            while (lx.next(t))
                if (t.k == lex::tk::semicolon)
                {
                    lex::tok u{};
                    if (lx.next(u))
                    {
                        semi = u.off;
                        break;
                    }
                }
            if (semi < text.size())
            {
                const std::string_view near = text.substr(semi, 80);
                send_err(1064, "42000",
                         "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server "
                         "version for the right syntax to use near '" + std::string(near) + "' at line " +
                             std::to_string(1 + std::count(text.begin(), text.begin() + static_cast<ptrdiff_t>(semi), '\n')));
                return;
            }
        }
    }
    m_binary = false;
    m_in_rows = false;
    m_failed = false;
    m_pending.clear();
    m_scratch.assign(text);   // a parse error's position is read against it
    // Statements ahead of the one that must write change the session: a move takes it as the command found it.
    if (m_keep && (m_caps & cap::multi_statements) && text.find(';') != std::string_view::npos)
        m_start_state = state_now();
    else
        m_start_state.clear();
    m_long_id = 0;
    m_long_kept.clear();
    m_phase = phase::running;
    m_exec->run(text, *this);
}

void server_session::prepare(std::string_view text)
{
    const uint32_t id = m_next_stmt;
    statement st;
    st.name = "my_" + std::to_string(id);
    pg::statement_shape shape;
    pg::sql_error e;
    if (m_stmts.size() >= max_statements)
    {
        send_err(1461, "42000", "Can't create more than max_prepared_stmt_count statements (current value: 65536)");
        return;
    }
    m_scratch.assign(text);
    if (!m_exec->prepare(st.name, text, {}, shape, e))
    {
        send_error(e);
        return;
    }
    ++m_next_stmt;
    if (shape.param_types.size() > UINT16_MAX || shape.columns.size() > UINT16_MAX)
    {
        m_exec->close('S', st.name);
        send_err(1390, "HY000", "Prepared statement contains too many placeholders");
        return;
    }
    st.params = static_cast<uint16_t>(shape.param_types.size());
    st.text.assign(text);
    st.inferred = shape.param_types;
    st.param_oids = shape.param_types;
    // Each definition's views point into a string of its own, good until the definitions are sent below.
    std::vector<std::string> names(shape.columns.size());
    st.columns.resize(shape.columns.size());
    for (size_t i = 0; i < shape.columns.size(); ++i)
        m_exec->describe(shape.columns[i], st.columns[i], names[i]);
    prepare_ok p;
    p.stmt_id = id;
    p.columns = static_cast<uint16_t>(shape.columns.size());
    p.params = st.params;
    m_payload.clear();
    build_prepare_ok(m_payload, m_caps, p);
    send_payload(m_payload);
    if (st.params)
    {
        column_def d;
        d.name = "?";
        d.type = field_type::var_string;
        d.charset = utf8mb4;
        d.flags = 128;
        for (uint16_t i = 0; i < st.params; ++i)
        {
            m_payload.clear();
            build_column_def(m_payload, m_caps, d);
            send_payload(m_payload);
        }
        if (!(m_caps & cap::deprecate_eof))
            send_eof();
    }
    if (!shape.columns.empty())
    {
        for (size_t i = 0; i < shape.columns.size(); ++i)
        {
            m_payload.clear();
            build_column_def(m_payload, m_caps, st.columns[i]);
            send_payload(m_payload);
        }
        if (!(m_caps & cap::deprecate_eof))
            send_eof();
    }
    // The definitions are not kept: an execution's columns come from the engine again, as its types may change.
    st.columns.clear();
    m_stmts.emplace(id, std::move(st));
}

void server_session::execute(std::string_view payload)
{
    uint32_t id = 0;
    const auto it = stmt_id_of(payload, id) ? m_stmts.find(id) : m_stmts.end();
    if (it == m_stmts.end())
    {
        send_err(1243, "HY000", "Unknown prepared statement handler (" + std::to_string(id) + ") given to mysqld_stmt_execute");
        return;
    }
    m_start_state.clear();
    statement& st = it->second;
    execute_view ev;
    std::string why;
    if (!read_stmt_execute(payload, m_caps, st.params, st.types, ev, why))
    {
        send_err(1210, "HY000", "Incorrect arguments to mysqld_stmt_execute");
        return;
    }
    if (ev.types_bound)
    {
        st.types.assign(ev.types);
        st.named = ev.named;
        if (!fit_params(st))
            return;
    }
    // Every value as text, the form the executor binds as Postgres' text parameters.
    std::vector<std::string> texts(st.params);
    std::vector<pg::text_value> params(st.params);
    std::string_view types = ev.types;
    std::string_view values = ev.values;
    for (uint16_t i = 0; i < st.params; ++i)
    {
        uint16_t type = 0;
        std::string_view name;
        if (!next_param_type(types, ev.named, type, name))
        {
            send_err(1210, "HY000", "Incorrect arguments to mysqld_stmt_execute");
            return;
        }
        const bool long_data = i < st.long_data.size() && !st.long_data[i].empty();
        if (param_is_null(ev.null_bitmap, i) && !long_data)
            continue;
        std::string& t = texts[i];
        const auto ft = static_cast<field_type>(type & 0xff);
        const bool uns = type & 0x8000;
        if (long_data)
            t = m_keep ? st.long_data[i] : std::move(st.long_data[i]);
        else
        {
            const int64_t n = binary_value_size(ft, values);
            if (n < 0)
            {
                send_err(1210, "HY000", "Incorrect arguments to mysqld_stmt_execute");
                return;
            }
            const std::string_view v = values.substr(0, static_cast<size_t>(n));
            values.remove_prefix(static_cast<size_t>(n));
            char buf[32];
            const auto integer = [&](size_t bytes) {
                const uint64_t raw = get_le(v, 0, bytes);
                if (uns)
                    t.assign(buf, std::to_chars(buf, buf + sizeof buf, raw).ptr);
                else
                {
                    const int shift = static_cast<int>(64 - 8 * bytes);
                    const int64_t sv = static_cast<int64_t>(raw << shift) >> shift;
                    t.assign(buf, std::to_chars(buf, buf + sizeof buf, sv).ptr);
                }
            };
            switch (ft)
            {
            case field_type::tiny: integer(1); break;
            case field_type::short_:
            case field_type::year: integer(2); break;
            case field_type::long_:
            case field_type::int24: integer(4); break;
            case field_type::longlong: integer(8); break;
            case field_type::float_:
            {
                float f;
                const uint32_t raw = static_cast<uint32_t>(get_le(v, 0, 4));
                std::memcpy(&f, &raw, 4);
                t.assign(buf, std::to_chars(buf, buf + sizeof buf, f).ptr);
                break;
            }
            case field_type::double_:
            {
                double d;
                const uint64_t raw = get_le(v, 0, 8);
                std::memcpy(&d, &raw, 8);
                t.assign(buf, std::to_chars(buf, buf + sizeof buf, d).ptr);
                break;
            }
            case field_type::date:
            case field_type::datetime:
            case field_type::timestamp:
            {
                const size_t len = v.empty() ? 0 : static_cast<unsigned char>(v[0]);
                if (len == 0)
                {
                    t = ft == field_type::date ? "0000-00-00" : "0000-00-00 00:00:00";
                    break;
                }
                const auto y = static_cast<unsigned>(get_le(v, 1, 2));
                t.clear();
                t += static_cast<char>('0' + y / 1000 % 10);
                t += static_cast<char>('0' + y / 100 % 10);
                two(t, y % 100);
                t += '-';
                two(t, static_cast<unsigned char>(v[3]));
                t += '-';
                two(t, static_cast<unsigned char>(v[4]));
                if (ft == field_type::date)
                    break;
                t += ' ';
                two(t, len >= 7 ? static_cast<unsigned char>(v[5]) : 0);
                t += ':';
                two(t, len >= 7 ? static_cast<unsigned char>(v[6]) : 0);
                t += ':';
                two(t, len >= 7 ? static_cast<unsigned char>(v[7]) : 0);
                micros(t, len >= 11 ? static_cast<uint32_t>(get_le(v, 8, 4)) : 0);
                break;
            }
            case field_type::time:
            {
                const size_t len = v.empty() ? 0 : static_cast<unsigned char>(v[0]);
                t.clear();
                if (len == 0)
                {
                    t = "00:00:00";
                    break;
                }
                if (v[1])
                    t += '-';
                const uint64_t hours = get_le(v, 2, 4) * 24 + static_cast<unsigned char>(v[6]);
                if (hours < 10)
                    t += '0';
                t.append(buf, std::to_chars(buf, buf + sizeof buf, hours).ptr);
                t += ':';
                two(t, static_cast<unsigned char>(v[7]));
                t += ':';
                two(t, static_cast<unsigned char>(v[8]));
                micros(t, len >= 12 ? static_cast<uint32_t>(get_le(v, 9, 4)) : 0);
                break;
            }
            case field_type::null:
                continue;
            default:
            {
                size_t at = 0;
                std::string_view s;
                if (!read_lenenc_str(v, at, s))
                {
                    send_err(1210, "HY000", "Incorrect arguments to mysqld_stmt_execute");
                    return;
                }
                t.assign(s);
                break;
            }
            }
        }
        params[i].null = false;
        params[i].text = t;
    }
    // A session that may move keeps what was sent ahead for the owner to run the command with again.
    if (m_keep)
    {
        m_long_id = id;
        m_long_kept = std::move(st.long_data);
    }
    st.long_data.clear();
    pg::sql_error e;
    if (!m_exec->bind("", st.name, params, e))
    {
        send_error(e);
        return;
    }
    m_binary = true;
    m_in_rows = false;
    m_failed = false;
    m_pending.clear();
    m_phase = phase::running;
    m_exec->execute("", 0, *this);
}

// As MySQL 8 prepares again for the types an execution binds: a number bound where a DATETIME was inferred stays one.
bool server_session::fit_params(statement& st)
{
    std::vector<uint32_t> want = st.inferred;
    std::string_view types = st.types;
    for (size_t i = 0; i < want.size(); ++i)
    {
        uint16_t type = 0;
        std::string_view name;
        if (!next_param_type(types, st.named, type, name))
            return true;
        const uint32_t t = want[i];
        if (t != pg::oid::date && t != pg::oid::time && t != pg::oid::timestamp && t != pg::oid::timestamptz)
            continue;
        switch (static_cast<field_type>(type & 0xff))
        {
        case field_type::tiny:
        case field_type::short_:
        case field_type::long_:
        case field_type::int24:
        case field_type::year: want[i] = pg::oid::int8; break;
        case field_type::longlong: want[i] = type & 0x8000 ? pg::oid::numeric : pg::oid::int8; break;
        case field_type::float_:
        case field_type::double_: want[i] = pg::oid::float8; break;
        case field_type::decimal:
        case field_type::newdecimal: want[i] = pg::oid::numeric; break;
        default: break;
        }
    }
    if (want == st.param_oids)
        return true;
    m_exec->close('S', st.name);
    pg::statement_shape shape;
    pg::sql_error e;
    if (!m_exec->prepare(st.name, st.text, want, shape, e))
    {
        send_error(e);
        return false;
    }
    st.param_oids = std::move(want);
    return true;
}

void server_session::field_list(std::string_view payload)
{
    std::string_view table;
    size_t at = 0;
    if (!read_nul_str(payload, at, table) || table.empty())
    {
        send_err(1046, "3D000", "No database selected");
        return;
    }
    std::string sql = "SELECT * FROM `";
    for (const char c : table)
    {
        if (c == '`')
            sql += '`';
        sql += c;
    }
    sql += "` LIMIT 0";
    pg::statement_shape shape;
    pg::sql_error e;
    m_scratch.assign(sql);
    if (!m_exec->prepare("my_field_list", sql, {}, shape, e))
    {
        send_error(e);
        return;
    }
    m_exec->close('S', "my_field_list");
    std::string names;
    for (const pg::column& c : shape.columns)
    {
        column_def d;
        names.clear();
        m_exec->describe(c, d, names);
        m_payload.clear();
        build_column_def(m_payload, m_caps & ~cap::deprecate_eof, d);
        // COM_FIELD_LIST's definitions end with the column's default value, which clients do not read: none.
        m_payload += static_cast<char>(0xfb);
        send_payload(m_payload);
    }
    m_payload.clear();
    build_eof(m_payload, m_caps & ~cap::deprecate_eof, 0, status());
    send_payload(m_payload);
}

void server_session::change_user(std::string_view payload)
{
    // user NUL, auth (lenenc under SECURE_CONNECTION), database NUL, charset, plugin NUL, attributes.
    size_t at = 0;
    std::string_view user, auth_data, db, plugin;
    if (!read_nul_str(payload, at, user))
    {
        send_err(1047, "08S01", "Malformed packet");
        return;
    }
    if (at >= payload.size())
    {
        send_err(1047, "08S01", "Malformed packet");
        return;
    }
    const size_t alen = static_cast<unsigned char>(payload[at++]);
    if (at + alen > payload.size())
    {
        send_err(1047, "08S01", "Malformed packet");
        return;
    }
    auth_data = payload.substr(at, alen);
    at += alen;
    if (!read_nul_str(payload, at, db))
        db = {};
    at += 2;
    if (at < payload.size())
        read_nul_str(payload, at, plugin);
    for (auto& [id, st] : m_stmts)
        m_exec->close('S', st.name);
    m_stmts.clear();
    m_exec.reset();
    m_changing = true;
    m_user.assign(user);
    m_database.assign(db);
    m_nonce = auth::make_nonce();
    if (!m_io.may_sign_in())
    {
        send_err(1129, "HY000", "Host is blocked because of many connection errors");
        m_phase = phase::closed;
        m_io.close();
        return;
    }
    const pg::account a = m_io.account_of(m_user);
    m_phase = phase::auth;
    if (a.known && a.trust)
    {
        signed_in_ok();
        return;
    }
    (void)auth_data;
    if (switch_ed25519(a))
        return;
    // The old nonce is spent: the client signs the new one after an AuthSwitchRequest, whatever it sent here.
    m_sha2 = std::make_unique<auth::sha2_server>(m_nonce, m_io.is_tls() || m_io.is_local(), m_io.rsa());
    m_switched = true;
    m_payload.clear();
    std::string data = m_nonce;
    data += '\0';
    build_auth_switch(m_payload, auth::caching_sha2_password, data);
    send_payload(m_payload);
}

void server_session::cancel()
{
    if (m_exec && m_phase == phase::running)
        m_exec->cancel();
}

void server_session::terminate(const pg::sql_error& why)
{
    if (m_phase == phase::closed)
        return;
    if (m_exec && m_phase == phase::running)
        m_exec->cancel();
    // A move that failed: the command it carried is answered here, by this error.
    if (m_phase == phase::moved)
        m_phase = phase::ready;
    // An unsolicited error goes out with sequence number 0 or the next one, which clients read either way.
    send_error(why);
    m_phase = phase::closed;
    m_io.close();
}

void server_session::kill()
{
    if (m_phase == phase::running || m_phase == phase::moved)
        return terminate(err("57014", "Query execution was interrupted"));
    if (m_phase == phase::closed)
        return;
    m_phase = phase::closed;
    m_io.close();
}

// ── packets ─────────────────────────────────────────────────────────────────

void server_session::send_payload(std::string_view payload)
{
    if (m_phase == phase::moved)
        return;
    m_out.clear();
    m_seq = append_packet(m_out, payload, m_seq);
    m_io.send(m_out);
}

uint16_t server_session::status() const
{
    uint16_t s = 0;
    if (!m_exec || m_exec->autocommit())
        s |= status::autocommit;
    if (m_exec && m_exec->tx_status() != 'I')
        s |= status::in_trans;
    return s;
}

void server_session::send_ok(uint64_t affected, std::string_view info, uint8_t header)
{
    ok_packet ok;
    ok.affected_rows = affected;
    ok.last_insert_id = m_exec ? m_exec->insert_id() : 0;
    ok.status = status();
    ok.warnings = m_exec ? m_exec->warning_count() : 0;
    ok.info = info;
    m_payload.clear();
    build_ok(m_payload, m_caps, ok, header);
    send_payload(m_payload);
}

void server_session::send_err(uint16_t code, std::string_view sqlstate, std::string_view message)
{
    m_payload.clear();
    build_err(m_payload, m_caps | cap::protocol_41, code, sqlstate, message);
    send_payload(m_payload);
}

void server_session::send_error(const pg::sql_error& e)
{
    error_info i = error_of(e, m_exec ? m_exec->schema() : std::string_view(m_database));
    if (i.code == 1064)
    {
        const std::string_view text = m_scratch;
        const size_t at = e.position ? byte_at(text, e.position) : text.size();
        i.message = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server "
                    "version for the right syntax to use near '" + std::string(text.substr(at, 80)) + "' at line " +
                    std::to_string(1 + std::count(text.begin(), text.begin() + static_cast<ptrdiff_t>(at), '\n'));
    }
    send_err(i.code, i.sqlstate, i.message);
}

void server_session::send_eof()
{
    m_payload.clear();
    build_eof(m_payload, m_caps, m_exec ? m_exec->warning_count() : 0, status());
    send_payload(m_payload);
}

// The packet that ends the last result goes out once it is known whether another follows it.
void server_session::flush_pending(bool more)
{
    if (m_pending.empty())
        return;
    m_pending.clear();
    ok_packet ok;
    ok.affected_rows = m_pending_affected;
    ok.last_insert_id = m_pending_rows ? 0 : m_pending_insert_id;
    ok.status = static_cast<uint16_t>(status() | (more ? status::more_results : 0));
    ok.warnings = m_exec ? m_exec->warning_count() : 0;
    ok.info = m_pending_info;
    m_payload.clear();
    if (m_pending_rows && !(m_caps & cap::deprecate_eof))
        build_eof(m_payload, m_caps, ok.warnings, ok.status);
    else
        build_ok(m_payload, m_caps, ok, m_pending_rows ? 0xfe : 0x00);
    send_payload(m_payload);
}

void server_session::columns(std::span<const pg::column> cols)
{
    flush_pending(true);
    m_cols.resize(cols.size());
    m_col_types.resize(cols.size());
    m_col_mods.resize(cols.size());
    // Each definition is written as soon as it is described, while the names its views point into are good.
    m_payload.clear();
    build_column_count(m_payload, m_caps, cols.size());
    send_payload(m_payload);
    std::string names;
    for (size_t i = 0; i < cols.size(); ++i)
    {
        names.clear();
        m_exec->describe(cols[i], m_cols[i], names);
        m_col_types[i] = cols[i].type_oid;
        m_col_mods[i] = cols[i].type_mod;
        m_payload.clear();
        build_column_def(m_payload, m_caps, m_cols[i]);
        send_payload(m_payload);
        // The views die with `names`; what rows need of a definition is kept without them.
        m_cols[i].catalog = m_cols[i].schema = m_cols[i].table = m_cols[i].org_table = {};
        m_cols[i].name = m_cols[i].org_name = m_cols[i].extended = {};
    }
    if (!(m_caps & cap::deprecate_eof))
        send_eof();
    m_in_rows = true;
}

void server_session::row(std::span<const pg::text_value> values)
{
    values = as_mysql(values);
    if (m_binary)
        row_binary(values);
    else
        row_text(values);
}

std::span<const pg::text_value> server_session::as_mysql(std::span<const pg::text_value> values)
{
    // Only a row with a boolean, a bytea, a date or a time is rewritten; the rest go out as they came.
    bool any = false;
    for (size_t i = 0; i < values.size() && i < m_col_types.size() && !any; ++i)
    {
        const uint32_t t = m_col_types[i];
        any = !values[i].null && (t == 16 || t == 17 || t == 1184 ||
                                  ((t == 1114 || t == 1083) &&
                                   (m_col_mods[i] > 0 || (m_col_mods[i] < 0 && values[i].text.find('.') != std::string_view::npos))) ||
                                  ((t == 1082 || t == 1114) && values[i].text.ends_with("infinity")) ||
                                  (t == 1700 && m_col_mods[i] >= 4 && decimals_differ(values[i].text, (m_col_mods[i] - 4) & 0xffff)) ||
                                  ((t == 700 || t == 701) && m_col_mods[i] >= 0 && m_col_mods[i] < 31));
    }
    if (!any)
        return values;
    m_values.assign(values.begin(), values.end());
    m_value_text.resize(values.size());
    for (size_t i = 0; i < values.size() && i < m_col_types.size(); ++i)
    {
        pg::text_value& v = m_values[i];
        if (v.null)
            continue;
        switch (m_col_types[i])
        {
        case 16:
            v.text = v.text == "t" ? "1" : "0";
            break;
        case 17:
        {
            // Postgres' hex form, \x0a1b..., as the bytes it stands for.
            std::string& out = m_value_text[i];
            out.clear();
            const std::string_view h = v.text.starts_with("\\x") ? v.text.substr(2) : std::string_view();
            const auto nib = [](char c) {
                return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10;
            };
            for (size_t k = 0; k + 1 < h.size(); k += 2)
                out += static_cast<char>(nib(h[k]) << 4 | nib(h[k + 1]));
            v.text = out;
            break;
        }
        case 1082:
            if (v.text.ends_with("infinity"))
                v.text = "0000-00-00";
            break;
        case 700:
        case 701:
            // A DOUBLE with fixed decimals (PI(), what arithmetic made of it) shows that many, as MySQL's.
            if (m_col_mods[i] >= 0 && m_col_mods[i] < 31)
            {
                double d = 0;
                if (std::from_chars(v.text.data(), v.text.data() + v.text.size(), d).ec == std::errc() && std::isfinite(d))
                {
                    char buf[400];
                    const int n = std::snprintf(buf, sizeof buf, "%.*f", m_col_mods[i], d);
                    if (n > 0 && static_cast<size_t>(n) < sizeof buf)
                    {
                        m_value_text[i].assign(buf, static_cast<size_t>(n));
                        v.text = m_value_text[i];
                    }
                }
            }
            break;
        case 1700:
            // A DECIMAL shows the scale its type says: MySQL's division keeps more digits than it shows.
            if (m_col_mods[i] >= 4 && decimals_differ(v.text, (m_col_mods[i] - 4) & 0xffff))
            {
                round_decimal(v.text, (m_col_mods[i] - 4) & 0xffff, m_value_text[i]);
                v.text = m_value_text[i];
            }
            break;
        case 1083:
        case 1114:
        case 1184:
        {
            if (v.text.ends_with("infinity"))
            {
                v.text = "0000-00-00 00:00:00";
                break;
            }
            // A TIMESTAMP in the session's zone without its offset, and the fraction to the column's digits.
            std::string& out = m_value_text[i];
            out.assign(v.text);
            if (m_col_types[i] == 1184)
                if (const size_t z = out.find_last_of("+-"); z != std::string::npos && z > 10)
                    out.resize(z);
            if (const int32_t n = m_col_mods[i]; n > 0 && n <= 6)
            {
                size_t dot = out.find('.');
                if (dot == std::string::npos)
                {
                    dot = out.size();
                    out += '.';
                }
                out.resize(std::max(out.size(), dot + 1 + static_cast<size_t>(n)), '0');
            }
            // A value of no stated digits (date arithmetic) shows a fraction with all six, as MySQL's DATETIME(6) does.
            else if (const size_t dot = out.find('.'); n < 0 && dot != std::string::npos)
                out.resize(dot + 7, '0');
            v.text = out;
            break;
        }
        default:
            break;
        }
    }
    return m_values;
}

void server_session::row_text(std::span<const pg::text_value> values)
{
    m_payload.clear();
    for (size_t i = 0; i < values.size(); ++i)
    {
        const pg::text_value& v = values[i];
        if (v.null)
        {
            m_payload += static_cast<char>(0xfb);
            continue;
        }
        append_lenenc_str(m_payload, v.text);
    }
    send_payload(m_payload);
}

void server_session::row_binary(std::span<const pg::text_value> values)
{
    m_payload.assign(1, '\0');
    const size_t bitmap = (values.size() + 7 + 2) / 8;
    const size_t bm_at = m_payload.size();
    m_payload.append(bitmap, '\0');
    for (size_t i = 0; i < values.size(); ++i)
    {
        const pg::text_value& v = values[i];
        if (v.null)
        {
            m_payload[bm_at + (i + 2) / 8] = static_cast<char>(m_payload[bm_at + (i + 2) / 8] | (1 << ((i + 2) % 8)));
            continue;
        }
        const column_def& c = i < m_cols.size() ? m_cols[i] : column_def{};
        const bool uns = c.flags & 32;
        const auto integer = [&](size_t bytes) {
            uint64_t u = 0;
            int64_t s = 0;
            if (uns && parse_u(v.text, u))
                put_le(m_payload, u, bytes);
            else if (parse_i(v.text, s))
                put_le(m_payload, static_cast<uint64_t>(s), bytes);
            else
                put_le(m_payload, 0, bytes);
        };
        switch (c.type)
        {
        case field_type::tiny: integer(1); break;
        case field_type::short_:
        case field_type::year: integer(2); break;
        case field_type::long_:
        case field_type::int24: integer(4); break;
        case field_type::longlong: integer(8); break;
        case field_type::float_:
        {
            float f = 0;
            std::from_chars(v.text.data(), v.text.data() + v.text.size(), f);
            uint32_t raw;
            std::memcpy(&raw, &f, 4);
            put_le(m_payload, raw, 4);
            break;
        }
        case field_type::double_:
        {
            double d = 0;
            std::from_chars(v.text.data(), v.text.data() + v.text.size(), d);
            uint64_t raw;
            std::memcpy(&raw, &d, 8);
            put_le(m_payload, raw, 8);
            break;
        }
        case field_type::date:
        case field_type::datetime:
        case field_type::timestamp:
        {
            uint16_t y;
            uint8_t mo, d, h, mi, se;
            uint32_t us;
            bool has_time;
            if (!date_parts(v.text, y, mo, d, h, mi, se, us, has_time) || (y == 0 && mo == 0 && d == 0 && !h && !mi && !se && !us))
            {
                m_payload += '\0';
                break;
            }
            const uint8_t len = us ? 11 : (h || mi || se) ? 7 : 4;
            m_payload += static_cast<char>(len);
            put_le(m_payload, y, 2);
            m_payload += static_cast<char>(mo);
            m_payload += static_cast<char>(d);
            if (len >= 7)
            {
                m_payload += static_cast<char>(h);
                m_payload += static_cast<char>(mi);
                m_payload += static_cast<char>(se);
            }
            if (len == 11)
                put_le(m_payload, us, 4);
            break;
        }
        case field_type::time:
        {
            std::string_view t = v.text;
            const bool neg = !t.empty() && t[0] == '-';
            if (neg)
                t.remove_prefix(1);
            uint64_t hours = 0;
            const auto r = std::from_chars(t.data(), t.data() + t.size(), hours);
            const size_t at = static_cast<size_t>(r.ptr - t.data());
            uint8_t mi = 0, se = 0;
            uint32_t us = 0;
            if (at + 6 <= t.size() && t[at] == ':' && t[at + 3] == ':')
            {
                mi = static_cast<uint8_t>((t[at + 1] - '0') * 10 + (t[at + 2] - '0'));
                se = static_cast<uint8_t>((t[at + 4] - '0') * 10 + (t[at + 5] - '0'));
                if (at + 7 < t.size() && t[at + 6] == '.')
                {
                    size_t digits = 0;
                    for (size_t k = at + 7; k < t.size() && digits < 6; ++k, ++digits)
                        us = us * 10 + static_cast<uint32_t>(t[k] - '0');
                    for (; digits < 6; ++digits)
                        us *= 10;
                }
            }
            if (!hours && !mi && !se && !us)
            {
                m_payload += '\0';
                break;
            }
            m_payload += static_cast<char>(us ? 12 : 8);
            m_payload += static_cast<char>(neg ? 1 : 0);
            put_le(m_payload, hours / 24, 4);
            m_payload += static_cast<char>(hours % 24);
            m_payload += static_cast<char>(mi);
            m_payload += static_cast<char>(se);
            if (us)
                put_le(m_payload, us, 4);
            break;
        }
        default:
            append_lenenc_str(m_payload, v.text);
            break;
        }
    }
    send_payload(m_payload);
}

void server_session::complete(std::string_view tag)
{
    flush_pending(true);
    m_pending.assign(1, 'x');
    m_pending_rows = m_in_rows;
    m_pending_affected = 0;
    m_pending_insert_id = m_exec ? m_exec->insert_id() : 0;
    m_pending_info.assign(m_exec ? m_exec->info() : std::string_view());
    if (!m_in_rows)
    {
        // "INSERT 0 n", "UPDATE n", "DELETE n": the last number is the rows the statement touched.
        const size_t sp = tag.rfind(' ');
        uint64_t n = 0;
        if (sp != std::string_view::npos && parse_u(tag.substr(sp + 1), n) &&
            (tag.starts_with("INSERT") || tag.starts_with("UPDATE") || tag.starts_with("DELETE") ||
             tag.starts_with("MERGE") || tag.starts_with("REPLACE")))
            m_pending_affected = n;
    }
    m_in_rows = false;
}

void server_session::suspended()
{
    complete("SELECT");
}

void server_session::empty()
{
    flush_pending(true);
    m_failed = true;
    send_err(1065, "42000", "Query was empty");
}

void server_session::notice(const pg::sql_error&) {}

void server_session::error(const pg::sql_error& e)
{
    // On a reading shard, a statement that must write moves the connection to the owner, which runs it again.
    if (m_keep && m_phase == phase::running)
    {
        pg::sql_error sent = e;
        if (m_io.redirect(sent))
        {
            m_phase = phase::moved;
            return;
        }
        if (sent.sqlstate != e.sqlstate || sent.message != e.message)
            return error_sent(sent);
    }
    error_sent(e);
}

void server_session::error_sent(const pg::sql_error& e)
{
    if (m_in_rows)
    {
        // Rows already went out: the result ends with the error, as MySQL ends one it could not finish.
        m_in_rows = false;
    }
    flush_pending(true);
    m_failed = true;
    send_error(e);
}

void server_session::copy_in(uint16_t, bool)
{
    error(err("0A000", "COPY is not available on the MySQL protocol"));
}

void server_session::copy_out(uint16_t, bool) {}

void server_session::copy_data(std::string_view) {}

void server_session::finished()
{
    if (m_phase == phase::closed || m_phase == phase::moved)
        return;
    if (!m_failed)
        flush_pending(false);
    m_pending.clear();
    m_in_rows = false;
    m_phase = phase::ready;
    m_io.command_done();
    m_io.wake();
}

// ── a session moved from another shard ──────────────────────────────────────

std::string server_session::move_state() const
{
    if (!m_exec || m_phase != phase::running)
        return {};
    return m_start_state.empty() ? state_now() : m_start_state;
}

std::string server_session::state_now() const
{
    socketley::bytes::writer w;
    w.u64(m_caps);
    w.bytes(m_user);
    w.bytes(m_database);
    w.u32(m_next_stmt);
    w.u32(static_cast<uint32_t>(m_stmts.size()));
    const auto oids = [&w](const std::vector<uint32_t>& v) {
        w.u32(static_cast<uint32_t>(v.size()));
        for (const uint32_t o : v)
            w.u32(o);
    };
    for (const auto& [id, st] : m_stmts)
    {
        w.u32(id);
        w.bytes(st.name);
        w.u32(st.params);
        w.bytes(st.types);
        w.bytes(st.text);
        oids(st.inferred);
        oids(st.param_oids);
        w.flag(st.named);
        const std::vector<std::string>& ld = id == m_long_id ? m_long_kept : st.long_data;
        w.u32(static_cast<uint32_t>(ld.size()));
        for (const std::string& d : ld)
            w.bytes(d);
    }
    w.bytes(m_exec->move_state());
    return w.take();
}

void server_session::resume(std::string_view state)
{
    socketley::bytes::reader r(state);
    std::vector<std::pair<uint32_t, statement>> stmts;
    std::string exec_state;
    uint32_t n = 0;
    const auto oids = [&r](std::vector<uint32_t>& v) {
        uint32_t k = 0;
        if (!r.u32(k) || k > UINT16_MAX)
            return false;
        v.resize(k);
        for (uint32_t& o : v)
            if (!r.u32(o))
                return false;
        return true;
    };
    bool ok = r.u64(m_caps) && r.bytes(m_user, 4096) && r.bytes(m_database, 4096) && r.u32(m_next_stmt) && r.u32(n) &&
              n <= max_statements;
    for (uint32_t i = 0; ok && i < n; ++i)
    {
        uint32_t id = 0, params = 0;
        statement st;
        ok = r.u32(id) && r.bytes(st.name, 64) && r.u32(params) && params <= UINT16_MAX && r.bytes(st.types, 1u << 20) &&
             r.bytes(st.text, max_packet) && oids(st.inferred) && oids(st.param_oids) && r.flag(st.named);
        uint32_t k = 0;
        ok = ok && r.u32(k) && k <= params;
        st.long_data.resize(ok ? k : 0);
        for (std::string& d : st.long_data)
            ok = ok && r.bytes(d, max_packet);
        st.params = static_cast<uint16_t>(params);
        if (ok)
            stmts.emplace_back(id, std::move(st));
    }
    ok = ok && r.bytes(exec_state, 1u << 24);
    // The client waits on the answer to the command that moved it, whose number is 1.
    m_seq = 1;
    if (!ok)
        return terminate(err("08P01", "the session moved here could not be read"));
    m_phase = phase::opening;
    std::weak_ptr<bool> alive = m_alive;
    m_io.open(m_user, m_database,
              [this, alive, stmts = std::move(stmts), exec_state = std::move(exec_state)](
                  std::unique_ptr<executor> exec, pg::sql_error refusal) mutable {
                  const auto a = alive.lock();
                  if (!a || !*a)
                      return;
                  if (!exec)
                      return terminate(refusal.message.empty() ? err("3D000", "database \"" + m_database + "\" does not exist")
                                                               : refusal);
                  m_exec = std::move(exec);
                  m_exec->found_rows(m_caps & cap::found_rows);
                  if (!m_exec->resume(exec_state))
                      return terminate(err("08P01", "the session moved here could not be read"));
                  // Each statement prepared again under its name, its schema and sql_mode back, for the types its
                  // last execution bound.
                  for (auto& [id, st] : stmts)
                  {
                      pg::statement_shape shape;
                      pg::sql_error e;
                      if (!m_exec->prepare(st.name, st.text, st.param_oids, shape, e))
                          return terminate(e);
                      m_stmts.emplace(id, std::move(st));
                  }
                  m_phase = phase::ready;
                  m_io.wake();
              });
}

}   // namespace socketley::sql::my
