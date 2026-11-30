#pragma once
// The Postgres frontend/backend protocol 3.0 and 3.2: the first packets, the head of every message, readers that are
// views into the bytes received and builders of the few messages the pooler writes itself.
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "../util/arena.h"

namespace socketley::sql::pg
{

inline constexpr uint32_t version_3_0 = 196608;            // 3 << 16
inline constexpr uint32_t version_3_2 = 196610;            // 3 << 16 | 2
inline constexpr uint32_t ssl_request_code = 80877103;
inline constexpr uint32_t gssenc_request_code = 80877104;
inline constexpr uint32_t cancel_request_code = 80877102;
inline constexpr size_t max_startup_packet = 10000;        // Postgres' MAX_STARTUP_PACKET_LENGTH
inline constexpr size_t max_name = 63;                     // NAMEDATALEN - 1
inline constexpr size_t max_cancel_secret = 256;           // 3.2's longest key

// Frontend message types after the startup; some letters are reused by the backend with another meaning.
enum class front : char
{
    query = 'Q', parse = 'P', bind = 'B', describe = 'D', execute = 'E', sync = 'S', flush = 'H', close = 'C',
    copy_data = 'd', copy_done = 'c', copy_fail = 'f', function_call = 'F', terminate = 'X', password = 'p',
};
enum class back : char
{
    auth = 'R', backend_key = 'K', param_status = 'S', ready = 'Z', row_desc = 'T', data_row = 'D',
    command_complete = 'C', empty_query = 'I', error = 'E', notice = 'N', notification = 'A', parse_complete = '1',
    bind_complete = '2', close_complete = '3', no_data = 'n', portal_suspended = 's', param_desc = 't',
    copy_in = 'G', copy_out = 'H', copy_both = 'W', copy_data = 'd', copy_done = 'c', negotiate_version = 'v',
    function_result = 'V',
};

// What the first bytes of a connection are; `need_more` until eight bytes (or one for direct TLS) are there.
enum class first_packet : uint8_t { startup, ssl_request, gssenc_request, cancel, direct_tls, bad, need_more };
first_packet classify(std::string_view head);

// The length a startup-phase packet says it has, its four length bytes included; 0 when fewer than four are there.
uint32_t startup_length(std::string_view head);

struct kv
{
    std::string_view key, value;
};
inline constexpr size_t max_startup_params = 64;

// A StartupMessage's version and parameters (user, database, application_name, options, replication, _pq_.*...).
struct startup_view
{
    uint32_t version{0};
    std::array<kv, max_startup_params> params{};
    size_t count{0};
    std::string_view get(std::string_view key) const;
};
// `packet` is the whole packet with its length; false with `why` for a bad length, a missing nul, too many parameters.
bool read_startup(std::string_view packet, startup_view& out, std::string& why);

// A CancelRequest: the process id and the secret (4 bytes under 3.0, up to 256 under 3.2).
struct cancel_view
{
    uint32_t pid{0};
    std::string_view secret;
};
bool read_cancel(std::string_view packet, cancel_view& out);

// A message's head: its type and the length its four bytes say, which counts themselves but not the type.
struct head
{
    char type{0};
    uint32_t len{0};
    size_t total() const { return size_t(len) + 1; }
};
inline constexpr size_t head_size = 5;
// Nothing until five bytes are there; a length below 4 is answered as a head the caller refuses (len < 4).
std::optional<head> peek(std::string_view in);

// Views of the messages the pooler reads; `body` is the message after its five head bytes.  Each checks lengths and
// nul terminators and says no instead of reading past the end.
struct parse_view
{
    std::string_view name, query;
    uint16_t param_count{0};
    std::string_view param_types;   // param_count big-endian OIDs
};
bool read_parse(std::string_view body, parse_view& out);

struct bind_view
{
    std::string_view portal, statement;
    size_t rest_at{0};   // the offset in body where the parameter formats begin, kept as they came
};
bool read_bind(std::string_view body, bind_view& out);

// Describe and Close: 'S' for a statement or 'P' for a portal, and its name.
struct target_view
{
    char kind{0};
    std::string_view name;
};
bool read_describe(std::string_view body, target_view& out);
bool read_close(std::string_view body, target_view& out);
bool read_execute(std::string_view body, std::string_view& portal, uint32_t& max_rows);
// A simple Query's text, without its nul.
bool read_query(std::string_view body, std::string_view& text);

bool read_ready(std::string_view body, char& status);   // 'I', 'T' or 'E'

// ErrorResponse and NoticeResponse fields; absent ones are empty.
struct error_view
{
    std::string_view severity, severity_v, sqlstate, message, detail, hint, position, where;
};
bool read_error(std::string_view body, error_view& out);
bool read_param_status(std::string_view body, std::string_view& name, std::string_view& value);
bool read_backend_key(std::string_view body, uint32_t& pid, std::string_view& secret);
// CommandComplete's tag ("SELECT 5", "INSERT 0 1", "UPDATE 3"), and the row count it names, 0 when it names none.
bool read_command_complete(std::string_view body, std::string_view& tag, uint64_t& rows);
bool read_notification(std::string_view body, uint32_t& pid, std::string_view& channel, std::string_view& payload);
// An Authentication request's code (0 ok, 3 cleartext, 5 md5 with its salt, 10 SASL with its mechanisms, 11, 12)
// and what follows it.
bool read_auth(std::string_view body, uint32_t& code, std::string_view& data);

// Builders: each appends one whole message to `out`, head included, and returns the bytes it appended.  The arena
// forms are for the data path, where the bytes go into an iovec and live until the write is done.
std::string_view build_parse(arena& a, std::string_view name, std::string_view query, std::string_view param_types,
                             uint16_t param_count);
// A Bind's head with another statement name: type, length, portal and statement; the caller sends body[rest_at...]
// after it unchanged, so `rest_len` is that rest's length.
std::string_view build_bind_head(arena& a, std::string_view portal, std::string_view statement, size_t rest_len);
std::string_view build_describe(arena& a, char kind, std::string_view name);
std::string_view build_close(arena& a, char kind, std::string_view name);
std::string_view build_query(arena& a, std::string_view text);
std::string_view build_sync(arena& a);

void build_error(std::string& out, std::string_view severity, std::string_view sqlstate, std::string_view message,
                 std::string_view detail = {});
void build_notice(std::string& out, std::string_view severity, std::string_view sqlstate, std::string_view message);
void build_ready(std::string& out, char status);
void build_param_status(std::string& out, std::string_view name, std::string_view value);
void build_backend_key(std::string& out, uint32_t pid, std::string_view secret);
void build_negotiate_version(std::string& out, uint32_t newest_version, std::string_view unknown_options_nul_list,
                             uint32_t unknown_count);
void build_auth_ok(std::string& out);
void build_auth_cleartext(std::string& out);
// AuthenticationSASL with its mechanisms ("SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"), then SASLContinue and SASLFinal.
void build_auth_sasl(std::string& out, std::string_view mech1, std::string_view mech2 = {});
void build_auth_sasl_continue(std::string& out, std::string_view data);
void build_auth_sasl_final(std::string& out, std::string_view data);
void build_command_complete(std::string& out, std::string_view tag);
void build_empty_query(std::string& out);
// RowDescription of text columns and DataRows for the pooler's own answers (the console, SHOW, LISTEN).
void build_row_desc_text(std::string& out, const std::string_view* names, size_t n);
void build_data_row(std::string& out, const std::string_view* values, const bool* nulls, size_t n);
// Frontend messages the pooler sends a server as its client.
void build_startup(std::string& out, uint32_t version, const kv* params, size_t n);
void build_password(std::string& out, std::string_view password);   // 'p' with a nul-terminated string
void build_sasl_initial(std::string& out, std::string_view mechanism, std::string_view data);
void build_sasl_response(std::string& out, std::string_view data);
void build_cancel(std::string& out, uint32_t pid, std::string_view secret);
void build_ssl_request(std::string& out);
// A Bind of `statement` to `portal` with every parameter and result in text, a parameter NULL where `nulls` says.
void build_bind_text(std::string& out, std::string_view portal, std::string_view statement,
                     const std::string_view* values, const bool* nulls, size_t n);
void build_execute(std::string& out, std::string_view portal, uint32_t max_rows);
void build_terminate(std::string& out);

// The SQLSTATE codes the pooler answers with (plan 6.6).
namespace sqlstate
{
inline constexpr std::string_view too_many_connections = "53300";
inline constexpr std::string_view admin_shutdown = "57P01";
inline constexpr std::string_view protocol_violation = "08P01";
inline constexpr std::string_view connection_failure = "08006";
inline constexpr std::string_view invalid_password = "28P01";
inline constexpr std::string_view invalid_authorization = "28000";
inline constexpr std::string_view invalid_catalog = "3D000";
inline constexpr std::string_view query_canceled = "57014";
inline constexpr std::string_view feature_not_supported = "0A000";
inline constexpr std::string_view insufficient_privilege = "42501";
inline constexpr std::string_view cannot_connect_now = "57P03";
}   // namespace sqlstate

}   // namespace socketley::sql::pg
