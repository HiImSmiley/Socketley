#pragma once
// MySQL's and MariaDB's client/server protocol as both sides speak it: packets of a 3-byte length and a sequence
// number, the v10 greeting and the client's answer, OK/ERR/EOF with the server's session tracking, commands, result
// sets in text and binary form, and the compressed framing. Readers take one whole payload and say no instead of
// throwing; builders append to a string the caller keeps and reuses.
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace socketley::sql::my
{

// Capability bits; the MariaDB ones are the upper 32 bits its greeting and answer carry in their filler.
namespace cap
{
inline constexpr uint64_t long_password = 1;   // MariaDB: CLIENT_MYSQL, cleared by MariaDB 10.2+ servers
inline constexpr uint64_t found_rows = 1u << 1;
inline constexpr uint64_t long_flag = 1u << 2;
inline constexpr uint64_t connect_with_db = 1u << 3;
inline constexpr uint64_t no_schema = 1u << 4;
inline constexpr uint64_t compress = 1u << 5;
inline constexpr uint64_t odbc = 1u << 6;
inline constexpr uint64_t local_files = 1u << 7;
inline constexpr uint64_t ignore_space = 1u << 8;
inline constexpr uint64_t protocol_41 = 1u << 9;
inline constexpr uint64_t interactive = 1u << 10;
inline constexpr uint64_t ssl = 1u << 11;
inline constexpr uint64_t ignore_sigpipe = 1u << 12;
inline constexpr uint64_t transactions = 1u << 13;
inline constexpr uint64_t reserved = 1u << 14;
inline constexpr uint64_t secure_connection = 1u << 15;
inline constexpr uint64_t multi_statements = 1u << 16;
inline constexpr uint64_t multi_results = 1u << 17;
inline constexpr uint64_t ps_multi_results = 1u << 18;
inline constexpr uint64_t plugin_auth = 1u << 19;
inline constexpr uint64_t connect_attrs = 1u << 20;
inline constexpr uint64_t plugin_auth_lenenc = 1u << 21;
inline constexpr uint64_t can_handle_expired = 1u << 22;
inline constexpr uint64_t session_track = 1u << 23;
inline constexpr uint64_t deprecate_eof = 1u << 24;
inline constexpr uint64_t optional_metadata = 1u << 25;
inline constexpr uint64_t zstd = 1u << 26;
inline constexpr uint64_t query_attributes = 1u << 27;
inline constexpr uint64_t multi_factor = 1u << 28;
inline constexpr uint64_t capability_extension = 1u << 29;
inline constexpr uint64_t ssl_verify_server_cert = 1u << 30;
inline constexpr uint64_t remember_options = 1u << 31;
inline constexpr uint64_t mariadb_progress = 1ull << 32;
inline constexpr uint64_t mariadb_com_multi = 1ull << 33;
inline constexpr uint64_t mariadb_stmt_bulk = 1ull << 34;
inline constexpr uint64_t mariadb_extended_type_info = 1ull << 35;
inline constexpr uint64_t mariadb_cache_metadata = 1ull << 36;
inline constexpr uint64_t mariadb_bulk_unit_results = 1ull << 37;
}   // namespace cap

// Status bits of OK and EOF.
namespace status
{
inline constexpr uint16_t in_trans = 1;
inline constexpr uint16_t autocommit = 1u << 1;
inline constexpr uint16_t more_results = 1u << 3;
inline constexpr uint16_t no_good_index_used = 1u << 4;
inline constexpr uint16_t no_index_used = 1u << 5;
inline constexpr uint16_t cursor_exists = 1u << 6;
inline constexpr uint16_t last_row_sent = 1u << 7;
inline constexpr uint16_t db_dropped = 1u << 8;
inline constexpr uint16_t no_backslash_escapes = 1u << 9;
inline constexpr uint16_t metadata_changed = 1u << 10;
inline constexpr uint16_t query_was_slow = 1u << 11;
inline constexpr uint16_t ps_out_params = 1u << 12;
inline constexpr uint16_t in_trans_readonly = 1u << 13;
inline constexpr uint16_t session_state_changed = 1u << 14;
}   // namespace status

enum class command : uint8_t
{
    sleep = 0x00, quit = 0x01, init_db = 0x02, query = 0x03, field_list = 0x04, create_db = 0x05, drop_db = 0x06,
    refresh = 0x07, shutdown = 0x08, statistics = 0x09, process_info = 0x0a, connect = 0x0b, process_kill = 0x0c,
    debug = 0x0d, ping = 0x0e, time = 0x0f, delayed_insert = 0x10, change_user = 0x11, binlog_dump = 0x12,
    table_dump = 0x13, connect_out = 0x14, register_slave = 0x15, stmt_prepare = 0x16, stmt_execute = 0x17,
    stmt_send_long_data = 0x18, stmt_close = 0x19, stmt_reset = 0x1a, set_option = 0x1b, stmt_fetch = 0x1c,
    daemon = 0x1d, binlog_dump_gtid = 0x1e, reset_connection = 0x1f, clone = 0x20,
    stmt_bulk_execute = 0xfa,   // MariaDB
};

// Column types, as a column definition and a binary value name them.
enum class field_type : uint8_t
{
    decimal = 0, tiny = 1, short_ = 2, long_ = 3, float_ = 4, double_ = 5, null = 6, timestamp = 7, longlong = 8,
    int24 = 9, date = 10, time = 11, datetime = 12, year = 13, newdate = 14, varchar = 15, bit = 16,
    timestamp2 = 17, datetime2 = 18, time2 = 19, typed_array = 20, vector = 242, invalid = 243, bool_ = 244,
    json = 245, newdecimal = 246, enum_ = 247, set = 248, tiny_blob = 249, medium_blob = 250, long_blob = 251,
    blob = 252, var_string = 253, string = 254, geometry = 255,
};

// Types of the entries of a session-state block (SESSION_TRACK_*).
enum class track : uint8_t
{
    system_variables = 0, schema = 1, state_change = 2, gtids = 3, transaction_characteristics = 4,
    transaction_state = 5,
};

inline constexpr size_t header_bytes = 4;
// A payload of this length is continued by the next packet; one that is a multiple of it ends with an empty packet.
inline constexpr uint32_t max_payload = 0xffffff;

// ---- Framing ----

struct head
{
    uint32_t len = 0;
    uint8_t seq = 0;
};

// The head of the packet `in` begins with, false when fewer than four bytes are there.
bool peek(std::string_view in, head& out);

// How many bytes of `in` one logical packet takes, its continuations included, and its payload's whole length and
// first sequence number; 0 while it is not all there yet.
size_t whole_packet(std::string_view in, size_t& payload_len, uint8_t& seq);

// The payload of the logical packet `in` begins with (whole_packet said it is there), its pieces joined into
// `scratch` only when it is split; otherwise a view into `in`.
std::string_view payload_of(std::string_view in, std::string& scratch);

// `payload` appended as packets from sequence number `seq`, split where it has to be; returns the next number.
uint8_t append_packet(std::string& out, std::string_view payload, uint8_t seq);

// The head of a packet of `len` bytes, for a builder that wrote the payload after four bytes it left free.
void put_head(char* at, uint32_t len, uint8_t seq);

// ---- Length-encoded integers and strings ----

// The integer at `at`, moved past; false for 0xfb (NULL), 0xff, or bytes that run out.
bool read_lenenc(std::string_view in, size_t& at, uint64_t& v);
// A string whose length comes first, at most `cap` bytes long.
bool read_lenenc_str(std::string_view in, size_t& at, std::string_view& out, size_t cap = SIZE_MAX);
// A string ended by a NUL, at most `cap` bytes long; the NUL is passed over.
bool read_nul_str(std::string_view in, size_t& at, std::string_view& out, size_t cap = SIZE_MAX);
size_t lenenc_size(uint64_t v);
void append_lenenc(std::string& out, uint64_t v);
void append_lenenc_str(std::string& out, std::string_view s);

// ---- Connection phase ----

// The server's greeting, protocol 10.
struct handshake
{
    std::string_view server_version;
    uint32_t connection_id = 0;
    // The nonce, part one (8 bytes) and part two joined; 20 bytes from every server that speaks PLUGIN_AUTH.
    std::array<char, 32> nonce_bytes{};
    uint8_t nonce_len = 0;
    uint64_t caps = 0;
    uint8_t charset = 0;
    uint16_t status = 0;
    std::string_view plugin;

    std::string_view nonce() const { return {nonce_bytes.data(), nonce_len}; }
    // A MariaDB server of 10.2 or later clears CLIENT_MYSQL and carries its own bits in the filler.
    bool mariadb() const { return !(caps & cap::long_password); }
};

bool read_handshake(std::string_view payload, handshake& out, std::string& why);
// The greeting with `h`'s fields; a nonce of 20 bytes is written as 8 and 12 with the NUL clients expect after them.
void build_handshake(std::string& payload, const handshake& h);

// The client's answer to the greeting, or the SSL request that comes before it under TLS.
struct handshake_response
{
    uint64_t caps = 0;
    uint32_t max_packet = 0;
    uint8_t charset = 0;
    bool ssl_request = false;   // the 32 bytes alone: TLS begins next
    std::string_view user;
    std::string_view auth;
    std::string_view database;
    std::string_view plugin;
    std::string_view attrs;   // the key/value pairs as they are, read with next_attr
    uint8_t zstd_level = 0;
};

// The answer, with `server_caps` the bits the greeting offered (a MariaDB server's extension bits are read only then).
bool read_handshake_response(std::string_view payload, uint64_t server_caps, handshake_response& out, std::string& why);
void build_handshake_response(std::string& payload, const handshake_response& r);
// The 32 bytes a client sends for TLS before its answer.
void build_ssl_request(std::string& payload, uint64_t caps, uint32_t max_packet, uint8_t charset);
// The next key and value of a connection-attribute block, false at its end or where it is malformed.
bool next_attr(std::string_view& attrs, std::string_view& key, std::string_view& value);

// The server's AuthSwitchRequest (0xfe): another plugin, with its own data.
struct auth_switch
{
    std::string_view plugin;
    std::string_view data;
};

bool read_auth_switch(std::string_view payload, auth_switch& out);
void build_auth_switch(std::string& payload, std::string_view plugin, std::string_view data);
// AuthMoreData (0x01): what a plugin sends between the client's answer and OK.
bool read_auth_more(std::string_view payload, std::string_view& data);
void build_auth_more(std::string& payload, std::string_view data);

// ---- OK, ERR, EOF ----

struct ok_packet
{
    uint64_t affected_rows = 0;
    uint64_t last_insert_id = 0;
    uint16_t status = 0;
    uint16_t warnings = 0;
    std::string_view info;
    std::string_view session_state;   // the entries, read with next_track
};

struct err_packet
{
    uint16_t code = 0;
    std::string_view sqlstate;   // five characters, or empty where the server sent none
    std::string_view message;
};

// An OK packet, its header 0x00, or 0xfe where it ends rows under DEPRECATE_EOF.
bool read_ok(std::string_view payload, uint64_t caps, ok_packet& out);
bool read_err(std::string_view payload, uint64_t caps, err_packet& out);
bool read_eof(std::string_view payload, uint16_t& warnings, uint16_t& status);
// Whether a packet in a result set's row phase ends it (EOF, or OK under DEPRECATE_EOF) rather than being a row.
bool ends_rows(std::string_view payload, uint64_t caps);
bool is_ok(std::string_view payload);
bool is_err(std::string_view payload);

// `header` 0x00 for an OK, 0xfe for the one that ends rows under DEPRECATE_EOF.
void build_ok(std::string& payload, uint64_t caps, const ok_packet& ok, uint8_t header = 0x00);
void build_err(std::string& payload, uint64_t caps, uint16_t code, std::string_view sqlstate, std::string_view message);
void build_eof(std::string& payload, uint64_t caps, uint16_t warnings, uint16_t status);

// The next entry of a session-state block, false at its end or where it is malformed.
bool next_track(std::string_view& state, track& type, std::string_view& data);
// SESSION_TRACK_SYSTEM_VARIABLES: one name and its new value.
bool read_track_variable(std::string_view data, std::string_view& name, std::string_view& value);
// SESSION_TRACK_SCHEMA, _STATE_CHANGE, _TRANSACTION_CHARACTERISTICS, _TRANSACTION_STATE: one string.
bool read_track_string(std::string_view data, std::string_view& value);
// SESSION_TRACK_GTIDS: the encoding byte (0 for a text list) and the GTID set.
bool read_track_gtids(std::string_view data, std::string_view& gtids);
void append_track(std::string& state, track type, std::string_view data);

// ---- Commands ----

// COM_QUERY: the statement and, under QUERY_ATTRIBUTES, the attributes before it as they are.
struct query_view
{
    std::string_view text;
    uint64_t attr_count = 0;
    std::string_view attrs;
};

bool read_query(std::string_view payload, uint64_t caps, query_view& out);

// The statement id of COM_STMT_EXECUTE, _CLOSE, _RESET, _SEND_LONG_DATA and _FETCH, the four bytes after the command.
bool stmt_id_of(std::string_view payload, uint32_t& id);
// Rewritten where it stands, for a pooler that numbers statements across its server connections.
void set_stmt_id(char* payload, uint32_t id);

struct prepare_ok
{
    uint32_t stmt_id = 0;
    uint16_t columns = 0;
    uint16_t params = 0;
    uint16_t warnings = 0;
    bool metadata_follows = true;
};

bool read_prepare_ok(std::string_view payload, uint64_t caps, prepare_ok& out);
void build_prepare_ok(std::string& payload, uint64_t caps, const prepare_ok& p);

// COM_STMT_EXECUTE: its head, NULL bitmap and parameter types checked, its values left as they are, since a value
// sent before with COM_STMT_SEND_LONG_DATA has none.
struct execute_view
{
    uint32_t stmt_id = 0;
    uint8_t flags = 0;
    uint32_t iterations = 0;
    uint64_t param_count = 0;
    bool types_bound = false;   // types sent with this execution, rather than kept from an earlier one
    bool named = false;         // each type followed by a name (QUERY_ATTRIBUTES)
    std::string_view null_bitmap;
    std::string_view types;     // as sent, read with next_param_type; or the earlier ones the caller gave
    std::string_view values;
};

inline constexpr uint8_t execute_parameter_count_available = 0x08;

// `params` is what the prepare said; `earlier_types` the types of the last execution that bound them, with the
// same `named` (the caller keeps a copy).
bool read_stmt_execute(std::string_view payload, uint64_t caps, uint16_t params, std::string_view earlier_types,
                       execute_view& out, std::string& why);
// The next parameter's type (its low byte the field_type, bit 15 unsigned) and name, false at the end.
bool next_param_type(std::string_view& types, bool named, uint16_t& type, std::string_view& name);
// Whether parameter `i` is NULL by the bitmap.
inline bool param_is_null(std::string_view null_bitmap, uint64_t i)
{
    return i / 8 < null_bitmap.size() && (static_cast<uint8_t>(null_bitmap[i / 8]) >> (i % 8) & 1);
}

// ---- Result sets ----

struct column_def
{
    std::string_view catalog = "def";
    std::string_view schema;
    std::string_view table;
    std::string_view org_table;
    std::string_view name;
    std::string_view org_name;
    std::string_view extended;   // MariaDB's extended type info
    uint16_t charset = 0;
    uint32_t length = 0;
    field_type type = field_type::var_string;
    uint16_t flags = 0;
    uint8_t decimals = 0;
};

// The column count that opens a result set; `metadata_follows` false where the client asked to be spared it.
bool read_column_count(std::string_view payload, uint64_t caps, uint64_t& columns, bool& metadata_follows);
void build_column_count(std::string& payload, uint64_t caps, uint64_t columns);
bool read_column_def(std::string_view payload, uint64_t caps, column_def& out);
void build_column_def(std::string& payload, uint64_t caps, const column_def& c);

struct value_view
{
    std::string_view bytes;
    bool null = false;
};

// A text row: every column a length-encoded string or 0xfb for NULL, exactly `out.size()` of them.
bool read_text_row(std::string_view payload, std::span<value_view> out);
void build_text_row(std::string& payload, std::span<const value_view> values);

// How many bytes a binary value of `type` takes at the start of `in`, or -1 when they are not there.
int64_t binary_value_size(field_type type, std::string_view in);
// A binary row: 0x00, a NULL bitmap offset by two bits, the values; `types` one per column.
bool read_binary_row(std::string_view payload, std::span<const field_type> types, std::span<value_view> out);

// ---- Compression ----

inline constexpr size_t compressed_header_bytes = 7;

struct compressed_head
{
    uint32_t len = 0;       // of the compressed payload
    uint8_t seq = 0;
    uint32_t raw_len = 0;   // 0 where the payload is not compressed
};

bool peek_compressed(std::string_view in, compressed_head& out);
// The payload of a compressed packet opened onto `out`, at most `limit` bytes; false where it is not zlib or its
// length is not what the head said.
bool open_compressed(const compressed_head& h, std::string_view payload, std::string& out, size_t limit);
// `packets` (whole ordinary packets) as compressed packets from `seq`, left as they are where shorter than 50 bytes
// (MIN_COMPRESS_LENGTH) or where compressing makes them no smaller; returns the next sequence number.
uint8_t append_compressed(std::string& out, std::string_view packets, uint8_t seq);

}   // namespace socketley::sql::my
