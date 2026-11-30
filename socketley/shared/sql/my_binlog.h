#pragma once
// MySQL's and MariaDB's binary log as a replica reads it: the events' header and checksum, the format description,
// rotations, GTIDs of both families, transactions' ends, TABLE_MAP with the full row metadata, and the rows of
// WRITE/UPDATE/DELETE_ROWS (v1 and v2) decoded column by column into JSON values; plus the requests that start a
// stream. Readers take one event and say no instead of throwing.
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "my_wire.h"

namespace socketley::sql::my::binlog
{

enum class event : uint8_t
{
    unknown = 0, start_v3 = 1, query = 2, stop = 3, rotate = 4, intvar = 5, rand = 13, user_var = 14,
    format_description = 15, xid = 16, table_map = 19, write_rows_v1 = 23, update_rows_v1 = 24,
    delete_rows_v1 = 25, incident = 26, heartbeat = 27, rows_query = 29, write_rows = 30, update_rows = 31,
    delete_rows = 32, gtid = 33, anonymous_gtid = 34, previous_gtids = 35, transaction_context = 36,
    view_change = 37, xa_prepare = 38, partial_update_rows = 39, transaction_payload = 40, heartbeat_v2 = 41,
    // MariaDB's
    annotate_rows = 160, binlog_checkpoint = 161, mariadb_gtid = 162, mariadb_gtid_list = 163,
    start_encryption = 164,
};

inline constexpr size_t header_bytes = 19;

struct header
{
    uint32_t timestamp{0};
    event type{event::unknown};
    uint32_t server_id{0};
    uint32_t size{0};       // the whole event's, header and checksum included
    uint32_t next_pos{0};   // where the next event begins in its file
    uint16_t flags{0};
};

// One event's header; false where fewer than 19 bytes are there or its size cannot be.
bool read_header(std::string_view ev, header& out);

// What the format description says for the events after it.
struct format
{
    uint16_t binlog_version{4};
    std::string server_version;
    uint8_t header_length{19};
    std::vector<uint8_t> post_header;   // by event type - 1
    bool crc32{false};                  // every event ends in a CRC-32 of the rest

    bool mariadb() const { return server_version.find("MariaDB") != std::string::npos; }
    uint8_t post_header_of(event e) const
    {
        const size_t i = static_cast<size_t>(e);
        return i >= 1 && i <= post_header.size() ? post_header[i - 1] : 0;
    }
};

bool read_format(std::string_view ev, format& out, std::string& why);

// The event without its header and checksum, the checksum checked where the format says there is one.
bool body_of(std::string_view ev, const format& f, std::string_view& body, std::string& why);

struct rotate
{
    uint64_t position{0};
    std::string_view file;
};
bool read_rotate(std::string_view body, rotate& out);

struct query
{
    uint32_t thread_id{0};
    uint16_t error_code{0};
    std::string_view schema;
    std::string_view text;
};
bool read_query(std::string_view body, const format& f, query& out);

bool read_xid(std::string_view body, uint64_t& xid);

// MySQL's GTID event: the source's uuid and the transaction's number.
bool read_gtid(std::string_view body, std::string& uuid, uint64_t& seq);
// MariaDB's: the domain and sequence number; the server is the header's.
struct mariadb_gtid_event
{
    uint64_t seq{0};
    uint32_t domain{0};
    uint8_t flags{0};
    bool standalone() const { return flags & 1; }
};
bool read_mariadb_gtid(std::string_view body, mariadb_gtid_event& out);
// MariaDB's ANNOTATE_ROWS and MySQL's ROWS_QUERY: the statement the rows after it came from.
bool read_annotate(std::string_view body, event e, std::string_view& text);

// A table as TABLE_MAP describes it, kept by the caller under its id until a TABLE_MAP gives that id again.
struct column
{
    field_type type{field_type::null};
    uint16_t meta{0};          // as the type reads it: a length, a precision and scale, an fsp, a pack length
    bool nullable{true};
    bool is_unsigned{false};
    bool key{false};
    std::string name;          // empty without binlog_row_metadata=FULL
    std::vector<std::string> enum_values;   // ENUM's and SET's strings, with full metadata
    uint16_t charset{0};       // 63 for binary
};

struct table
{
    uint64_t id{0};
    std::string schema, name;
    std::vector<column> columns;
};

bool read_table_map(std::string_view body, const format& f, table& out, std::string& why);

// The rows of a WRITE, UPDATE or DELETE event: each a before and/or an after image, a JSON value (or null) per
// column of the table, in its order; a column the event left out is a JSON null and marked absent.
struct row_image
{
    std::vector<std::string> values;   // JSON
    std::vector<bool> present;
};
struct rows
{
    uint64_t table_id{0};
    uint16_t flags{0};
    bool end_of_statement() const { return flags & 1; }
    std::vector<row_image> before, after;
};

// The table id of a rows event, read before its table is looked up.
bool rows_table_id(std::string_view body, event e, const format& f, uint64_t& id);
bool read_rows(std::string_view body, event e, const format& f, const table& t, rows& out, std::string& why);

bool is_rows(event e);

// One column's value as the row format stores it, written as JSON; how many bytes it took, -1 where they are not
// there or are not what the type says.
int64_t value_json(const column& c, std::string_view in, std::string& out);

// MySQL's binary JSON (a JSON column's value in the binlog) written as JSON text.
bool binary_json(std::string_view in, std::string& out);

// ---- Starting a stream ----

// COM_BINLOG_DUMP_GTID (MySQL) from the GTIDs a replica holds, in MySQL's encoded form; `server_id` the replica's.
void build_dump_gtid(std::string& payload, uint32_t server_id, std::string_view gtid_set, bool non_block = false);
// COM_BINLOG_DUMP from a file and position (MariaDB takes its GTID start from @slave_connect_state instead).
void build_dump(std::string& payload, uint32_t server_id, std::string_view file, uint32_t position,
                bool non_block = false);
// The statements a MariaDB replica sends before COM_BINLOG_DUMP to start at a GTID position.
std::string mariadb_start(std::string_view gtid_pos);

// MySQL's binary encoding of a GTID set for COM_BINLOG_DUMP_GTID; false for text that is no set.
bool encode_gtid_set(std::string_view text, std::string& out);

}   // namespace socketley::sql::my::binlog
