#pragma once
// pgoutput, Postgres' logical replication output (protocol versions 1 to 4), read from the body of an XLogData: every
// message as views into that body, and the relations it announces kept by id so a row can be named and typed.
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace socketley::sql::pg
{

enum class logical : char
{
    begin = 'B', commit = 'C', origin = 'O', relation = 'R', type = 'Y', insert = 'I', update = 'U', remove = 'D',
    truncate = 'T', message = 'M', stream_start = 'S', stream_stop = 'E', stream_commit = 'c', stream_abort = 'A',
    begin_prepare = 'b', prepare = 'P', commit_prepared = 'K', rollback_prepared = 'r', stream_prepare = 'p',
};

// A column's value in a row: NULL, an unchanged TOASTed value the server did not send, or its bytes in text or binary.
struct tuple_value
{
    enum class kind : char { null = 'n', unchanged = 'u', text = 't', binary = 'b' };
    kind k{kind::null};
    std::string_view bytes;
};
inline constexpr size_t max_columns = 1664;   // Postgres' MaxTupleAttributeNumber

struct tuple_view
{
    std::vector<tuple_value> values;
};

struct relation_column
{
    bool key{false};
    std::string name;
    uint32_t type_oid{0};
    int32_t typmod{-1};
};
struct relation_info
{
    uint32_t id{0};
    std::string schema, table;
    char replica_identity{'d'};   // d default (primary key), n nothing, f full, i an index
    std::vector<relation_column> columns;
};

// One message, the fields its letter has; `xid` is set only inside a streamed transaction and in the stream messages.
struct logical_msg
{
    logical type{logical::begin};
    uint32_t xid{0};
    uint64_t lsn{0}, end_lsn{0};       // Begin: final LSN; Commit: commit and end LSN; Message: its LSN
    int64_t ts{0};                     // microseconds since 2000-01-01, as Postgres counts
    uint8_t flags{0};
    uint32_t rel{0};                   // Insert, Update, Delete: the relation
    char old_kind{0};                  // Update, Delete: 'K' the key, 'O' the whole old row, 0 none
    tuple_view old_row, new_row;
    std::vector<uint32_t> rels;        // Truncate
    std::string_view prefix, content, origin, gid, type_schema, type_name;
    uint32_t sub_xid{0};               // Stream Abort
    bool first_segment{false};         // Stream Start
};

// The decoder of one replication connection: `streaming` once the slot was started with streaming on, since then the
// row messages of a streamed transaction carry its xid.  Relation messages update the table of relations, bounded.
class logical_decoder
{
public:
    explicit logical_decoder(int proto_version = 4, size_t max_relations = 10000)
        : m_proto(proto_version), m_max_relations(max_relations)
    {
    }

    // False with `why` for a message cut short, a letter it does not know, or a relation past the bound.
    bool read(std::string_view body, logical_msg& out, std::string& why);
    const relation_info* relation(uint32_t id) const;
    size_t relations() const { return m_rels.size(); }

private:
    int m_proto;
    size_t m_max_relations;
    bool m_in_stream{false};
    std::unordered_map<uint32_t, relation_info> m_rels;
};

// The walsender's side: pgoutput messages appended to `out` as Postgres' pgoutput writes them; with `stream_xid` the
// row and catalog messages of a streamed transaction's block carry that xid.  The decoder above reads them back.
struct logical_writer
{
    explicit logical_writer(std::string& o, uint32_t xid = 0) : out(o), stream_xid(xid) {}
    std::string& out;
    uint32_t stream_xid{0};
    void stream_start(uint32_t xid, bool first);
    void stream_stop();
    void stream_commit(uint32_t xid, uint64_t lsn, uint64_t end_lsn, int64_t ts);
    void begin(uint64_t final_lsn, int64_t ts, uint32_t xid);
    void commit(uint64_t lsn, uint64_t end_lsn, int64_t ts);
    void relation(const relation_info& r);
    void type(uint32_t oid, std::string_view schema, std::string_view name);
    void insert(uint32_t rel, std::span<const tuple_value> row);
    // `old_kind` 'K' (the key's columns, the others null), 'O' (the whole old row), or 0 for none.
    void update(uint32_t rel, char old_kind, std::span<const tuple_value> old_row, std::span<const tuple_value> row);
    void remove(uint32_t rel, char old_kind, std::span<const tuple_value> old_row);
    void truncate(std::span<const uint32_t> rels, bool cascade, bool restart_identity);
    void message(bool transactional, uint64_t lsn, std::string_view prefix, std::string_view content);

private:
    void head(char letter);
    void tuple(std::span<const tuple_value> row);
};

}   // namespace socketley::sql::pg
