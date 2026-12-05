#pragma once
// --schema: the indexes a file declares, one a line `<index> <access> [key=value ...]`, '#' starting a comment.  The
// access is one of db's words (private, owner, shared, public, catalog); the keys set the index's primary key, its
// settings and its bounds.  A reread is reconciled: an index a new line names is made, a changed line's settings are
// applied as a task, and a line taken out deletes nothing.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::search
{

enum class index_access : uint8_t
{
    private_,   // keys alone, and idp tokens held to the index's tenantFilter
    owner,      // as private, until documents carry their owner's token (_acl)
    shared,     // every account of --idp searches it whole
    public_,    // anyone searches it, with no key
    catalog,    // as public
};

struct schema_line
{
    std::string uid;
    index_access access{index_access::private_};
    std::string pk;
    // The settings the line sets, as a settings object's JSON; "{}" when it sets none.
    std::string settings{"{}"};
    // The partitions an index the line makes is kept in over the shards; 0 for one a shard.
    uint32_t partitions{0};
    uint64_t max_docs{0};
    uint64_t max_bytes{0};
    // source=db://<runtime>/<collection>: the db and collection the index follows, its documents the collection's;
    // source=stream://<runtime>/<topic>, with source_stream set: the stream and topic, a document a record.
    // source=idp://<runtime>/users: the idp's accounts, followed as a db collection named users;
    // source=storage://<runtime>/<bucket>: a bucket's names, each shard's followed as a collection named the bucket;
    // source=mail://<runtime>: the users' messages, each shard's followed as a collection named messages;
    // source=sql://<runtime>/<database>/<schema.table>: a sql table's rows, the database as the collection, the table
    // in source_table, a document a row keyed by its primary key.
    std::string source_runtime, source_collection, source_table;
    bool source_stream{false};
    // source=storage:// and source=mail://: each shard of the runtime followed on its own, as each keeps its own.
    bool source_sharded{false};
    // A sharded source's kind, "storage" or "mail", whose rights the asker's tokens are asked for; "sql" for a table.
    std::string source_kind;
    // The line as written, which tells a changed line from one read again unchanged.
    std::string text;
};
using schema_lines = std::vector<schema_line>;

// The lines of `text`; false with `why` naming the first line that is not one, or an index named twice.
bool parse_schema(std::string_view text, schema_lines& out, std::string& why);

// Whether anyone, with no key, may search an index of `access`.
inline bool open_to_anyone(index_access a) { return a == index_access::public_ || a == index_access::catalog; }

}   // namespace socketley::search
