#include "db_session.h"
#include "db_gist_tree.h"

#include <algorithm>
#include <thread>
#include <filesystem>
#include <sys/stat.h>
#include <cctype>
#include <chrono>
#include <climits>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <malloc.h>
#include <set>
#include <unistd.h>

#include "db_bind_internal.h"
#include "db_exec_internal.h"
#include "db_pl_ints.h"
#include "db_plpgsql.h"
#include "db_pgcatalog.h"
#include "db_ruleutils.h"
#include "db_stats.h"
#include "db_trigger.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/sql/pg_format.h"
#include "../../shared/sql/pg_repl.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::sql::db
{

namespace
{

// regclassout: the relation's or index's name, quoted as an identifier and qualified by its schema when the search
// path would not find it by the bare name (RelationIsVisible); the number for an OID that is neither.
std::string relation_name(const catalog_view& cat, oid id, std::string number, const std::vector<std::string>& path)
{
    std::string name;
    oid schema = 0;
    bool index = false;
    if (const relation_desc* rel = cat.relation(id))
        name = rel->name, schema = rel->schema;
    else if (const auto sys = system_relation(id))
        name = sys->name, schema = sys->schema;
    else
        for (const auto& r : cat.relations())
            for (const index_desc& x : r->indexes)
                if (x.id == id)
                    name = x.name, schema = r->schema, index = true;
    if (name.empty())
        return number;
    bool visible = schema == pg_catalog_namespace;
    if (!visible && !index)
    {
        const relation_desc* found = cat.resolve(name, path);
        visible = found && found->id == id;
    }
    else if (!visible)
        for (const std::string& p : path)
            if (const schema_desc* s = cat.schema(p))
            {
                // An index is found in the first schema of the path that holds a relation of its name.
                bool here = cat.relation(s->id, name) != nullptr;
                for (const auto& r : cat.relations())
                    for (const index_desc& x : r->indexes)
                        here = here || (r->schema == s->id && x.name == name);
                if (here)
                {
                    visible = s->id == schema;
                    break;
                }
            }
    const schema_desc* sc = visible ? nullptr : cat.schema(schema);
    return (sc ? quote_identifier(sc->name) + "." : std::string()) + quote_identifier(name);
}

// regclassout and regtypeout: a value of either as the client reads it, given its number as text.
std::string reg_name(type_oid t, std::string s, const catalog_view* cat, const std::vector<std::string>& path,
                     const reg_globals* g = nullptr)
{
    // An array of a reg type: each element by its out function, quoted as array_out quotes it.
    if ((t == 1008 || t == 2207 || t == 2210 || t == 2211 || t == 4090 || t == 4097 || t == 6491) && s.size() >= 2 &&
        s.front() == '{')
    {
        const type_info* ti = type_of(t);
        std::string out = "{";
        size_t at = 1;
        while (at < s.size() - 1)
        {
            size_t end = s.find(',', at);
            if (end == std::string::npos || end > s.size() - 1)
                end = s.size() - 1;
            std::string item = s.substr(at, end - at);
            if (item != "NULL")
            {
                item = reg_name(ti->element, std::move(item), cat, path, g);
                std::string lower = item;
                for (char& c : lower)
                    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                const bool quote = item.empty() || lower == "null" ||
                                   item.find_first_of("{},\"\\ \t\n") != std::string::npos;
                if (quote)
                {
                    std::string q = "\"";
                    for (const char c : item)
                    {
                        if (c == '"' || c == '\\')
                            q += '\\';
                        q += c;
                    }
                    item = q + "\"";
                }
            }
            out += (out.size() > 1 ? "," : "") + item;
            at = end + 1;
        }
        return out + "}";
    }
    const auto id = static_cast<oid>(std::strtoul(s.c_str(), nullptr, 10));
    // regclassout, regtypeout and regnamespaceout write InvalidOid as "-".
    if (id == 0 && s == "0" && (t == types::regclass || t == types::regtype || t == types::regnamespace))
        return "-";
    if (t == types::regclass && cat)
        return relation_name(*cat, id, std::move(s), path);
    // regprocout and regprocedureout: a function's name or signature, "-" for none.
    if (t == types::regproc || t == types::regprocedure)
    {
        if (id == 0)
            return "-";
        if (const function_desc* f = cat ? cat->function(id) : nullptr)
            return t == types::regproc ? quote_identifier(f->name) : function_signature(*cat, *f, path);
        std::string_view sig = io_proc_signature(id);
        if (sig.empty())
            if (const func_info* f = function_of(id))
            {
                if (t == types::regproc)
                    return std::string(f->name);
                // regprocedureout: each argument as format_type writes it, joined by a bare comma.
                std::string sig = std::string(f->name) + '(';
                for (size_t i = 0; i < f->args.size(); ++i)
                    sig += (i ? "," : "") + format_type(f->args[i], -1);
                return sig + ')';
            }
        return sig.empty() ? s : t == types::regproc ? std::string(sig.substr(0, sig.find('('))) : std::string(sig);
    }
    if (t == types::regnamespace && cat)
    {
        const schema_desc* sc = cat->schema(id);
        return sc ? quote_identifier(sc->name) : s;
    }
    if (t == types::regrole || t == types::regdatabase)
    {
        if (id == 0 && s == "0")
            return "-";
        const std::optional<std::string> n = cat && g ? reg_out(t, *cat, *g, id) : std::nullopt;
        return n ? *n : s;
    }
    if (t != types::regtype)
        return s;
    // regtypeout: format_type's name of a type there is, else the number.
    if (cat && (cat->enum_type(id) || cat->by_row_type(id) || cat->range_type(id)))
        return format_type(*cat, id, -1, path);
    return type_of(id) ? format_type(id, -1) : s;
}

// transaction_isolation's value for a transaction of `o`.
std::string level_name(const txn_options& o)
{
    if (!o.level_name.empty())
        return o.level_name;
    return o.level == isolation::serializable      ? "serializable"
           : o.level == isolation::repeatable_read ? "repeatable read"
                                                   : "read committed";
}

// The settings a session starts with, as Postgres 19 reports them; SHOW gives these, SET changes the writable ones.
const std::map<std::string, std::string, std::less<>>& default_gucs()
{
    static const std::map<std::string, std::string, std::less<>> d{
        {"application_name", ""},
        {"block_size", "8192"},
        // pgvector's, as its library defines them once loaded.
        {"hnsw.ef_search", "40"},
        // The planner's switches, as Postgres 18 has them; those this planner has a choice for steer it.
        {"enable_async_append", "on"}, {"enable_bitmapscan", "on"}, {"enable_distinct_reordering", "on"},
        {"enable_gathermerge", "on"}, {"enable_group_by_reordering", "on"}, {"enable_hashagg", "on"},
        {"enable_hashjoin", "on"}, {"enable_incremental_sort", "on"}, {"enable_indexonlyscan", "on"},
        {"enable_indexscan", "on"}, {"enable_material", "on"}, {"enable_memoize", "on"}, {"enable_mergejoin", "on"},
        {"enable_nestloop", "on"}, {"enable_parallel_append", "on"}, {"enable_parallel_hash", "on"},
        {"enable_partition_pruning", "on"}, {"enable_partitionwise_aggregate", "off"},
        {"enable_partitionwise_join", "off"}, {"enable_presorted_aggregate", "on"}, {"enable_self_join_elimination", "on"},
        {"enable_seqscan", "on"}, {"enable_sort", "on"}, {"enable_tidscan", "on"},
        {"hnsw.iterative_scan", "off"},
        {"hnsw.max_scan_tuples", "20000"},
        {"hnsw.scan_mem_multiplier", "1"},
        {"ivfflat.iterative_scan", "off"},
        {"ivfflat.max_probes", "32768"},
        {"ivfflat.probes", "1"},
        {"bytea_output", "hex"},
        // What replication clients ask before they stream (pg_recvlogical, a subscriber): a logical walsender's.
        {"data_directory_mode", "0700"},
        {"wal_level", "logical"},
        {"max_replication_slots", "10"},
        {"max_wal_senders", "10"},
        {"wal_segment_size", "16MB"},
        {"client_encoding", "UTF8"},
        {"datestyle", "ISO, MDY"},
        {"default_toast_compression", "lz4"},   // what rows past 2 KiB are packed with
        {"default_transaction_isolation", "read committed"},
        {"default_transaction_deferrable", "off"},
        {"default_transaction_read_only", "off"},
        {"extra_float_digits", "1"},
        {"idle_in_transaction_session_timeout", "0"},
        {"integer_datetimes", "on"},
        {"intervalstyle", "postgres"},
        {"is_superuser", "off"},
        {"jit", "off"},
        {"client_min_messages", "notice"},
        {"lock_timeout", "0"},
        {"row_security", "on"},
        {"max_function_args", "100"},
        {"max_identifier_length", "63"},
        {"max_index_keys", "32"},
        {"max_prepared_transactions", "0"},
        {"scram_iterations", "4096"},
        {"socketley.read", "follower"},
        {"search_path", "\"$user\", public"},
        {"server_encoding", "UTF8"},
        {"server_version", "19.0"},
        {"server_version_num", "190000"},
        {"standard_conforming_strings", "on"},
        {"effective_wal_level", "logical"},
        {"log_lock_waits", "on"},
        {"max_locks_per_transaction", "128"},
        {"md5_password_warnings", "on"},
        {"password_expiration_warning_threshold", "7d"},
        {"statement_timeout", "0"},
        {"temp_tablespaces", ""},
        {"timezone", "UTC"},
        {"transaction_deferrable", "off"},
        {"transaction_isolation", "read committed"},
        {"transaction_read_only", "off"},
        {"work_mem", "4MB"},
        {"hash_mem_multiplier", "2"},
        {"max_parallel_workers_per_gather", "2"},
        {"debug_parallel_query", "off"},
        {"socketley.debug_move", "none"},
        {"socketley.debug_part_commit", "none"},
    };
    return d;
}

// Settings SET may not change (they describe the server), and those whose value is checked.
bool read_only_guc(std::string_view n)
{
    return n == "server_version" || n == "server_version_num" || n == "server_encoding" || n == "integer_datetimes" ||
           n == "max_identifier_length" || n == "max_prepared_transactions" || n == "is_superuser" ||
           n == "max_index_keys" || n == "max_function_args" || n == "block_size" || n == "data_directory_mode" ||
           n == "wal_level" || n == "max_replication_slots" || n == "max_wal_senders" || n == "wal_segment_size" ||
           n == "effective_wal_level" || n == "max_locks_per_transaction" ||
           n == "password_expiration_warning_threshold";
}

constexpr std::string_view pg_setting_names[] = {
#include "db_settings_names.inc"
};

// Whether SET may name `n`: a setting of Postgres 19, one the session holds, or an extension's placeholder (a.b).
bool known_setting(std::string_view n, const std::map<std::string, std::string, std::less<>>& held)
{
    return n.find('.') != std::string_view::npos || held.contains(n) ||
           std::binary_search(std::begin(pg_setting_names), std::end(pg_setting_names), n);
}

std::string lower(std::string_view s)
{
    std::string out(s);
    for (char& c : out)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

// A Boolean setting's value as Postgres' parse_bool reads it (a prefix of true/yes, on, 1 ...), named on or off.
db_error bool_setting(std::string_view name, std::string& value, bool& on)
{
    const std::string v = lower(value);
    const auto starts = [&](std::string_view word, size_t least) {
        return v.size() >= least && v.size() <= word.size() && word.substr(0, v.size()) == v;
    };
    if (v == "1" || starts("true", 1) || starts("yes", 1) || starts("on", 2))
        on = true;
    else if (v == "0" || starts("false", 1) || starts("no", 1) || starts("off", 2))
        on = false;
    else
        return db_error{"22023", "parameter \"" + std::string(name) + "\" requires a Boolean value"};
    value = on ? "on" : "off";
    return {};
}

// Microseconds since 2000-01-01 UTC, Postgres' epoch for now().
int64_t pg_now_us()
{
    using namespace std::chrono;
    const int64_t us = duration_cast<microseconds>(system_clock::now().time_since_epoch()).count();
    return us - int64_t{946684800} * 1000000;
}

uint64_t mono_us()
{
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
}

uint64_t mono_ns()
{
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count());
}

// A time setting's milliseconds as Postgres' parse_int reads them ("5s", "200", "1.5min"), unrounded and unchecked.
bool duration_value(std::string_view v, double& out)
{
    // Bare milliseconds, the default "0" of every timeout, read without a copy or strtod.
    if (!v.empty() && v.size() <= 9 && std::all_of(v.begin(), v.end(), [](char c) { return c >= '0' && c <= '9'; }))
    {
        uint32_t n = 0;
        for (const char c : v)
            n = n * 10 + static_cast<uint32_t>(c - '0');
        out = n;
        return true;
    }
    std::string s = lower(v);
    while (!s.empty() && s.back() == ' ')
        s.pop_back();
    char* end = nullptr;
    const double n = std::strtod(s.c_str(), &end);
    if (end == s.c_str())
        return false;
    std::string unit(end);
    while (!unit.empty() && unit.front() == ' ')
        unit.erase(unit.begin());
    const double mul = unit.empty() || unit == "ms" ? 1 : unit == "s" ? 1000 : unit == "min" ? 60000 : unit == "h" ? 3600000
                       : unit == "d"                                ? 86400000
                       : unit == "us"                               ? 0.001
                                                                    : -1;
    if (mul < 0)
        return false;
    out = n * mul;
    return true;
}

// The whole milliseconds a stored time setting holds; false for text that is none.
bool duration_ms(std::string_view v, uint64_t& out)
{
    double ms = 0;
    if (!duration_value(v, ms) || ms < 0)
        return false;
    out = static_cast<uint64_t>(std::rint(ms));
    return true;
}

// An integer setting rounded to its unit and refused where Postgres refuses it: past int, or below `least`.
db_error integer_setting(const std::string& name, const std::string& value, double v, int64_t least, const char* unit,
                         int64_t& out)
{
    if (!(v <= INT_MAX && v >= INT_MIN))
    {
        db_error e{"22023", "invalid value for parameter \"" + name + "\": \"" + value + "\""};
        e.hint = "Value exceeds integer range.";
        return e;
    }
    out = std::llrint(v);
    if (out < least)
        return db_error{"22023", std::to_string(out) + " " + unit + " is outside the valid range for parameter \"" + name +
                                     "\" (" + std::to_string(least) + " " + unit + " .. " + std::to_string(INT_MAX) + " " +
                                     unit + ")"};
    return {};
}

// An integer setting as SHOW writes it: in the largest of `units` (largest first, the last of size 1) dividing it.
std::string unit_text(int64_t n, std::initializer_list<std::pair<int64_t, const char*>> units)
{
    if (n == 0)
        return "0";
    for (const auto& [size, name] : units)
        if (n % size == 0)
            return std::to_string(n / size) + name;
    return std::to_string(n);
}

// A memory setting's bytes ("4MB", "64kB", "1GB", or kB alone as Postgres reads a bare number), unchecked.
bool size_value(std::string_view v, double& out)
{
    std::string s = lower(v);
    char* end = nullptr;
    const double n = std::strtod(s.c_str(), &end);
    if (end == s.c_str())
        return false;
    std::string unit(end);
    while (!unit.empty() && unit.front() == ' ')
        unit.erase(unit.begin());
    const double mul = unit.empty() || unit == "kb" ? 1024.0 : unit == "mb" ? 1048576.0 : unit == "gb" ? 1073741824.0
                       : unit == "b"                ? 1.0
                       : unit == "tb"               ? 1099511627776.0
                                                    : -1;
    if (mul < 0)
        return false;
    out = n * mul;
    return true;
}

// The bytes a stored memory setting holds; false for text that is none.
bool size_setting(std::string_view v, uint64_t& out)
{
    double b = 0;
    if (!size_value(v, b) || !(b >= 0 && b < 9e18))
        return false;
    out = static_cast<uint64_t>(b);
    return true;
}

std::vector<std::string> split_path(std::string_view v)
{
    std::vector<std::string> out;
    std::string cur;
    bool quoted = false;
    for (const char c : v)
    {
        if (c == '"')
            quoted = !quoted;
        else if (c == ',' && !quoted)
        {
            out.push_back(cur);
            cur.clear();
        }
        else if (c != ' ' || quoted)
            cur += c;
    }
    if (!cur.empty())
        out.push_back(cur);
    return out;
}

void put_be32(std::string& out, uint32_t v)
{
    for (int s = 24; s >= 0; s -= 8)
        out += static_cast<char>((v >> s) & 0xff);
}

// record_send, and array_send of records: the binary forms pg_format cannot make from a record's text, which names
// no field types.  A field pg_format does not know (an enum) goes as its text, as its own send does.
bool record_binary(type_ref t, const datum& d, const zone* tz, std::string& out)
{
    const type_info* ti = type_of(t.oid);
    if (!ti)
        return false;
    arena a;
    const auto field = [&](type_ref ft, const datum& v, std::string& to) {
        if (record_binary(ft, v, tz, to))
            return;
        std::string s;
        to_text(ft, v, s, tz);
        if (!pg::text_to_binary(ft.oid, s, to))
            to = std::move(s);
    };
    if (ti->cat == category::array)
    {
        array_value v;
        if (!is_row_type(ti->element) || !array_read(d.s, a, v))
            return false;
        put_be32(out, static_cast<uint32_t>(v.dims.size()));
        put_be32(out, std::any_of(v.nulls.begin(), v.nulls.end(), [](bool n) { return n; }) ? 1 : 0);
        put_be32(out, ti->element);
        for (size_t k = 0; k < v.dims.size(); ++k)
        {
            put_be32(out, static_cast<uint32_t>(v.dims[k]));
            put_be32(out, static_cast<uint32_t>(k < v.lbounds.size() ? v.lbounds[k] : 1));
        }
        for (size_t k = 0; k < v.items.size(); ++k)
        {
            if (v.nulls[k])
            {
                put_be32(out, 0xffffffffu);
                continue;
            }
            std::string e;
            field({ti->element, -1}, v.items[k], e);
            put_be32(out, static_cast<uint32_t>(e.size()));
            out += e;
        }
        return true;
    }
    record_value r;
    if (!is_row_type(t.oid) || !record_read(d.s, a, r))
        return false;
    put_be32(out, static_cast<uint32_t>(r.values.size()));
    for (size_t i = 0; i < r.values.size(); ++i)
    {
        put_be32(out, r.types[i].oid);
        if (r.nulls[i])
        {
            put_be32(out, 0xffffffffu);
            continue;
        }
        std::string e;
        field(r.types[i], r.values[i], e);
        put_be32(out, static_cast<uint32_t>(e.size()));
        out += e;
    }
    return true;
}

// The rows of a plan as the protocol sends them: each value in its text form, a record's in its binary form too.
struct row_out final : sink
{
    pg::result_sink* to{nullptr};
    const zone* tz{nullptr};
    const catalog_view* cat{nullptr};    // regclass values are sent as their relation's name
    std::vector<std::string> path;       // the search path that name is visible by
    reg_globals globals;                 // regrole's and regdatabase's names, held by the two below
    std::shared_ptr<const catalog_view> global;
    std::shared_ptr<const std::vector<account_role>> accounts;
    uint32_t limit{0};                 // an Execute's row limit, 0 for all
    uint64_t sent{0};
    // A value's text and, for a record, its binary form.
    using value_out = std::pair<std::optional<std::string>, std::string>;
    std::vector<std::vector<value_out>> held;   // rows past the limit, for the next Execute
    std::function<void()> resume;      // the parked run, when the limit stopped it
    std::function<void()> parked;      // told when the limit stopped it
    std::vector<type_ref> types;
    // COPY TO: the rows as its lines, in CopyData.
    const copy_options* copy{nullptr};
    std::vector<bool> force_quote;
    std::vector<std::string> names;   // FORMAT json's keys
    bool json_after_first{false};     // FORCE_ARRAY: a row after the first starts with its comma
    std::string* encoded{nullptr};       // a fragment's: the rows as put_rows writes them

    std::vector<bool> records;   // the columns whose values are records or arrays of them
    void columns(const std::vector<std::string>&, const std::vector<type_ref>& t) override
    {
        types = t;
        records.assign(t.size(), false);
        for (size_t c = 0; c < t.size(); ++c)
        {
            const type_info* ti = type_of(t[c].oid);
            records[c] = is_row_type(t[c].oid) || (ti && ti->cat == category::array && is_row_type(ti->element));
        }
    }
    void emit(const std::vector<value_out>& r)
    {
        std::vector<pg::text_value> v(r.size());
        for (size_t i = 0; i < r.size(); ++i)
            if (r[i].first)
                v[i] = {false, *r[i].first, r[i].second};
        to->row(v);
        ++sent;
    }
    bool full() const { return limit && sent >= limit; }
    bool rows(const batch& b) override
    {
        if (encoded)
        {
            put_rows(b, *encoded);
            sent += b.rows;
            return true;
        }
        if (copy)
        {
            std::vector<type_ref> ts;
            for (const column& c : b.cols)
                ts.push_back(c.type);
            std::vector<datum> vals(b.cols.size());
            auto ns = std::make_unique<bool[]>(b.cols.size());
            auto fq = std::make_unique<bool[]>(b.cols.size());
            for (size_t c = 0; c < b.cols.size(); ++c)
                fq[c] = copy->force_quote_all || (c < force_quote.size() && force_quote[c]);
            std::string line;
            const bool json = copy->fmt == copy_options::format::json;
            const std::function<bool(type_oid, const datum&, std::string&)> reg_names =
                [this](type_oid t, const datum& d, std::string& o) {
                    std::string id;
                    to_text(type_ref{t, -1}, d, id);
                    o = reg_name(t, std::move(id), cat, path, &globals);
                    return true;
                };
            for (uint16_t r = 0; r < b.rows; ++r)
            {
                for (size_t c = 0; c < b.cols.size(); ++c)
                {
                    vals[c] = b.cols[c].values[r];
                    ns[c] = b.cols[c].null(r);
                }
                line.clear();
                if (json)
                {
                    if (copy->force_array)
                        line += std::exchange(json_after_first, true) ? ',' : ' ';
                    copy_row_json(std::span<const std::string>(names).first(std::min(names.size(), b.cols.size())),
                                  ts, vals, std::span<const bool>(ns.get(), b.cols.size()), tz, &reg_names, line);
                }
                else
                    copy_row_text(ts, vals, std::span<const bool>(ns.get(), b.cols.size()), *copy,
                                  std::span<const bool>(fq.get(), b.cols.size()), tz, line, &reg_names);
                to->copy_data(line);
                ++sent;
            }
            return true;
        }
        for (uint16_t r = 0; r < b.rows; ++r)
        {
            std::vector<value_out> row(b.cols.size());
            for (size_t c = 0; c < b.cols.size(); ++c)
                if (!b.cols[c].null(r))
                {
                    std::string s;
                    to_text(b.cols[c].type, b.cols[c].values[r], s, tz);
                    s = reg_name(b.cols[c].type.oid, std::move(s), cat, path, &globals);
                    row[c].first = std::move(s);
                    if (c < records.size() && records[c])
                        record_binary(b.cols[c].type, b.cols[c].values[r], tz, row[c].second);
                }
            if (full())
                held.push_back(std::move(row));
            else
                emit(row);
        }
        return !full();
    }
    void when_writable(std::function<void()> f) override
    {
        resume = std::move(f);
        if (parked)
            parked();
    }
    // A new limit: the held rows first, then the run again when there is room.
    bool more(uint32_t new_limit)
    {
        limit = new_limit;
        sent = 0;
        size_t i = 0;
        for (; i < held.size() && !full(); ++i)
            emit(held[i]);
        held.erase(held.begin(), held.begin() + static_cast<ptrdiff_t>(i));
        return !full();
    }
};

// What DDL needs of the transaction: its trees, and the catalog's OIDs.
struct txn_env final : ddl_env
{
    txn& t;
    catalog& c;
    uint32_t slots{1}, home{0};
    txn_env(txn& tt, catalog& cc) : t(tt), c(cc) {}
    tree_id create_tree() override { return t.create_tree(); }
    oid new_oid() override { return c.new_oid(); }
    bool pending_events(tree_id table) const override { return t.pending_on(table); }
    uint32_t part_slots() const override { return slots; }
    uint32_t home_slot() const override { return home; }
};

// The trees a plan reads and changes, with the table lock each takes (AccessShare, RowExclusive).
// The tree an INSERT, UPDATE, DELETE or COPY FROM changes, 0 for a plan that changes none.
void tables_of(const node& n, std::map<tree_id, table_mode>& out)
{
    const auto at_least = [&](tree_id t, table_mode m) {
        auto [it, fresh] = out.emplace(t, m);
        if (!fresh && it->second < m)
            it->second = m;
    };
    switch (n.kind)
    {
    case node_kind::scan: at_least(static_cast<const scan_node&>(n).tree, table_mode::access_share); break;
    case node_kind::index_scan: at_least(static_cast<const index_scan_node&>(n).table, table_mode::access_share); break;
    case node_kind::gin_scan: at_least(static_cast<const gin_scan_node&>(n).table, table_mode::access_share); break;
    case node_kind::vector_scan: at_least(static_cast<const vector_scan_node&>(n).table, table_mode::access_share); break;
    case node_kind::insert:
    case node_kind::update:
    case node_kind::delete_:
        if (static_cast<const modify_node&>(n).table.tree)
            at_least(static_cast<const modify_node&>(n).table.tree, table_mode::row_exclusive);
        for (const auto& l : static_cast<const modify_node&>(n).leaves)
            at_least(l->table.tree, table_mode::row_exclusive);
        if (const auto& mv = static_cast<const modify_node&>(n).move)
            for (const auto& l : mv->leaves)
                at_least(l->table.tree, table_mode::row_exclusive);
        break;
    case node_kind::lock_rows:
        for (const auto& t : static_cast<const lock_rows_node&>(n).targets)
            at_least(t.tree, table_mode::row_share);
        break;
    default: break;
    }
    for (const auto& c : n.children)
        tables_of(*c, out);
}

// Whether rows of `b` read as a RowDescription of `a` announced them: the same columns of the same types.
bool same_columns(const std::vector<pg::column>& a, const std::vector<pg::column>& b)
{
    return std::ranges::equal(a, b, [](const pg::column& x, const pg::column& y) {
        return x.type_oid == y.type_oid && x.type_mod == y.type_mod;
    });
}

std::string tag_of(const plan& p, uint64_t n)
{
    if (p.tag == "INSERT")
        return "INSERT 0 " + std::to_string(n);
    return p.tag + " " + std::to_string(n);
}

// check_datestyle: an output style and a field order, each named at most once, the rest as they were; the setting is
// shown back as Postgres writes it ("Postgres, MDY").
db_error datestyle_of(const std::string& value, zone& z, std::string& canonical)
{
    std::optional<date_style> style;
    std::optional<date_order> order;
    bool conflict = false;
    std::string word;
    const auto take = [&](const std::string& w) -> bool {
        const std::string t = lower(w);
        const auto set_style = [&](date_style s) {
            conflict = conflict || (style && *style != s);
            style = s;
        };
        const auto set_order = [&](date_order o) {
            conflict = conflict || (order && *order != o);
            order = o;
        };
        if (t == "iso")
            set_style(date_style::iso);
        else if (t == "sql")
            set_style(date_style::sql);
        else if (t.rfind("postgres", 0) == 0)
            set_style(date_style::postgres);
        else if (t == "german")
        {
            set_style(date_style::german);
            if (!order)
                order = date_order::dmy;
        }
        else if (t == "ymd")
            set_order(date_order::ymd);
        else if (t == "dmy" || t.rfind("euro", 0) == 0)
            set_order(date_order::dmy);
        else if (t == "mdy" || t == "us" || t.rfind("noneuro", 0) == 0)
            set_order(date_order::mdy);
        else if (t == "default")
        {
            set_style(date_style::iso);
            set_order(date_order::mdy);
        }
        else
            return false;
        return true;
    };
    for (size_t i = 0; i <= value.size(); ++i)
    {
        if (i == value.size() || value[i] == ',' || std::isspace(static_cast<unsigned char>(value[i])))
        {
            if (!word.empty() && !take(word))
                return db_error{"22023", "invalid value for parameter \"DateStyle\": \"" + value + "\"",
                                "Unrecognized key word: \"" + word + "\"."};
            word.clear();
        }
        else
            word += value[i];
    }
    if (conflict)
        return db_error{"22023", "invalid value for parameter \"DateStyle\": \"" + value + "\"",
                        "Conflicting \"DateStyle\" specifications."};
    if (style)
        z.dates = *style;
    if (order)
        z.order = *order;
    static const char* const styles[] = {"ISO", "SQL", "Postgres", "German"};
    static const char* const orders[] = {"MDY", "DMY", "YMD"};
    canonical = std::string(styles[static_cast<int>(z.dates)]) + ", " + orders[static_cast<int>(z.order)];
    return {};
}

// A load's write set goes back to the system once freed, committed or not, or the heap stays at its peak and the
// memory pressure gate refuses new connections (W3's prepare left 16 GB behind, W9's refused COPY 7 GB).
void give_back(db_engine& e, uint64_t written)
{
    if (written >= (16u << 20))
        e.later([] { malloc_trim(0); });
}

}   // namespace

// A statement made ready to run: its text, its tree, the query bound and the plan made, for the catalog it was made
// against.
struct db_session::prepared
{
    std::string sql;
    std::vector<ast::statement_ptr> ast;
    std::vector<type_oid> client_types;
    std::unique_ptr<query> q;
    std::shared_ptr<plan> p;
    std::shared_ptr<const catalog_view> made_at;   // held, so a later view never reuses its address
    pg::statement_shape shape;
    bool runs_plan{false};             // SELECT, INSERT, UPDATE, DELETE, VALUES; the rest runs as a command
    std::unique_ptr<point_read> point; // the plan as a point read, when it is one
    std::unique_ptr<point_write> point_change;   // or as a point UPDATE, FOR UPDATE or INSERT
    const plan* point_of{nullptr};     // the plan `point` and `point_change` were taken from
    bool analyze{false};               // EXPLAIN ANALYZE's run: the nodes count their rows and time
    plan_error fold_error;             // a constant of the query that does not compute, Bind's error
    const ast::statement* borrowed{nullptr};   // a simple query's tree, the query's own, while its statement runs
    std::shared_ptr<prepared> was;   // the statement this one was planned again from, whose tree it borrows
    // A PL/pgSQL expression's one value over the frame, when the plan is nothing more (pl_simple_of).
    const program* simple{nullptr};
    bool simple_checked{false};
    const ast::statement* tree() const { return ast.empty() ? borrowed : ast[0].get(); }
};

struct db_session::portal_state
{
    std::shared_ptr<prepared> st;
    arena args;
    std::vector<std::pair<datum, bool>> params;
    std::unique_ptr<work> running;     // a run an Execute's row limit stopped
    bool done{false};
};

// A simple query's key with its values lifted out: noted at its first sighting, made with parameters at its second,
// and from then on either the plan its statements run by or refused for good.
struct db_session::lifted_plan
{
    std::shared_ptr<prepared> generic;
    bool refused{false};
};

struct db_session::work
{
    // COPY FROM's data that came before the run was made (its table lock waited), handed over once it is.
    std::string copy_pending;
    bool copy_ended{false};
    std::optional<std::string> copy_failed;
    copy_options copy_opts;
    arena eval;
    arena args;
    std::shared_ptr<prepared> p;
    std::shared_ptr<plan> keep;
    pg::result_sink* announce{nullptr};   // where the columns go once the tables are locked and the plan is final
    row_out out;
    std::unique_ptr<statement_run> run;
    std::function<void(db_error, std::string)> done;
};

// A fragment's statement as it ends: the rows it gave or its error, handed on once.
struct db_session::fragment_run final : pg::result_sink
{
    exec_options::fragment_range f;
    std::string rows;
    db_error err;
    std::function<void(db_error, std::string)> done;
    void columns(std::span<const pg::column>) override {}
    void row(std::span<const pg::text_value>) override {}
    void complete(std::string_view) override {}
    void suspended() override {}
    void empty() override {}
    void notice(const pg::sql_error&) override {}
    void error(const pg::sql_error& e) override
    {
        if (err.sqlstate.empty())
            err = db_error{e.sqlstate, e.message};
    }
    void copy_in(uint16_t, bool) override {}
    void copy_out(uint16_t, bool) override {}
    void copy_data(std::string_view) override {}
    void finished() override
    {
        if (done)
            std::exchange(done, nullptr)(std::move(err), std::move(rows));
    }
};

void db_session::split_far(const work& w, const std::vector<std::pair<datum, bool>>& params, exec_options& o)
{
    // A statement of its own text that has written nothing yet: another shard's run of a range reads what this one does.
    const std::string& text = w.p->sql;
    if (!m_cluster || m_mysql || text.empty() || w.p->analyze || !m_txn || m_txn->bytes() || m_trigger_depth)
        return;
    // A plan the split leaves whole (a point read, a write) gathers no text, parameters or settings for the shards.
    if (!w.keep || !plan_splits(*w.keep, false, far_split_rows))
        return;
    const uint32_t shards = m_cluster->split_shards(m_database);
    const uint32_t ways = std::min<uint32_t>(
        shards, static_cast<uint32_t>(std::strtoul(setting("max_parallel_workers_per_gather").c_str(), nullptr, 10)));
    if (!ways)
        return;
    o.split = ways + 1;
    o.split_rows = far_split_rows;
    struct far
    {
        std::shared_ptr<fragment_ask> ask;
        bool none{false};
        uint32_t next{0};
        std::vector<uint64_t> open;
        std::vector<std::pair<datum, bool>> params;   // alive while the statement runs, which is when ranges are sent
    };
    auto f = std::make_shared<far>();
    f->params = params;
    o.remote = std::make_shared<exec_options::remote_ranges>();
    std::weak_ptr<bool> alive = m_alive;
    // The statement as the other shards take it is gathered at its first range sent: most splits cut nothing.
    o.remote->run = [this, alive, f, ways, p = w.p, keep = w.keep](uint32_t top, uint64_t print, std::string lo,
                                                                    std::string hi,
                                                                    std::function<void(bool, std::string)> done) {
        if (alive.expired() || !m_txn || f->none)
            return done(false, {});
        if (!f->ask)
        {
            auto base = std::make_shared<fragment_ask>();
            if (!m_txn->shared_state(base->at, base->version, base->gen))
            {
                f->none = true;
                return done(false, "the asking shard's snapshot is not one the others read");
            }
            base->database = m_database;
            base->user = m_user;
            base->superuser = m_superuser;
            if (m_groups)
                base->groups = *m_groups;
            base->sql = p->sql;
            const auto& defaults = default_gucs();
            for (const auto& [k, v] : m_gucs)
                if (k.rfind("transaction_", 0) != 0 && k != "is_superuser" && k != "session_authorization")
                    if (const auto it = defaults.find(k); it == defaults.end() || it->second != v)
                        base->gucs.emplace_back(k, v);
            const std::vector<type_ref>& types = keep->params;
            for (size_t i = 0; i < f->params.size(); ++i)
            {
                base->param_types.push_back(i < types.size() ? types[i].oid : 0);
                if (f->params[i].second || i >= types.size())
                {
                    base->params.emplace_back();
                    continue;
                }
                std::string s;
                to_text(types[i], f->params[i].first, s, &m_zone);
                base->params.emplace_back(std::move(s));
            }
            f->ask = std::move(base);
        }
        fragment_ask a = *f->ask;
        a.top = top;
        a.print = print;
        a.lo = std::move(lo);
        a.hi = std::move(hi);
        if (const uint64_t id = m_cluster->split_range(a, f->next++ % ways, std::move(done)))
            f->open.push_back(id);
    };
    o.remote->cancel = [this, alive, f] {
        if (alive.expired())
            return;
        for (const uint64_t id : std::exchange(f->open, {}))
            m_cluster->split_cancel(id);
    };
}

void db_session::fragment(const fragment_ask& a, std::function<void(db_error, std::string)> done)
{
    set_groups(a.groups);
    for (const auto& [k, v] : a.gucs)
        if (!set_guc(k, v).sqlstate.empty())
        {
        }
    m_fragment = std::make_unique<fragment_run>();
    m_fragment->f = exec_options::fragment_range{a.top, a.print, a.lo, a.hi};
    m_fragment->done = std::move(done);
    const auto fail = [this](db_error e) {
        m_fragment->error(to_pg(e));
        m_fragment->finished();
    };
    // A mirror's catalog read up to the owner's, as a regular session's statement does before it binds.
    m_engine.mirror_refresh();
    if (m_engine.mirror_stale())
        return fail(db_error{std::string(needs_owner_state), "the shard's catalog is still being read"});
    m_next_txn.level = isolation::repeatable_read;
    m_next_txn.read_only = true;
    if (db_error e = ensure_txn(); !e.sqlstate.empty())
        return fail(std::move(e));
    if (!m_txn->snapshot_at(a.at, a.version, a.gen))
        return fail(db_error{"XX000", "the asking shard's snapshot is not read here"});
    pg::statement_shape shape;
    pg::sql_error err;
    std::vector<pg::text_value> params(a.params.size());
    for (size_t i = 0; i < params.size(); ++i)
        if (a.params[i])
            params[i] = {false, *a.params[i]};
    if (!prepare_statement("", a.sql, a.param_types, shape, err) || !bind_portal("", "", params, err))
        return fail(db_error{err.sqlstate, err.message});
    execute("", 0, *m_fragment);
}

db_session::db_session(db_engine& e, std::string user, std::string database, bool superuser)
    : m_engine(e), m_user(std::move(user)), m_database(std::move(database)), m_superuser(superuser)
{
    m_id = e.new_session();
    m_gucs = default_gucs();
    m_gucs["is_superuser"] = superuser ? "on" : "off";
    m_gucs["role"] = "none";
    m_gucs["session_authorization"] = m_user;
    m_gucs["max_prepared_transactions"] = std::to_string(m_engine.options().max_prepared);
    zone_of("UTC", m_zone);
    m_reset = m_gucs;
}

db_session::~db_session()
{
    *m_alive = false;
    m_engine.drop_connection(m_id);
    if (m_hub)
        m_engine.notifications().detach(m_hub);
    m_work.reset();
    drop_portals();
    if (m_txn && !m_txn->finished())
    {
        const uint64_t written = m_txn->peak_bytes();
        m_txn->rollback();
        give_back(m_engine, written);
    }
    // Its participant sessions end with it, their open transactions rolled back.
    if (m_part_key && m_cluster)
        m_cluster->part_end(m_part_key);
    labels_settle(0);
    // The session's advisory locks go with it, as a backend's do at its exit.
    if (m_engine.locks_if())
        m_engine.locks().release_session(m_id);
    // The temporary schema goes with the session, on a later turn and by a session of the engine's own.
    if (const auto v = m_engine.ready() ? m_engine.catalog_now() : nullptr; v && !m_temp_name.empty() && v->schema(m_temp_name))
    {
        db_engine& e = m_engine;
        e.later([&e, name = m_temp_name] { drop_temp_schemas(e, {name}); });
    }
}

namespace
{

// A session of the engine's own that runs one statement and then goes.
struct engine_statement final : pg::result_sink
{
    db_engine& e;
    db_session s;
    std::function<void()> on_done;
    explicit engine_statement(db_engine& en) : e(en), s(en, "postgres", "", true) {}
    void columns(std::span<const pg::column>) override {}
    void row(std::span<const pg::text_value>) override {}
    void complete(std::string_view) override {}
    void suspended() override {}
    void empty() override {}
    void notice(const pg::sql_error&) override {}
    void error(const pg::sql_error& x) override
    {
        LOG_WARN(("sql: the database's own statement failed: " + x.message).c_str());
    }
    void copy_in(uint16_t, bool) override {}
    void copy_out(uint16_t, bool) override {}
    void copy_data(std::string_view) override {}
    void finished() override
    {
        if (on_done)
            on_done();
        db_engine& en = e;
        const void* self = this;
        en.later([&en, self] { en.let_go(self); });
    }
};

}   // namespace

void drop_temp_schemas(db_engine& e, std::vector<std::string> names)
{
    if (names.empty() || !e.ready())
        return;
    std::string sql = "DROP SCHEMA IF EXISTS ";
    for (size_t i = 0; i < names.size(); ++i)
    {
        sql += i ? ", \"" : "\"";
        for (const char c : names[i])
            sql += c == '"' ? std::string("\"\"") : std::string(1, c);
        sql += "\"";
    }
    sql += " CASCADE";
    auto st = std::make_shared<engine_statement>(e);
    e.hold(st);
    st->s.run(sql, *st);
}

void run_due_analyses(db_engine& e, std::chrono::steady_clock::time_point now)
{
    if (!e.ready())
        return;
    const auto v = e.catalog_now();
    for (const oid id : e.due_analyses(now))
    {
        const relation_desc* r = v ? v->relation(id) : nullptr;
        const schema_desc* s = r ? v->schema(r->schema) : nullptr;
        if (!r || !s)
        {
            e.analysis_done(id);
            continue;
        }
        auto st = std::make_shared<engine_statement>(e);
        st->on_done = [&e, id] { e.analysis_done(id); };
        st->s.act_as_autovacuum();
        e.hold(st);
        st->s.run("ANALYZE " + quote_identifier(s->name) + "." + quote_identifier(r->name), *st);
    }
}

void own_row_types(db_engine& e, oid db)
{
    const auto v = e.catalog_now();
    std::vector<catalog_change> ch;
    if (v)
        catalog::own_row_types(*v, db, ch);
    if (ch.empty())
        return;
    const std::string dir = e.options().dir;
    e.write_catalog(std::move(ch), [dir](db_error err) {
        if (!err.sqlstate.empty())
            LOG_WARN(("sql: the row types of the database at " + dir + " stay shared with other databases: " +
                      err.message).c_str());
    });
}

void drop_leftover_temp_schemas(db_engine& e)
{
    std::vector<std::string> names;
    if (const auto v = e.catalog_now())
        for (const schema_desc& s : v->schemas())
            if (s.name.starts_with("pg_temp_"))
                names.push_back(s.name);
    drop_temp_schemas(e, std::move(names));
}

namespace
{

// A binding's or a plan's failure as the statement's, its hint and position kept for the client.
db_error owner_needed(std::string what) { return db_error{std::string(needs_owner_state), std::move(what)}; }

// What another shard's session runs itself: reads, the transaction's frame and the session's own settings.  The rest
// changes the database or keeps state no published page holds (a savepoint, LISTEN, a SQL PREPARE), and goes to the
// owner; writes inside a read (a row lock, nextval) are caught where they happen.
bool runs_on_mirror(const ast::statement& s)
{
    using K = ast::stmt_kind;
    switch (s.kind)
    {
    case K::select:
    {
        // A SELECT whose WITH holds a change writes.
        const auto& w = static_cast<const ast::select_statement&>(s).select->with;
        return !w || std::all_of(w->ctes.begin(), w->ctes.end(), [](const ast::cte& c) { return c.query->kind == K::select; });
    }
    case K::set:
    case K::reset:
    case K::show:
    case K::explain:
    case K::discard:
    case K::deallocate:
    case K::execute:
    case K::set_constraints:
    case K::wait:
        return true;
    case K::copy: return !static_cast<const ast::copy_statement&>(s).from;
    case K::transaction:
    {
        using T = ast::transaction_statement::type;
        const auto t = static_cast<const ast::transaction_statement&>(s).t;
        return t == T::begin || t == T::start || t == T::commit || t == T::rollback;
    }
    default: return false;
    }
}

db_error failed(const bind_error& be)
{
    db_error e{be.sqlstate, be.message, be.detail};
    e.hint = be.hint;
    e.position = be.position;
    return e;
}

db_error failed(const plan_error& pe)
{
    db_error e{pe.sqlstate, pe.message, pe.detail};
    e.hint = pe.hint;
    e.context = pe.context;
    e.position = pe.position;
    e.internal_query = pe.internal_query;
    return e;
}

}   // namespace

pg::sql_error db_session::to_pg(const db_error& e)
{
    pg::sql_error out;
    out.sqlstate = e.sqlstate.empty() ? "XX000" : e.sqlstate;
    out.message = e.message;
    out.detail = e.detail;
    out.hint = e.hint;
    out.position = e.position;
    out.context = e.context;
    out.internal_query = e.internal_query;
    out.warning = e.warning;
    out.column = e.column;
    out.row = e.row;
    return out;
}

void db_session::notice(const db_error& n)
{
    say(to_pg(n));
}

void db_session::say(const pg::sql_error& n)
{
    // client_min_messages: warning keeps a notice back, error a warning too, as Postgres does for the client.
    const std::string level = lower(setting("client_min_messages"));
    if (!m_out || level == "error" || (level == "warning" && !n.warning))
        return;
    m_out->notice(n);
}

pg::sql_error db_session::to_pg(const bind_error& e)
{
    pg::sql_error out;
    out.sqlstate = e.sqlstate.empty() ? "XX000" : e.sqlstate;
    out.message = e.message;
    out.detail = e.detail;
    out.hint = e.hint;
    out.position = e.position;
    return out;
}

std::vector<std::string> db_session::replay_state(char tx_at_start) const
{
    const auto lit = [](std::string_view v) {
        std::string o(1, '\'');
        for (const char c : v)
        {
            o += c;
            if (c == '\'')
                o += c;
        }
        return o + '\'';
    };
    const auto set = [&](const std::string& k, const std::string& v, bool local) {
        return "SELECT pg_catalog.set_config(" + lit(k) + ", " + lit(v) + (local ? ", true)" : ", false)");
    };
    // The block's own settings come with its BEGIN.
    const auto kept = [](const std::string& k) {
        return !read_only_guc(k) && k != "transaction_isolation" && k != "transaction_read_only" &&
               k != "transaction_deferrable";
    };
    std::vector<std::string> out;
    const bool block = tx_at_start == 'T' && m_explicit && m_txn;
    const auto& base = block && m_gucs_at_begin ? *m_gucs_at_begin : m_gucs;
    for (const auto& [k, v] : base)
        if (kept(k))
            if (const auto r = m_reset.find(k); r == m_reset.end() || r->second != v)
                out.push_back(set(k, v, false));
    if (!block)
        return out;
    out.push_back(std::string("BEGIN ISOLATION LEVEL ") +
                  (m_txn->level() == isolation::read_committed    ? "READ COMMITTED"
                   : m_txn->level() == isolation::serializable ? "SERIALIZABLE"
                                                               : "REPEATABLE READ") +
                  (m_txn->read_only() ? " READ ONLY" : " READ WRITE"));
    for (const auto& [k, v] : m_gucs)
        if (kept(k))
            if (const auto b = base.find(k); b == base.end() || b->second != v)
                out.push_back(set(k, v, false));
    // The block's savepoints, so a later ROLLBACK TO finds them on the owner.
    for (const savepoint_mark& m : m_savepoints)
        out.push_back("SAVEPOINT " + quote_identifier(m.name));
    return out;
}

void db_session::write_moved(socketley::bytes::writer& w) const
{
    const auto map = [&w](const std::map<std::string, std::string, std::less<>>& m) {
        w.u32(static_cast<uint32_t>(m.size()));
        for (const auto& [k, v] : m)
        {
            w.bytes(k);
            w.bytes(v);
        }
    };
    map(m_gucs);
    const bool block = m_explicit && m_txn && !m_failed;
    w.flag(block);
    if (!block)
        return;
    w.u8(static_cast<uint8_t>(m_txn->level()));
    w.flag(m_txn->read_only());
    w.flag(m_txn->deferrable());
    map(m_gucs_at_begin ? *m_gucs_at_begin : m_gucs);
    map(m_local_saved);
    w.u32(static_cast<uint32_t>(m_savepoints.size()));
    for (const savepoint_mark& m : m_savepoints)
        w.bytes(m.name);
}

bool db_session::read_moved(socketley::bytes::reader& r)
{
    const auto map = [&r](std::map<std::string, std::string, std::less<>>& m) {
        uint32_t n = 0;
        if (!r.u32(n) || n > 65536)
            return false;
        for (uint32_t i = 0; i < n; ++i)
        {
            std::string k, v;
            if (!r.bytes(k, 4096) || !r.bytes(v, 1u << 20))
                return false;
            m.insert_or_assign(std::move(k), std::move(v));
        }
        return true;
    };
    std::map<std::string, std::string, std::less<>> now, base, local;
    bool block = false;
    if (!map(now) || !r.flag(block))
        return false;
    if (!block)
    {
        restore_gucs(now);
        return true;
    }
    uint8_t level = 0;
    txn_options o = m_default_txn;
    if (!r.u8(level) || level > static_cast<uint8_t>(isolation::serializable) || !r.flag(o.read_only) ||
        !r.flag(o.deferrable) || !map(base) || !map(local) || m_txn)
        return false;
    o.level = static_cast<isolation>(level);
    o.level_name.clear();
    // The block begins under the settings it found, so a ROLLBACK goes back to them, and then takes those set in it.
    restore_gucs(base);
    m_next_txn = o;
    m_explicit = true;
    if (!ensure_txn().sqlstate.empty())
        return false;
    adopt_now();
    restore_gucs(now);
    m_local_saved = std::move(local);
    uint32_t n = 0;
    if (!r.u32(n) || n > 65536)
        return false;
    for (uint32_t i = 0; i < n; ++i)
    {
        std::string name;
        if (!r.bytes(name, 4096) || !savepoint(std::move(name)).sqlstate.empty())
            return false;
    }
    return true;
}

void db_session::adopt_now()
{
    if (!m_adopt || !m_txn)
        return;
    const adopted a = *std::exchange(m_adopt, std::nullopt);
    if (m_txn->level() == isolation::repeatable_read && !m_txn->snapshot_at(a.at, a.version, a.gen))
        m_txn->end_with(db_error{"40001", "could not serialize access: the snapshot this transaction read on another "
                                          "shard is gone from the owning shard"});
}

db_error db_session::failed_block() const
{
    // A block whose carried snapshot was gone answers its 40001 to every statement, not only to the replay's first.
    if (m_txn && m_txn->ended_by())
        return *m_txn->ended_by();
    return db_error{"25P02", "current transaction is aborted, commands ignored until end of transaction block"};
}

bool db_session::held_state(root& r, uint64_t& version, uint64_t& gen, isolation& level) const
{
    if (!m_explicit || !m_txn || m_txn->level() == isolation::read_committed || m_txn->aborted())
        return false;
    level = m_txn->level();
    return m_txn->shared_state(r, version, gen);
}

char db_session::tx_status() const
{
    if (!m_explicit)
        return 'I';
    return m_failed ? 'E' : 'T';
}

backend_activity db_session::activity() const
{
    backend_activity a;
    a.query = m_query;
    a.query_start = m_query_start;
    a.state_change = m_query_start;
    a.xact_start = m_txn ? m_xact_start : 0;
    a.application_name = setting("application_name");
    return a;
}

bool utf8_encoding(std::string_view name)
{
    std::string n;
    for (const char c : name)
        if (std::isalnum(static_cast<unsigned char>(c)))
            n += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return n == "utf8" || n == "unicode";
}

std::string db_session::setting(std::string_view name) const
{
    const auto it = m_gucs.find(lower(name));
    return it == m_gucs.end() ? std::string() : it->second;
}

const std::string& db_session::guc(std::string_view key) const
{
    static const std::string none;
    const auto it = m_gucs.find(key);
    return it == m_gucs.end() ? none : it->second;
}

bool db_session::take_report_pending()
{
    const bool standby_now = standby();
    const bool pending = std::exchange(m_report_dirty, false) || standby_now != m_reported_standby;
    m_reported_standby = standby_now;
    return pending;
}

void db_session::reported(std::vector<std::pair<std::string_view, std::string_view>>& out) const
{
    // Postgres 18's GUC_REPORT settings, as named to the client and by their key here.
    static const std::pair<std::string_view, std::string> names[] = {
        {"client_encoding", "client_encoding"}, {"DateStyle", "datestyle"}, {"IntervalStyle", "intervalstyle"},
        {"TimeZone", "timezone"}, {"application_name", "application_name"},
        {"standard_conforming_strings", "standard_conforming_strings"},
        {"default_transaction_read_only", "default_transaction_read_only"}, {"is_superuser", "is_superuser"},
        {"scram_iterations", "scram_iterations"}, {"search_path", "search_path"}};
    for (const auto& [shown, key] : names)
    {
        const auto it = m_gucs.find(key);
        out.emplace_back(shown, it == m_gucs.end() ? std::string_view() : std::string_view(it->second));
    }
    out.emplace_back("in_hot_standby", standby() ? "on" : "off");
}

// ── what functions ask of the session ───────────────────────────────────────

bool db_session::sequence_right(const catalog_view& cat, const relation_desc& r, uint32_t any_of, db_error& err) const
{
    // An identity column's sequence is the table's own: its INSERT right covers it, as in Postgres.
    if (any_of != acl::update && r.sequence && r.sequence->owned_by_relation)
        if (const relation_desc* t = cat.relation(r.sequence->owned_by_relation))
            if (r.sequence->owned_by_column > 0 &&
                static_cast<size_t>(r.sequence->owned_by_column) <= t->columns.size() &&
                t->columns[static_cast<size_t>(r.sequence->owned_by_column - 1)].ident != column_desc::identity::none)
                return true;
    const principal p = who(cat);
    if (p.superuser || (rights_of(cat, r.id, acl::object::sequence, r.owner, p) & any_of))
        return true;
    err = db_error{"42501", "permission denied for sequence " + r.name};
    return false;
}

// A read-only transaction may move only a temporary sequence, as Postgres' PreventCommandIfReadOnly in nextval_internal.
bool db_session::sequence_writable(const relation_desc& r, const char* what, db_error& err) const
{
    if (r.temporary || !(m_txn ? m_txn->read_only() : m_next_txn.read_only))
        return true;
    err = db_error{"25006", std::string("cannot execute ") + what + " in a read-only transaction"};
    return false;
}

session_host::answer db_session::nextval(uint32_t seq, int64_t& out, db_error& err, std::function<void()> ready)
{
    if (m_engine.mirror())
    {
        err = owner_needed("nextval");
        return answer::error;
    }
    auto cat = catalog_for_statement();
    const relation_desc* r = cat->relation(seq);
    if (!r || r->k != relation_desc::kind::sequence || !r->sequence)
    {
        err = db_error{"42809", r ? "\"" + r->name + "\" is not a sequence" : "the sequence does not exist"};
        return answer::error;
    }
    if (!sequence_right(*cat, *r, acl::usage | acl::update, err) || !sequence_writable(*r, "nextval()", err))
        return answer::error;
    // A sequence this transaction made counts in the transaction until the tree it keeps its state in is committed.
    if (m_txn && m_txn->created_here(r->sequence->state))
    {
        if (!block_allocator::next_in(*m_txn, r->sequence->state, *r->sequence, r->name, out, err))
            return answer::error;
        m_seqs.used(seq, out);
        if (!m_my_insert_id)
            m_my_insert_id = out;
        return answer::ok;
    }
    const auto a = static_cast<answer>(m_engine.sequences().next(r->sequence->state, *r->sequence, r->name, out, err,
                                                                 std::move(ready)));
    if (a == answer::ok)
    {
        m_seqs.used(seq, out);
        if (!m_my_insert_id)
            m_my_insert_id = out;
    }
    return a;
}

session_host::answer db_session::setval(uint32_t seq, int64_t v, bool is_called, db_error& err,
                                        std::function<void()> ready)
{
    if (m_engine.mirror())
    {
        err = owner_needed("setval");
        return answer::error;
    }
    auto cat = catalog_for_statement();
    const relation_desc* r = cat->relation(seq);
    if (!r || r->k != relation_desc::kind::sequence || !r->sequence)
    {
        err = db_error{"42809", r ? "\"" + r->name + "\" is not a sequence" : "the sequence does not exist"};
        return answer::error;
    }
    if (!sequence_right(*cat, *r, acl::update, err) || !sequence_writable(*r, "setval()", err))
        return answer::error;
    if (m_txn && m_txn->created_here(r->sequence->state))
    {
        if (!block_allocator::set_in(*m_txn, r->sequence->state, *r->sequence, r->name, v, is_called, err))
            return answer::error;
        if (is_called)
            m_seqs.used(seq, v);
        return answer::ok;
    }
    const auto a = static_cast<answer>(
        m_engine.sequences().set(r->sequence->state, *r->sequence, r->name, v, is_called, err, std::move(ready)));
    if (a == answer::ok && is_called)
        m_seqs.used(seq, v);
    return a;
}

session_host::answer db_session::relation_bytes(uint32_t rel, int form, uint64_t& bytes, db_error& err,
                                                std::function<void()> ready)
{
    bytes = 0;
    auto cat = catalog_for_statement();
    std::vector<tree_id> trees;
    for (const auto& r : cat->relations())
    {
        if (r->id == rel)
        {
            if (r->k == relation_desc::kind::sequence)
                bytes = form == 3 ? 0 : 8192;   // a sequence is one page in Postgres
            if (r->k != relation_desc::kind::table && r->k != relation_desc::kind::materialized_view)
                return answer::ok;
            if (form != 3)
                trees.push_back(r->tree);
            if (form == 1 || form == 3)
                for (const index_desc& x : r->indexes)
                    trees.push_back(x.tree);
        }
        for (const index_desc& x : r->indexes)
            if (x.id == rel && form != 3)
                trees.push_back(x.tree);
    }
    const snapshot s = m_engine.store().latest();
    for (const tree_id t : trees)
    {
        uint64_t pages = 0;
        const step st = m_engine.store().tree_pages(s, t, pages, ready);
        if (st == step::wait)
            return answer::wait;
        if (st == step::error)
        {
            err = db_error{"58030", "the pages of a relation could not be read"};
            return answer::error;
        }
        bytes += pages * 8192;
    }
    return answer::ok;
}

session_host::answer db_session::sequence_data(uint32_t seq, std::optional<int64_t>& last, bool& called, db_error& err,
                                               std::function<void()> ready)
{
    auto cat = catalog_for_statement();
    const relation_desc* r = cat->relation(seq);
    last.reset();
    called = false;
    // A relation that is no sequence, or none, is a row of NULLs, as Postgres 19 answers it.
    if (!r || r->k != relation_desc::kind::sequence || !r->sequence)
        return answer::ok;
    // Without SELECT or USAGE the row is NULLs, as Postgres answers it.
    if (db_error denied; !sequence_right(*cat, *r, acl::usage | acl::select, denied))
        return answer::ok;
    // A mirror holds no block in hand, its committed state is the end of the owner's: the owner answers.
    if (m_engine.mirror())
    {
        err = owner_needed("pg_get_sequence_data");
        return answer::error;
    }
    const sequence_desc& d = *r->sequence;
    int64_t next = d.start;
    if (m_txn && m_txn->created_here(d.state))
    {
        if (!block_allocator::peek_in(*m_txn, d.state, d, next, err))
            return answer::error;
    }
    else if (const auto a = static_cast<answer>(m_engine.sequences().peek(d.state, d, next, err, std::move(ready)));
             a != answer::ok)
        return a;
    // The value before the next is the last one given; a sequence at its start has given none.
    called = next != d.start;
    last = called ? next - (d.increment ? d.increment : 1) : d.start;
    return answer::ok;
}

bool db_session::currval(uint32_t seq, int64_t& out, db_error& err)
{
    auto cat = catalog_for_statement();
    if (const relation_desc* r = cat->relation(seq); r && !sequence_right(*cat, *r, acl::usage | acl::select, err))
        return false;
    const auto it = m_seqs.last.find(seq);
    if (it == m_seqs.last.end())
    {
        const relation_desc* r = catalog_for_statement()->relation(seq);
        err = db_error{"55000", "currval of sequence \"" + (r ? r->name : std::to_string(seq)) +
                                    "\" is not yet defined in this session"};
        return false;
    }
    out = it->second;
    return true;
}

bool db_session::lastval(int64_t& out, db_error& err)
{
    if (!m_seqs.last_used)
    {
        err = db_error{"55000", "lastval is not yet defined in this session"};
        return false;
    }
    auto cat = catalog_for_statement();
    const relation_desc* r = cat->relation(m_seqs.last_used);
    // A sequence dropped since leaves it undefined again, as Postgres' lastval finds no relation.
    if (!r || r->k != relation_desc::kind::sequence)
    {
        err = db_error{"55000", "lastval is not yet defined in this session"};
        return false;
    }
    if (!sequence_right(*cat, *r, acl::usage | acl::select, err))
        return false;
    out = m_seqs.last[m_seqs.last_used];
    return true;
}

session_host::answer db_session::next_row_id(uint32_t rowid_state, int64_t& out, db_error& err,
                                             std::function<void()> ready)
{
    if (m_engine.mirror())
    {
        err = owner_needed("a row id");
        return answer::error;
    }
    if (m_txn && m_txn->created_here(rowid_state))
        return block_allocator::next_in(*m_txn, rowid_state, block_allocator::row_ids(), "row ids", out, err)
                   ? answer::ok
                   : answer::error;
    return static_cast<answer>(m_engine.sequences().next_row_id(rowid_state, out, err, std::move(ready)));
}

bool db_session::call_routine(const function_desc& f, eval_context& cx, std::span<const datum> args,
                              std::span<const bool> nulls, datum& out, bool& out_null, db_error& err)
{
    routine_runner* r = m_engine.options().routines;
    if (!r || !f.lua())
    {
        err = db_error{"0A000", "function " + f.name + " in language " + f.language + " cannot be called here"};
        return false;
    }
    return r->call(f, cx, args, nulls, out, out_null, err);
}

bool db_session::call_routine_batch(const function_desc& f, eval_context& cx, std::span<const datum* const> args,
                                    std::span<const uint64_t* const> nulls, std::span<const uint16_t> at, datum* out,
                                    uint64_t* out_nulls, size_t& done, db_error& err)
{
    routine_runner* r = m_engine.options().routines;
    if (r && f.lua())
    {
        bool had = true;
        const bool ok = r->call_batch(f, cx, args, nulls, at, out, out_nulls, done, err, had);
        if (had)
            return ok;
    }
    return session_host::call_routine_batch(f, cx, args, nulls, at, out, out_nulls, done, err);
}

bool db_session::call_trigger(const function_desc& f, eval_context& cx, const trigger_args& t, std::vector<datum>& row,
                              std::vector<bool>& nulls, bool& skip, db_error& err)
{
    routine_runner* r = m_engine.options().routines;
    if (!r || !f.lua())
    {
        err = db_error{"0A000", "a trigger function in language " + f.language + " is not supported"};
        return false;
    }
    return r->call_trigger(f, cx, t, row, nulls, skip, err);
}

bool db_session::call_routine_rows(const function_desc& f, eval_context& cx, std::span<const datum> args,
                                   std::span<const bool> nulls, std::span<const std::string> names,
                                   std::span<const type_ref> cols, std::vector<datum>& values,
                                   std::vector<bool>& out_nulls, db_error& err)
{
    routine_runner* r = m_engine.options().routines;
    if (!r || !f.lua())
    {
        err = db_error{"0A000", "function " + f.name + " in language " + f.language + " cannot be called here"};
        return false;
    }
    return r->call_rows(f, cx, args, nulls, names, cols, values, out_nulls, err);
}

bool db_session::catalog_call(std::string_view name, std::span<const std::optional<std::string>> args,
                              std::optional<std::string>& out, db_error& err)
{
    auto cat = catalog_for_statement();
    if (name == "regclassout" || name == "regtypeout" || name == "regprocout" || name == "regprocedureout" ||
        name == "regnamespaceout")
    {
        const type_oid t = name == "regclassout"    ? types::regclass
                           : name == "regtypeout"   ? types::regtype
                           : name == "regprocout"   ? types::regproc
                           : name == "regprocedureout" ? types::regprocedure
                                                    : types::regnamespace;
        if (!args.empty() && args[0])
            out = reg_name(t, *args[0], cat.get(), system().search_path);
        return true;
    }
    if (name == "pg_stat_reset" || name == "pg_stat_reset_single_table_counters")
    {
        // Postgres grants them to no one but a superuser; each entry reset is marked with the time.
        if (!who(*cat).superuser)
        {
            err = db_error{"42501", "permission denied for function " + std::string(name)};
            return false;
        }
        rel_stats_maps& m = m_engine.rel_stats();
        const int64_t now = pg_now_us();
        const auto reset = [now](db::rel_stats& s) {
            s = rel_stats{};
            s.stats_reset = now;
        };
        if (name == "pg_stat_reset")
        {
            for (rel_stats_map* x : {&m.tables, &m.indexes})
                for (auto& [tree, st] : *x)
                    reset(st);
            return true;
        }
        const relation_desc* r = nullptr;
        if (!args.empty() && args[0])
            for (const auto& sp : cat->relations())
                if (std::to_string(sp->id) == *args[0])
                    r = sp.get();
        // The table's entry alone: its indexes keep theirs, as in Postgres 19.
        if (r && r->tree)
            reset(m.tables[r->tree]);
        return true;
    }
    // calculate_database_size: the bytes of the database's directory but its log, which Postgres keeps in pg_wal.
    if ((name == "pg_database_size" || name == "pg_database_size_oid") && !args.empty() && args[0])
    {
        const auto g = m_cluster ? m_cluster->global_view() : m_engine.catalog_now();
        const database_desc* d = nullptr;
        for (const database_desc& x : g->databases())
            if (!x.part_of && (name == "pg_database_size" ? x.name == *args[0] : std::to_string(x.id) == *args[0]))
                d = &x;
        if (!d)
        {
            err = db_error{"3D000", name == "pg_database_size_oid"
                                        ? "database with OID " + *args[0] + " does not exist"
                                        : "database \"" + *args[0] + "\" does not exist"};
            return false;
        }
        std::error_code ec;
        const std::filesystem::path dir =
            std::filesystem::path(m_engine.options().dir).parent_path() / std::to_string(d->id);
        uint64_t bytes = 0;
        for (auto it = std::filesystem::recursive_directory_iterator(dir, ec);
             !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec))
            if (std::error_code fe; it->path().filename() == "wal")
                it.disable_recursion_pending();
            else if (it->is_regular_file(fe))
                bytes += it->file_size(fe);
        out = std::to_string(bytes);
        return true;
    }
    // INSERT (8), UPDATE (4) and DELETE (16) as Postgres' relation_is_updatable counts them: a table all three, an
    // automatically updatable view DELETE and, with a column of its table, the other two.
    if ((name == "pg_relation_is_updatable" || name == "pg_column_is_updatable") && args.size() >= 2 && args[0])
    {
        const oid id = static_cast<oid>(std::strtoul(args[0]->c_str(), nullptr, 10));
        const int attnum = name == "pg_column_is_updatable" && args[1] ? std::atoi(args[1]->c_str()) : 0;
        int events = 0;
        bool column = false;
        for (const auto& r : cat->relations())
            if (r->id == id)
            {
                std::vector<bool> cols;
                if (r->k == relation_desc::kind::table || r->k == relation_desc::kind::system)
                {
                    events = 28;
                    column = attnum > 0 && static_cast<size_t>(attnum) <= r->columns.size() &&
                             !r->columns[static_cast<size_t>(attnum - 1)].dropped;
                }
                else if (r->k == relation_desc::kind::view && system().view_updatable &&
                         system().view_updatable(r, cols))
                {
                    const bool any = std::ranges::find(cols, true) != cols.end();
                    events = 16 | (any ? 12 : 0);
                    // The view's attnums count its live columns, as the ones it was made with.
                    column = attnum > 0 && static_cast<size_t>(attnum) <= cols.size() && cols[static_cast<size_t>(attnum - 1)];
                }
            }
        out = name == "pg_relation_is_updatable" ? std::to_string(events) : column ? "t" : "f";
        return true;
    }
    if (name == "pg_get_viewdef" && !args.empty() && args[0])
    {
        out = view_definition(static_cast<oid>(std::strtoul(args[0]->c_str(), nullptr, 10)), *cat);
        return true;
    }
    // pg_get_viewdef(text) reads its argument as a relation's name, never as an OID.
    if (name == "pg_get_viewdef#t" && !args.empty() && args[0])
    {
        const std::string& s = *args[0];
        if (s.empty())
        {
            err = db_error{"42602", "invalid name syntax"};
            return false;
        }
        std::optional<std::string> id;
        if (std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; }))
            err = db_error{"42P01", "relation \"" + s + "\" does not exist"};
        else if (db::catalog_call("text_regclass", args.first(1), *cat, system(), id, err) && id)
            out = view_definition(static_cast<oid>(std::strtoul(id->c_str(), nullptr, 10)), *cat);
        return !err;
    }
    if ((name == "pg_get_expr" && args.size() >= 2 && args[0] && args[1]) ||
        (name == "pg_get_constraintdef" && !args.empty() && args[0]))
        if (rule_call(name, args, cat, out, err))
            return !err;
    if (name == "pg_stat_reset_replication_slot")
    {
        // Postgres grants it to superusers alone.
        if (!who(*cat).superuser)
        {
            err = db_error{"42501", "permission denied for function pg_stat_reset_replication_slot"};
            return false;
        }
        const std::optional<std::string> slot = args.empty() ? std::nullopt : args[0];
        if (!m_engine.logical().reset_stats(slot, pg_now_us()))
        {
            err = db_error{"42704", "replication slot \"" + *slot + "\" does not exist"};
            return false;
        }
        return true;
    }
    // No replayed commit keeps its time here: NULL, as Postgres answers before a standby replayed one.
    if (name == "pg_last_xact_replay_timestamp")
        return true;
    // A mirror replays the owner's log, as a standby does.
    if (name == "pg_is_in_recovery")
    {
        out = m_engine.mirror() ? "t" : "f";
        return true;
    }
    // The log's position after the newest published commit: the owner's write position, a mirror's replay position.
    if (name.starts_with("pg_current_wal_") || name.starts_with("pg_last_wal_"))
    {
        const bool replay = name.starts_with("pg_last_wal_");
        if (!replay && m_engine.mirror())
        {
            err = db_error{"55000", "recovery is in progress"};
            err.hint = "WAL control functions cannot be executed during recovery.";
            return false;
        }
        if (replay == m_engine.mirror())
            out = pg::pg_lsn_text(m_engine.store().latest().at().lsn);
        return true;
    }
    return db::catalog_call(name, args, *cat, system(), out, err);
}

bool db_session::rule_call(std::string_view name, std::span<const std::optional<std::string>> args,
                           const std::shared_ptr<const catalog_view>& cat, std::optional<std::string>& out, db_error& err)
{
    const bool expr = name == "pg_get_expr";
    const size_t flag = expr ? 2 : 1;
    const bool pretty = args.size() > flag && args[flag] && (*args[flag] == "t" || *args[flag] == "true");
    std::shared_ptr<const relation_desc> rel;
    std::string sql;
    std::optional<type_ref> want;
    const constraint_desc* check = nullptr;
    if (expr)
    {
        const auto relid = static_cast<oid>(std::strtoul(args[1]->c_str(), nullptr, 10));
        for (const auto& r : cat->relations())
            if (r->id == relid)
                rel = r;
        sql = *args[0];
        // A column's DEFAULT binds as that column's, its literal typed by it and the assignment cast left unshown.
        if (rel)
            for (const column_desc& c : rel->columns)
                if (c.default_sql && *c.default_sql == sql)
                    want = c.type;
    }
    else
    {
        const auto id = static_cast<oid>(std::strtoul(args[0]->c_str(), nullptr, 10));
        for (const auto& r : cat->relations())
            for (const constraint_desc& c : r->constraints)
                if (c.id == id && c.k == constraint_desc::kind::check && c.check_sql)
                {
                    rel = r;
                    check = &c;
                    sql = *c.check_sql;
                }
    }
    if (!rel || sql.empty())
        return false;
    const std::optional<std::string> text = rule_of(rel, sql, want, pretty, false, cat);
    if (!text)
        return false;
    if (!check)
    {
        out = *text;
        return true;
    }
    // The rest of the definition (NOT VALID) as the catalog writes it after CHECK (<stored text>).
    const std::optional<std::string> plain[] = {args[0], std::string("f")};
    if (!db::catalog_call(name, plain, *cat, system(), out, err))
        return true;
    const size_t head = 8 + sql.size();
    out = "CHECK (" + *text + ")" + (out && out->size() >= head ? out->substr(head) : std::string());
    return true;
}

bool db_session::text_binary(uint32_t type_oid, uint32_t& element)
{
    const auto cat = catalog_for_statement();
    for (const enum_desc& en : cat->enums())
        if (en.id == type_oid || en.array_id == type_oid)
        {
            element = en.id == type_oid ? 0 : en.id;
            return true;
        }
    return false;
}

std::optional<std::string> db_session::rule_of(const std::shared_ptr<const relation_desc>& rel, const std::string& sql,
                                               std::optional<type_ref> want, bool pretty, bool domain_value,
                                               const std::shared_ptr<const catalog_view>& cat) const
{
    bind_context bcx = binding(*cat);
    // The stored text names what the table's schema held when it was written, so that schema is searched first.
    if (const schema_desc* sc = cat->schema(rel->schema))
        bcx.search_path.insert(bcx.search_path.begin(), sc->name);
    bound::expr_ptr b;
    bind_error be;
    if (!bind_expression(sql, rel, bcx, want, b, be, want ? expression_kind::column_default : expression_kind::check))
        return std::nullopt;
    rule_context rc;
    rc.catalog = cat.get();
    rc.tz = bcx.time_zone;
    rc.pretty = pretty;
    rc.domain_value = domain_value;
    std::vector<std::string> path = path_as_set();
    // The session's temporary schema is searched first where the path does not name it, so its relations print bare.
    if (!m_temp_name.empty() && std::find(path.begin(), path.end(), m_temp_name) == path.end())
        path.insert(path.begin(), m_temp_name);
    rc.search_path = &path;
    const auto global = m_cluster ? m_cluster->global_view() : nullptr;
    const auto accounts = m_engine.accounts_held();
    reg_globals g;
    g.global = global.get();
    g.accounts = accounts.get();
    g.database = m_database;
    rc.reg_out = [&](type_oid t, const std::string& s) { return reg_name(t, s, cat.get(), path, &g); };
    return rule_text(*b, *rel, rc);
}

std::optional<std::string> db_session::view_definition(oid id, const catalog_view& cat)
{
    const relation_desc* view = cat.relation(id);
    if (!view || (view->k != relation_desc::kind::view && view->k != relation_desc::kind::materialized_view))
        return std::nullopt;
    std::vector<ast::statement_ptr> stmts;
    ast::parse_error pe;
    if (!ast::parse(view->view_sql, stmts, pe) || stmts.size() != 1)
        return view->view_sql + ";";
    // Each table named as ruleutils names it: qualified by its schema where the search path would not find it.
    const system_context sys = system();
    bind_context bcx = binding(cat);
    bcx.superuser = true;
    if (const schema_desc* sc = cat.schema(view->schema))
        bcx.search_path.insert(bcx.search_path.begin(), sc->name);
    bcx.on_relation = [&](const ast::table_ref& t, const relation_desc& r) {
        if (r.schema == pg_catalog_namespace || r.schema == information_schema_namespace)
            return;
        const schema_desc* sc = cat.schema(r.schema);
        auto& parts = const_cast<ast::table_ref&>(t).name.parts;
        if (cat.resolve(r.name, sys.search_path) == &r || !sc)
            parts = {r.name};
        else
            parts = {sc->name, r.name};
    };
    std::unique_ptr<query> q;
    bind_error be;
    if (!db::bind(*stmts[0], bcx, q, be))
        return view->view_sql + ";";
    return ast::to_sql(*stmts[0]) + ";";
}

session_host::answer db_session::system_ready(uint32_t relation, db_error& err, std::function<void()> ready)
{
    const auto r = system_relation(relation);
    if (!r || r->name != "pg_sequences" || r->schema != pg_catalog_namespace)
        return answer::ok;
    auto cat = catalog_for_statement();
    // A mirror's committed state is the end of the owner's block in hand: the owner answers.
    if (m_engine.mirror())
    {
        err = owner_needed("pg_sequences");
        return answer::error;
    }
    for (const auto& s : cat->relations())
        if (s->sequence && !(m_txn && m_txn->created_here(s->sequence->state)))
        {
            int64_t next = 0;
            if (const auto a = static_cast<answer>(m_engine.sequences().peek(s->sequence->state, *s->sequence, next,
                                                                             err, ready));
                a != answer::ok)
                return a;
        }
    return answer::ok;
}

bool db_session::system_rows(uint32_t relation, std::vector<std::vector<std::optional<std::string>>>& out,
                             db_error& err)
{
    // The prepared transactions and the replication slots are the owner's: a reading shard's session reads them there.
    if (m_engine.mirror())
        if (const auto r = system_relation(relation);
            r && r->schema == pg_catalog_namespace &&
            (r->name == "pg_prepared_xacts" || r->name == "pg_replication_slots" ||
             r->name == "pg_stat_replication_slots" || r->name == "pg_stat_replication"))
        {
            err = owner_needed(r->name);
            return false;
        }
    system_context cx = system();
    cx.sequence_last = [this](uint32_t seq) -> std::optional<int64_t> {
        std::optional<int64_t> last;
        bool called = false;
        db_error ignored;
        // system_ready read every state page, so no peek waits here; one that would is a NULL.
        if (sequence_data(seq, last, called, ignored, [] {}) != answer::ok || !called)
            return std::nullopt;
        return last;
    };
    if (!db::system_rows(relation, *catalog_for_statement(), cx, out))
    {
        err = db_error{"42P01", "relation " + std::to_string(relation) + " is not a system catalog"};
        return false;
    }
    return true;
}

bool db_session::publication_tables(const std::vector<std::string>& names,
                                    std::vector<std::vector<std::optional<std::string>>>& out, db_error& err)
{
    std::string missing;
    if (db::publication_tables(*catalog_for_statement(), names, out, missing))
        return true;
    err = db_error{"42704", "publication \"" + missing + "\" does not exist"};
    return false;
}

bool db_session::catalog_rows(std::string_view name, std::span<const std::optional<std::string>> args,
                              std::vector<std::vector<std::optional<std::string>>>& out, db_error& err)
{
    // The database's log files, the local one's segments or the raft log's of --nodes: their names are its own.
    if (name == "pg_ls_waldir")
    {
        if (!who(*catalog_for_statement()).superuser)
        {
            err = db_error{"42501", "permission denied for function pg_ls_waldir"};
            return false;
        }
        namespace fs = std::filesystem;
        std::error_code ec;
        for (const char* sub : {"/wal", "/raft"})
            for (const fs::directory_entry& f : fs::directory_iterator(m_engine.store().dir() + sub, ec))
            {
                if (!f.is_regular_file(ec))
                    continue;
                struct stat st{};
                if (::stat(f.path().c_str(), &st) != 0)
                    continue;
                datum d{};
                d.i64 = (static_cast<int64_t>(st.st_mtim.tv_sec) - int64_t{946684800}) * 1000000;
                std::string when;
                to_text({types::timestamptz, -1}, d, when, nullptr);
                out.push_back({f.path().filename().string(), std::to_string(st.st_size), std::move(when)});
            }
        return true;
    }
    return db::catalog_rows(name, args, *catalog_for_statement(), out, err);
}

void db_session::listen_through(uint32_t pid, notify_hub::deliver d)
{
    if (m_hub)
        m_engine.notifications().detach(m_hub);
    m_pid = pid;
    m_hub = m_engine.notifications().attach(pid, std::move(d));
}

session_host::answer db_session::sleep(double seconds, std::function<void()> ready)
{
    if (m_sleeping)
    {
        if (!*m_slept)
            return answer::wait;
        m_sleeping = false;
        return answer::ok;
    }
    if (!(seconds > 0))
        return answer::ok;
    auto slept = std::make_shared<bool>(false);
    const uint64_t ms = static_cast<uint64_t>(std::min(seconds, 86400.0 * 365) * 1000.0);
    std::weak_ptr<bool> alive = m_alive;
    if (!m_engine.after(ms, [alive, slept, ready = std::move(ready)] {
            *slept = true;
            if (!alive.expired() && ready)
                ready();
        }))
        return answer::ok;
    m_sleeping = true;
    m_slept = std::move(slept);
    return answer::wait;
}

session_host::answer db_session::advisory_lock(uint32_t form, std::string_view key, bool shared, bool session,
                                                bool wait, bool& got, db_error& err, std::function<void()> ready,
                                                uint64_t wait_ms)
{
    // Asked again once the wait ended: its answer.
    if (m_advisory)
    {
        if (!m_advisory->done)
            return answer::wait;
        const auto w = std::move(m_advisory);
        got = w->got;
        if (!w->err.sqlstate.empty())
        {
            err = w->err;
            return answer::error;
        }
        return answer::ok;
    }
    if (!m_txn || m_txn->finished())
    {
        err = db_error{"25000", "an advisory lock needs the statement's transaction"};
        return answer::error;
    }
    auto w = std::make_shared<advisory_wait>();
    auto inside = std::make_shared<bool>(true);
    std::weak_ptr<bool> alive = m_alive;
    m_txn->lock_advisory(form, key, shared ? advisory_mode::share : advisory_mode::exclusive, session,
                         wait ? lock_wait::block : lock_wait::nowait,
                         [w, inside, alive, ready = std::move(ready)](db_error e, bool g) {
                             w->done = true;
                             w->got = g;
                             w->err = std::move(e);
                             if (!*inside && !alive.expired() && ready)
                                 ready();
                         },
                         wait_ms);
    *inside = false;
    if (!w->done)
    {
        m_advisory = std::move(w);
        return answer::wait;
    }
    got = w->got;
    if (!w->err.sqlstate.empty())
    {
        err = w->err;
        return answer::error;
    }
    return answer::ok;
}

db_error db_session::savepoint(std::string name)
{
    if (!m_explicit || !m_txn)
        return db_error{"25P01", "SAVEPOINT can only be used in transaction blocks"};
    if (db_error e = m_txn->savepoint(name); !e.sqlstate.empty())
        return e;
    part_savepoint("SAVEPOINT", name);
    m_savepoints.push_back({std::move(name), m_cat_changes.size()});
    return {};
}

db_error db_session::release(std::string_view name)
{
    if (!m_explicit || !m_txn)
        return db_error{"25P01", "RELEASE SAVEPOINT can only be used in transaction blocks"};
    if (db_error e = m_txn->release(name); !e.sqlstate.empty())
        return e;
    part_savepoint("RELEASE SAVEPOINT", name);
    for (size_t i = m_savepoints.size(); i-- > 0;)
        if (m_savepoints[i].name == name)
        {
            m_savepoints.resize(i);
            break;
        }
    return {};
}

bool db_session::lock_holder(uint32_t form, std::string_view key, uint32_t& connection)
{
    const lock_manager* l = m_engine.locks_if();
    const uint64_t owner = l ? l->advisory_holder(form, key) : 0;
    connection = owner ? m_engine.connection_of(owner) : 0;
    return owner != 0;
}

bool db_session::advisory_unlock(uint32_t form, std::string_view key, bool shared, bool all, bool& got, db_error& err)
{
    (void)err;
    lock_manager& l = m_engine.locks();
    got = true;
    if (all)
        l.release_session_locks(m_id);
    else
        got = l.unlock_advisory(m_id, form, key, shared ? advisory_mode::share : advisory_mode::exclusive);
    return true;
}

bool db_session::notify(std::string_view channel, std::string_view payload, db_error& err)
{
    return m_notes.notify(channel, payload, err);
}

std::vector<std::string> db_session::listening_channels()
{
    return m_hub ? m_engine.notifications().channels(m_hub) : std::vector<std::string>{};
}

void db_session::sync_access()
{
    const isolation level = m_txn ? m_txn->level() : m_next_txn.level;
    const bool read_only = (m_txn ? m_txn->read_only() : m_next_txn.read_only) || standby();
    // READ UNCOMMITTED runs as READ COMMITTED and is shown as it was asked for, as in Postgres.
    std::string& shown = m_gucs["transaction_isolation"];
    if (level != isolation::read_committed || shown != "read uncommitted")
        shown = level == isolation::serializable      ? "serializable"
                : level == isolation::repeatable_read ? "repeatable read"
                                                      : "read committed";
    m_gucs["transaction_read_only"] = read_only ? "on" : "off";
    m_gucs["transaction_deferrable"] = (m_txn ? m_txn->deferrable() : m_next_txn.deferrable) ? "on" : "off";
}

bool db_session::setting(std::string_view name, std::string& out)
{
    sync_access();
    const auto it = m_gucs.find(lower(name));
    if (it == m_gucs.end())
        return false;
    out = it->second;
    return true;
}

bool db_session::set_setting(std::string_view name, std::optional<std::string_view> value, bool local, std::string& out,
                             db_error& err)
{
    const std::string n = lower(name);
    if (!known_setting(n, m_gucs))
    {
        err = db_error{"42704", "unrecognized configuration parameter \"" + std::string(name) + "\""};
        return false;
    }
    // Outside a transaction block a local change lasts to the end of the statement's own transaction.
    if (local && !m_local_saved.count(n))
        m_local_saved[n] = m_gucs.count(n) ? m_gucs[n] : std::string();
    // A NULL value is the reset value, as SET ... TO DEFAULT.
    const std::string v = value ? std::string(*value) : m_reset.count(n) ? m_reset.at(n) : std::string();
    if (err = set_guc(n, v); !err.sqlstate.empty())
        return false;
    setting(n, out);
    return true;
}

// ── the transaction ─────────────────────────────────────────────────────────

bool db_session::pin_snapshot(db_error& e)
{
    const char* what = "CREATE_REPLICATION_SLOT ... (SNAPSHOT 'use')";
    if (!m_txn || tx_status() != 'T')
        e = db_error{"25001", std::string(what) + " must be called inside a transaction"};
    else if (m_txn->level() == isolation::read_committed)
        e = db_error{"25001", std::string(what) + " must be called in REPEATABLE READ isolation mode transaction"};
    else if (m_txn->began())
        e = db_error{"25001", std::string(what) + " must be called before any query"};
    else
    {
        m_txn->pin_snapshot();
        return true;
    }
    return false;
}

// SERIALIZABLE READ ONLY DEFERRABLE: the options under which a transaction's first read waits for a safe snapshot.
static bool deferred(const txn_options& o)
{
    return o.deferrable && o.read_only && o.level == isolation::serializable;
}

db_error db_session::ensure_txn()
{
    if (m_txn)
        return {};
    txn_options o = m_next_txn;
    uint64_t lt = 0;
    if (duration_ms(guc("lock_timeout"), lt))
        o.lock_timeout_ms = lt;
    // A node that follows serves reads alone, as a hot standby does; the hint names where writes go.
    if (const replicated_log* r = m_engine.options().replicated; r && !r->leads())
    {
        o.read_only = o.standby = true;
        o.leader = r->leader();
    }
    o.held_snapshot = m_part_held;
    m_txn = m_engine.txns().begin(m_id, o);
    m_xact_start = pg_now_us();
    m_zone.xact_ts = m_xact_start;
    m_gucs["transaction_isolation"] = level_name(o);
    m_next_txn = m_default_txn;
    m_cat_changes.clear();
    m_cat_written = false;
    m_savepoints.clear();
    m_gucs_at_begin.reset();
    m_local_saved.clear();
    return {};
}

void db_session::labels_settle(size_t keep)
{
    while (!m_new_labels.empty() && std::get<2>(m_new_labels.back()) >= keep)
    {
        enum_label_pending(std::get<0>(m_new_labels.back()), std::get<1>(m_new_labels.back()), this, false);
        m_new_labels.pop_back();
    }
}

void db_session::enums_back(size_t keep)
{
    if (keep >= m_cat_changes.size() ||
        !changes_enums(std::span<const catalog_change>(m_cat_changes).subspan(keep)) || !m_engine.ready())
        return;
    const auto base = m_engine.catalog_now();
    if (!base)
        return;
    const std::vector<catalog_change> kept(m_cat_changes.begin(), m_cat_changes.begin() + static_cast<ptrdiff_t>(keep));
    if (const auto v = kept.empty() ? base : catalog::with(*base, kept))
    {
        for (const enum_desc& e : v->enums())
            register_enum(e);
        for (const range_desc& r : v->ranges())
            register_range_type(r);
        register_base_types(*v);
    }
}

void db_session::drop_txn()
{
    part_abort();
    const uint64_t written = m_txn ? m_txn->peak_bytes() : 0;
    // A commit whose answer came after the session went is counted here, as is any other end.
    const bool committed = m_txn && m_txn->finished() && !m_txn->rolled_back();
    if (m_txn && !m_txn->finished())
        m_txn->rollback();
    if (m_txn)
        m_engine.count_tuples(m_txn->tups(), committed);
    m_txn.reset();
    give_back(m_engine, written);
    m_zone.xact_ts = 0;
    m_gucs["transaction_isolation"] = level_name(m_next_txn);
    m_explicit = false;
    m_failed = false;
    labels_settle(0);
    enums_back(0);
    m_cat_changes.clear();
    m_cat_view.reset();
    m_savepoints.clear();
    m_seq_written.clear();
    m_seq_rebased.clear();
    m_notes = notify_pending{};
    end_cursors(false);
}

void db_session::commit_txn(std::function<void(db_error, bool)> done)
{
    if (!m_txn)
        return done({}, false);
    if (!m_on_commit.empty() && !m_failed && !m_txn->aborted() && !m_txn->finished())
    {
        auto actions = std::move(m_on_commit);
        m_on_commit.clear();
        // Run once: the actions' own statements see an empty list, and DELETE ROWS goes back on it after.
        std::weak_ptr<bool> alive = m_alive;
        auto keep = std::make_shared<std::vector<ddl_effect::on_commit>>(std::move(actions));
        m_on_commit_running = keep;
        return on_commit_actions([this, alive, done = std::move(done)](db_error e) mutable {
            if (alive.expired())
                return;
            auto kept = std::move(m_on_commit_running);
            for (const auto& a : *kept)
                if (!a.drop)
                    m_on_commit.push_back(a);
            if (!e.sqlstate.empty())
            {
                m_txn->abort_with(e);
                drop_txn();
                return done(e, true);
            }
            commit_now(std::move(done));
        });
    }
    commit_now(std::move(done));
}

void db_session::commit_now(std::function<void(db_error, bool)> done)
{
    if (!m_txn)
    {
        end_cursors(true);
        return done({}, false);
    }
    auto t = m_txn;
    const bool catalog = m_cat_written;
    auto seqs = std::move(m_seq_written);
    m_seq_written.clear();
    auto rebased = std::move(m_seq_rebased);
    m_seq_rebased.clear();
    std::weak_ptr<bool> alive = m_alive;
    const uint64_t written = t->peak_bytes();
    // The change feed renders the rows against the catalog as this transaction left it, its own DDL in it.
    std::shared_ptr<const catalog_view> feed_view;
    if (m_engine.changes().on() || m_engine.logical().wants() || t->captured_whole())
        feed_view = catalog_for_statement();
    // What the slots read of its changes, named against that catalog: its commit writes it into the log beside the rows.
    std::shared_ptr<logical_log::encoded> enc;
    if (m_engine.logical().wants())
    {
        enc = std::make_shared<logical_log::encoded>();
        m_engine.logical().encode(*t, feed_view, catalog || t->writes_pages(), *enc);
        t->set_feed(std::move(enc->feed));
    }
    // The store that answers the commit is the engine's, so the engine outlives the answer; the session may not.
    db_engine* eng = &m_engine;
    auto answer = [this, t, catalog, seqs, rebased, alive, written, feed_view, enc, eng, done = std::move(done)](db_error e, uint64_t ts) mutable {
        // The feed hears every commit in commit order, its session gone or not.
        if (e.sqlstate.empty() && !t->rolled_back() && ts)
        {
            auto cs = t->take_captured();
            const bool feed = eng->changes().on();
            eng->logical().committed(t->commit_lsn(), t->id(), enc.get(), cs, !feed);
            eng->changes().committed(ts, t->id(), t->captured_whole(), std::move(cs), feed_view, &t->capture_views());
        }
        if (alive.expired())
            return;
        const bool rolled = t->rolled_back();
        // A sequence the transaction set starts again from what it wrote; its notifications go out now.
        if (!rolled && e.sqlstate.empty())
        {
            m_engine.count_tuples(t->tups(), true);
            for (const tree_id s : seqs)
                m_engine.sequences().forget(s);
            for (const auto& r : rebased)
                m_engine.sequences().rebase(r.now.state, r.now, r.name, r.increment);
            // A session no client listens through (socketley.sql's) still notifies the others, as sender pid 0.
            if (!m_notes.empty())
                m_engine.notifications().commit(m_hub, m_notes);
        }
        else
            m_engine.count_tuples(t->tups(), false);
        m_notes = notify_pending{};
        end_cursors(!rolled && e.sqlstate.empty());
        m_txn.reset();
        m_zone.xact_ts = 0;
        m_gucs["transaction_isolation"] = level_name(m_next_txn);
        m_explicit = false;
        m_failed = false;
        labels_settle(0);
        if (rolled || !e.sqlstate.empty())
            enums_back(0);
        m_cat_changes.clear();
        m_cat_view.reset();
        m_savepoints.clear();
        give_back(m_engine, written);
        // The new catalog is read before the next statement, so this session sees its own DDL at once.
        // What its DDL gives each role there is in socketley_global before the answer, so a DROP ROLE after it sees it.
        if (catalog && !rolled && e.sqlstate.empty())
            m_engine.catalog_changed([e, rolled, cl = m_cluster, db = m_database, done = std::move(done)]() mutable {
                if (!cl)
                    return done(e, rolled);
                cl->refs_changed(db, [e, rolled, done = std::move(done)]() mutable { done(e, rolled); });
            });
        else
            done(e, rolled);
    };
    // A spilled transaction's file is on the disk before the commit that names it.
    if (enc && enc->file && enc->file->fd >= 0)
    {
        auto go = [this, alive, t, answer = std::move(answer)](bool ok) mutable {
            if (ok && !alive.expired())
                return part_commit(t, std::move(answer));
            if (ok)
                return t->commit(std::move(answer));
            t->rollback();
            answer(db_error{"53100", "could not write the changes the replication slots keep of this transaction"}, 0);
        };
        const int fd = enc->file->fd;
        if (socketley::file_io* io = m_engine.io(); io && io->fsync(fd, true, [go](int64_t res) mutable { go(res >= 0); }))
            return;
        return go(::fdatasync(fd) == 0);
    }
    part_commit(t, std::move(answer));
}

namespace
{

std::string dq(std::string_view s)
{
    std::string o = "\"";
    for (const char c : s)
        o += c == '"' ? std::string("\"\"") : std::string(1, c);
    return o + "\"";
}

}   // namespace

void db_session::on_commit_actions(std::function<void(db_error)> done)
{
    auto list = m_on_commit_running;
    auto at = std::make_shared<size_t>(0);
    std::weak_ptr<bool> alive = m_alive;
    auto next = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weak_next = next;
    *next = [this, alive, list, at, weak_next, done]() {
        if (alive.expired())
            return;
        auto next = weak_next.lock();
        auto cat = catalog_for_statement();
        while (*at < list->size())
        {
            auto& a = (*list)[(*at)++];
            const relation_desc* r = cat->relation(a.relation);
            const schema_desc* sc = r ? cat->schema(r->schema) : nullptr;
            if (!r || !sc)
            {
                // Gone (dropped, or made by a transaction that rolled back): nothing to do now or later.
                a.drop = true;
                continue;
            }
            const std::string sql = (a.drop ? "DROP TABLE " : "TRUNCATE ") + dq(sc->name) + "." + dq(r->name);
            return run_ddl_text(sql, [next, done](db_error e) {
                if (!e.sqlstate.empty())
                    return done(e);
                (*next)();
            });
        }
        done({});
    };
    (*next)();
}

void db_session::run_ddl_text(const std::string& sql, std::function<void(db_error)> done)
{
    auto stmts = std::make_shared<std::vector<ast::statement_ptr>>();
    pg::sql_error perr;
    if (!parse_one(sql, *stmts, perr) || stmts->size() != 1)
        return done(db_error{"XX000", "an internal statement does not parse: " + perr.message});
    run_ddl(*(*stmts)[0], [stmts, done](db_error e, std::string) { done(e); });
}

void db_session::end_implicit(bool ok, std::function<void(db_error)> done)
{
    // A default changed inside a query string holds from the next transaction, its implicit one having begun before.
    if (!m_txn)
    {
        m_next_txn = m_default_txn;
        m_gucs["transaction_isolation"] = level_name(m_next_txn);
    }
    // SET LOCAL outside a block lasts to the end of its query string, with or without a transaction.
    if (!m_explicit)
    {
        for (const auto& [k, v] : m_local_saved)
            if (!set_guc(k, v).sqlstate.empty())
                continue;
        m_local_saved.clear();
    }
    if (!m_txn || m_explicit)
        return done({});
    if (!ok)
    {
        restore_gucs_at_begin();
        drop_txn();
        return done({});
    }
    commit_txn([done = std::move(done)](db_error e, bool) { done(e); });
}

std::shared_ptr<const catalog_view> db_session::catalog_for_statement()
{
    auto base = m_engine.catalog_now();
    if (m_cat_changes.empty())
        return base;
    if (!m_cat_view || m_cat_base != base)
    {
        m_cat_base = base;
        m_cat_view = catalog::with(*base, m_cat_changes);
    }
    return m_cat_view;
}

std::shared_ptr<const catalog_view> db_session::catalog_for_reading()
{
    auto cat = catalog_for_statement();
    if (m_snap_view && m_txn && m_snap_txid == m_txn->id() && m_snap_cur == cat)
        return m_snap_view;
    return cat;
}

bool db_session::snapshot_catalog_owed()
{
    if (!m_txn || !m_cat_changes.empty() || !m_txn->snapshot_before(m_engine.view_schema_gen()))
        return false;
    return !m_snap_view || m_snap_txid != m_txn->id() || m_snap_cur != m_engine.catalog_now();
}

void db_session::read_snapshot_catalog(std::function<void()> then)
{
    if (!m_snap_reader)
        m_snap_reader = std::make_unique<catalog>(m_engine.store());
    std::shared_ptr<const catalog_view> was;
    std::weak_ptr<bool> alive = m_alive;
    const uint64_t id = m_txn->id();
    const step st = m_snap_reader->view_at(m_txn->snap(), was, [this, alive, id, then] {
        m_engine.later([this, alive, id, then] {
            if (alive.expired())
                return;
            if (m_txn && m_txn->id() == id)
                return read_snapshot_catalog(then);
            then();
        });
    });
    if (st == step::wait)
        return;
    const auto cur = m_engine.catalog_now();
    m_snap_txid = id;
    m_snap_cur = cur;
    m_snap_view = cur;
    std::vector<tree_id> frozen;
    std::vector<catalog_change> ch;
    static const std::vector<std::shared_ptr<const relation_desc>> none;
    for (const auto& rp : st == step::row && was ? cur->relations() : none)
    {
        const relation_desc& r = *rp;
        const relation_desc* o = was->relation(r.id);
        if (!r.tree || !o || !o->tree || o->k != r.k)
            continue;
        // Rows of the same layout in another tree (VACUUM FULL, CLUSTER, TRUNCATE): the snapshot's tree, read alone.
        const bool moved = o->tree != r.tree && o->columns.size() == r.columns.size() &&
                           std::ranges::equal(o->columns, r.columns, [](const column_desc& a, const column_desc& b) {
                               return a.type.oid == b.type.oid && a.type.typmod == b.type.typmod && a.dropped == b.dropped;
                           });
        relation_desc m = r;
        bool changed = false;
        if (moved)
        {
            m.tree = o->tree;
            for (size_t i = 0; i < m.columns.size(); ++i)
                if (!m.columns[i].missing_text)
                    m.columns[i].missing_text = o->columns[i].missing_text;
            frozen.push_back(o->tree);
            changed = true;
        }
        // An index made or built again after the snapshot holds none of its rows: writes keep it, no plan reads it.
        for (index_desc& x : m.indexes)
        {
            const auto oi = std::ranges::find_if(o->indexes, [&](const index_desc& y) { return y.id == x.id; });
            if (oi != o->indexes.end() && oi->tree == x.tree)
                continue;
            changed = true;
            if (moved && oi != o->indexes.end())
                x.tree = oi->tree;
            else
                x.valid = false;
        }
        if (changed)
            catalog::put_relation(m, ch);
    }
    if (!ch.empty())
        m_snap_view = catalog::with(*cur, ch);
    m_txn->freeze(std::move(frozen));
    then();
}

std::vector<std::string> db_session::path_as_set() const
{
    if (m_path_at == m_guc_epoch && m_path_role == current_user())
        return m_path_set;
    std::vector<std::string> out;
    for (const std::string& s : split_path(guc("search_path")))
        if (s == "pg_temp")
        {
            if (!m_temp_name.empty())
                out.push_back(m_temp_name);
        }
        else
            out.push_back(s == "$user" ? current_user() : s);
    m_path_set = out;
    m_path_role = current_user();
    m_path_at = m_guc_epoch;
    return out;
}

system_context db_session::system() const
{
    auto cat = m_engine.catalog_now();
    principal p = who(*cat);
    system_context cx;
    cx.user = current_user();
    cx.database = m_database;
    cx.superuser = p.superuser;
    cx.settings = &m_gucs;
    cx.boot_settings = &default_gucs();
    cx.search_path = path_as_set();
    cx.pid = m_pid;
    cx.temp_schema = m_temp_name;
    cx.session_user = session_user();
    cx.accounts = m_engine.accounts_held();
    if (own_groups())
        cx.groups = m_groups;
    cx.who = std::move(p);
    cx.rule = [this, cat](const std::shared_ptr<const relation_desc>& rel, const std::string& sql, bool pretty,
                          bool domain_value) { return rule_of(rel, sql, std::nullopt, pretty, domain_value, cat); };
    cx.expr_type = [this, cat](const std::shared_ptr<const relation_desc>& rel,
                               const std::string& sql) -> std::optional<type_oid> {
        bind_context bcx = binding(*cat);
        if (const schema_desc* sc = cat->schema(rel->schema))
            bcx.search_path.insert(bcx.search_path.begin(), sc->name);
        bound::expr_ptr b;
        bind_error be;
        if (!bind_expression(sql, rel, bcx, std::nullopt, b, be, expression_kind::check))
            return std::nullopt;
        return b->type.oid;
    };
    cx.view_updatable = [this, cat](const std::shared_ptr<const relation_desc>& v, std::vector<bool>& columns) {
        bind_context bcx = binding(*cat);
        if (const schema_desc* sc = cat->schema(v->schema))
            bcx.search_path.insert(bcx.search_path.begin(), sc->name);
        return view_updatability(v, bcx, columns);
    };
    cx.view_refs = [this, cat](const std::shared_ptr<const relation_desc>& v) {
        bind_context bcx = binding(*cat);
        bcx.superuser = true;   // what the view reads, whoever reads pg_depend
        if (const schema_desc* sc = cat->schema(v->schema))
            bcx.search_path.insert(bcx.search_path.begin(), sc->name);
        return view_references(*v, bcx);
    };
    cx.cursors = [this] {
        std::vector<cursor_activity> out;
        for (const auto& [name, c] : m_cursors)
            out.push_back({name, c.statement, c.hold, false, c.scroll, c.created});
        return out;
    };
    if (m_cluster)
        cx.global = m_cluster->global_view();
    if (m_engine.ready() && !m_engine.mirror())
        cx.txns = &m_engine.txns();
    cx.locks = m_engine.locks_if();
    cx.rel_stats = &m_engine.rel_stats();
    if (m_engine.mirror())
        cx.replayed = m_engine.store().latest().at().lsn;
    cx.slots = [this, g = cx.global] {
        std::vector<system_row> out;
        const database_desc* d = g ? g->database(m_database) : nullptr;
        const auto t = [](std::string v) { return std::optional<std::string>(std::move(v)); };
        const auto b = [](bool v) { return std::optional<std::string>(v ? "t" : "f"); };
        const logical_log& log = m_engine.logical();
        for (const auto& [n, s] : log.slots())
        {
            // The log no longer reaching back to it: Postgres' wal_status "lost" with its reason.
            const bool lost = log.lost(s);
            out.push_back({t(n), t(s.plugin), t("logical"), d ? t(std::to_string(d->id)) : std::nullopt, t(m_database),
                           b(s.temporary), b(s.active_pid != 0),
                           s.active_pid ? t(std::to_string(s.active_pid)) : std::nullopt, std::nullopt, std::nullopt,
                           t(pg::format_lsn(s.restart)), t(pg::format_lsn(s.confirmed)), t(lost ? "lost" : "reserved"),
                           std::nullopt, b(s.two_phase), std::nullopt, std::nullopt, b(false),
                           lost ? t("wal_removed") : std::nullopt, b(s.failover), b(false), std::nullopt});
        }
        return out;
    };
    cx.slot_stats = [this] {
        std::vector<system_row> out;
        const auto u = [](uint64_t v) { return std::optional<std::string>(std::to_string(v)); };
        for (const auto& [n, s] : m_engine.logical().slots())
        {
            const replication_slot::counts& c = s.stats;
            std::optional<std::string> reset;
            if (c.reset_us)
            {
                datum d{};
                d.i64 = c.reset_us;
                to_text({types::timestamptz, -1}, d, reset.emplace(), nullptr);
            }
            // A transaction past the memory bound is the bound exceeded once: spilled or streamed.
            out.push_back({n, u(c.spill_txns), u(c.spill_count), u(c.spill_bytes), u(c.stream_txns), u(c.stream_count),
                           u(c.stream_bytes), u(c.spill_txns + c.stream_txns), u(c.total_txns), u(c.total_bytes), u(0),
                           std::nullopt, std::move(reset)});
        }
        return out;
    };
    cx.senders = [this] {
        std::vector<sender_activity> out;
        for (const walsender* w : m_engine.logical().senders())
        {
            const walsender::options& o = w->opts();
            const walsender::state& st = w->progress();
            out.push_back({o.pid, o.user, o.application, o.client, o.port, st.start_us, st.reply_us, !w->caught_up(),
                           st.sent, st.write, st.flush, st.apply});
        }
        return out;
    };
    if (m_cluster)
    {
        cluster_host* c = m_cluster;
        const bool su = p.superuser;
        const std::string user = cx.user;
        cx.backends = [c] { return c->backends(); };
        cx.signal = [c, user, su](uint32_t pid, bool terminate) { return c->signal_backend(pid, terminate, user, su); };
        cx.databases = [c] { return c->database_stats(); };
        cx.lock_rows = [c] { return c->lock_rows(); };
    }
    else
    {
        // A session outside a runtime: its own database alone.
        cx.databases = [this] { return std::vector<database_activity>{activity_of(m_database, m_engine)}; };
        cx.lock_rows = [this, g = cx.global] {
            std::vector<system_row> out;
            const database_desc* d = g ? g->database(m_database) : nullptr;
            lock_rows_of(m_engine, d ? d->id : 16384, {}, out);
            return out;
        };
    }
    return cx;
}

principal db_session::who(const catalog_view& cat) const
{
    // Only who signed in carries --users' admin; a role set since is judged by what it is.
    const auto g = m_cluster ? m_cluster->global_view() : nullptr;
    const catalog_view& rc = role_catalog(cat, g.get());
    principal p = principal_of(rc, current_user(), m_role.empty() && m_auth.empty() && m_superuser, &m_engine.accounts(),
                               own_groups());
    add_database_owner(p, rc, m_database);
    return p;
}

db_error db_session::set_role(bool authorization, std::string value)
{
    keep_gucs_at_begin();
    if (value == "none" || value == "default" || value.empty())
        value.clear();
    auto cat = catalog_for_statement();
    if (!cat)
        return db_error{"57P03", "the database system is starting up"};
    const auto g = m_cluster ? m_cluster->global_view() : nullptr;
    const catalog_view& rc = role_catalog(*cat, g.get());
    if (!value.empty())
    {
        bool exists = value == bootstrap_role || rc.role(value);
        for (const account_role& a : m_engine.accounts())
            exists = exists || a.name == value;
        // A setting's value that names no role: 22023, as check_role does.
        if (!exists)
            return db_error{"22023", "role \"" + value + "\" does not exist"};
    }
    if (authorization)
    {
        // Only a superuser who signed in may become another session user, as in Postgres.
        if (!m_superuser && !value.empty() && value != m_user)
            return db_error{"42501", "permission denied to set session authorization \"" + value + "\""};
        m_auth = value == m_user ? std::string() : value;
        m_role.clear();
        m_gucs["session_authorization"] = session_user();
    }
    else
    {
        const std::vector<std::string>* groups = m_auth.empty() ? m_groups.get() : nullptr;
        const principal s = principal_of(rc, session_user(), m_auth.empty() && m_superuser, &m_engine.accounts(), groups);
        if (!value.empty() && !s.superuser && !member_of(rc, session_user(), value, false, groups))
            return db_error{"42501", "permission denied to set role \"" + value + "\""};
        m_role = value;
        m_gucs["role"] = value.empty() ? "none" : value;
    }
    m_gucs["is_superuser"] = who(*cat).superuser ? "on" : "off";
    gucs_changed();
    return {};
}

bind_context db_session::binding(const catalog_view& cat, std::vector<type_oid> params) const
{
    bind_context cx;
    cx.catalog = &cat;
    cx.routines = m_engine.options().routines;
    cx.search_path = path_as_set();
    // The temporary schema is searched first for relations unless search_path places it, as Postgres does.
    if (!m_temp_name.empty() &&
        std::find(cx.search_path.begin(), cx.search_path.end(), m_temp_name) == cx.search_path.end())
        cx.search_path.insert(cx.search_path.begin(), m_temp_name);
    cx.temp_schema = m_temp_name;
    cx.who = who(cat);
    cx.user = current_user();
    cx.superuser = cx.who.superuser;
    cx.session_user = session_user();
    cx.database_name = m_database.empty() ? "postgres" : m_database;
    cx.accounts = m_engine.accounts_held();
    if (own_groups())
        cx.groups = m_groups;
    cx.row_security = setting("row_security") == "on";
    cx.mysql = m_mysql;
    cx.mysql_full_group_by = m_mysql_full_group_by;
    cx.fk_checks = !m_mysql || m_fk_checks;
    cx.ci_literals = m_mysql && m_ci_literals;
    if (m_cluster)
        cx.global = m_cluster->global_view();
    cx.param_types = std::move(params);
    cx.time_zone = &m_zone;
    return cx;
}

plan_options db_session::planning(const bind_context& cx) const
{
    plan_options o;
    o.bind = &cx;
    o.time_zone = &m_zone;
    const auto on = [&](const char* g) { return setting(g) != "off"; };
    o.enable_hashjoin = on("enable_hashjoin");
    o.enable_mergejoin = on("enable_mergejoin");
    o.enable_nestloop = on("enable_nestloop");
    o.enable_seqscan = on("enable_seqscan");
    o.enable_indexscan = on("enable_indexscan");
    o.enable_sort = on("enable_sort");
    o.enable_hashagg = on("enable_hashagg");
    return o;
}

void db_session::apply_role_settings()
{
    m_role_settings_done = true;
    auto cat = m_cluster ? m_cluster->global_view() : m_engine.catalog_now();
    const role_desc* r = cat ? cat->role(m_user) : nullptr;
    if (!r)
        return;
    // ALTER ROLE ... SET is the role's default: what the startup or a SET already changed keeps its value.
    const auto& defaults = default_gucs();
    for (const std::string& c : r->config)
    {
        const size_t eq = c.find('=');
        if (eq == std::string::npos)
            continue;
        const std::string name = lower(c.substr(0, eq));
        const auto d = defaults.find(name);
        const auto now = m_gucs.find(name);
        if (now != m_gucs.end() && (d == defaults.end() || now->second != d->second))
            continue;
        if (set_guc(name, c.substr(eq + 1)).sqlstate.empty())
            m_reset[name] = m_gucs[name];
    }
}

bool db_session::parse_one(std::string_view sql, std::vector<ast::statement_ptr>& out, pg::sql_error& err)
{
    if (!m_role_settings_done)
        apply_role_settings();
    ast::parse_error pe;
    const bool ok = ast::parse(sql, out, pe, m_parse);
    for (const auto& w : pe.warnings)
        if (m_out)
            say(pg::sql_error{"22P06", w.message, "", w.hint, w.position, {}, true});
    for (const auto& [name, cut] : pe.truncated)
        notice(db_error{"42622", "identifier \"" + name + "\" will be truncated to \"" + cut + "\""});
    if (!ok)
    {
        err = pg::sql_error{};
        err.sqlstate = pe.sqlstate.empty() ? "42601" : pe.sqlstate;
        err.message = pe.message;
        err.hint = pe.hint;
        err.detail = pe.detail;
        err.position = pe.position;
        return false;
    }
    return true;
}

// ── a simple query ──────────────────────────────────────────────────────────

void db_session::run(std::string_view sql, pg::result_sink& out, const plan_text* lifted)
{
    m_out = &out;
    m_cancel = m_cancel_deadline = false;
    m_query.assign(sql);
    m_query_start = pg_now_us();
    if (!m_engine.ready())
    {
        if (!m_engine.failure().empty())
        {
            pg::sql_error e;
            e.sqlstate = "58030";
            e.message = m_engine.failure();
            out.error(e);
            out.finished();
            return;
        }
        // The catalog is still being read at start: the query runs once it is.
        std::string text(sql);
        std::weak_ptr<bool> alive = m_alive;
        m_engine.when_ready([this, alive, text, &out] {
            if (!alive.expired())
                run(text, out);
        });
        return;
    }
    m_stmts.clear();
    m_query_text.assign(sql);
    m_lift_seen.reset();
    m_lift_text = lifted;
    m_lift_keeps_text = true;
    if (lifted && run_lifted(*lifted))
        return;
    pg::sql_error err;
    if (!parse_one(sql, m_stmts, err))
    {
        if (m_explicit)
            m_failed = true;
        out.error(err);
        out.finished();
        return;
    }
    if (m_stmts.empty())
    {
        out.empty();
        out.finished();
        return;
    }
    m_at = 0;
    next();
}

bool db_session::read_through_leader(ast::stmt_kind kind, std::function<void(db_error)> go)
{
    using K = ast::stmt_kind;
    if (std::exchange(m_leader_read, false))
        return false;
    replicated_log* r = m_engine.options().replicated;
    if (!r || (kind != K::select && kind != K::copy && kind != K::explain && kind != K::execute && kind != K::do_ &&
               kind != K::fetch && kind != K::declare_cursor))
        return false;
    const auto it = m_gucs.find("socketley.read");
    if (it == m_gucs.end() || it->second != "leader")
        return false;
    // A transaction that holds its snapshot already reads at it, whatever commits after.
    if (m_txn && m_txn->level() != isolation::read_committed && m_txn->snapshot_ts())
        return false;
    std::weak_ptr<bool> alive = m_alive;
    r->read_index([this, alive, go = std::move(go)](bool ok) {
        if (alive.expired())
            return;
        if (!ok)
            return go(db_error{"40001", "could not serialize access: this node could not learn its database's leader's "
                                        "commit index for socketley.read = 'leader'; try again"});
        m_leader_read = true;
        go({});
    });
    return true;
}

void db_session::next()
{
    if (m_at >= m_stmts.size())
        return finish_query();
    const ast::statement& s = *m_stmts[m_at];
    std::weak_ptr<bool> alive = m_alive;
    if (read_through_leader(s.kind, [this, alive](db_error e) {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
                return statement_done(e, {});
            next();
        }))
        return;
    run_statement(s, [this, alive](db_error e, std::string tag) {
        if (alive.expired())
            return;
        statement_done(e, std::move(tag));
    });
}

namespace
{

bool same_range(const key_range& a, const key_range& b)
{
    const auto bound = [](const std::optional<key_bound>& x, const std::optional<key_bound>& y) {
        return x.has_value() == y.has_value() &&
               (!x || (x->columns.size() == y->columns.size() && x->inclusive == y->inclusive));
    };
    if (!bound(a.lower, b.lower) || !bound(a.upper, b.upper) || a.desc != b.desc || a.prefix != b.prefix ||
        a.lists.size() != b.lists.size())
        return false;
    for (size_t i = 0; i < a.lists.size(); ++i)
        if (a.lists[i].at != b.lists[i].at || a.lists[i].rows.size() != b.lists[i].rows.size() ||
            a.lists[i].array.has_value() != b.lists[i].array.has_value())
            return false;
    return true;
}

bool reads_param(const program& p)
{
    for (const instruction& i : p.code)
        if (i.op == opcode::param)
            return true;
    return false;
}

// Sort, group, DISTINCT ON and window keys hold no lifted value (sql_lex keeps those places' literals): one that reads
// a parameter is a value lifted from a place that was no value's.
bool same_keys(const std::vector<sort_key>& a, const std::vector<sort_key>& b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (a[i].desc != b[i].desc || a[i].nulls_first != b[i].nulls_first || reads_param(b[i].expr))
            return false;
    return true;
}

// Whether two plans of one statement are the same plan but for their values: the nodes, the trees and indexes they
// read, the ranges' shapes, the columns, the keys.
bool same_nodes(const node& a, const node& b)
{
    if (a.kind != b.kind || a.label != b.label || a.children.size() != b.children.size() ||
        a.details.size() != b.details.size() || a.out != b.out)
        return false;
    switch (a.kind)
    {
    case node_kind::scan:
    {
        const auto& x = static_cast<const scan_node&>(a);
        const auto& y = static_cast<const scan_node&>(b);
        if (x.tree != y.tree || x.point != y.point || x.reverse != y.reverse || x.columns != y.columns ||
            x.filter.has_value() != y.filter.has_value() || x.yield_at != y.yield_at || !same_range(x.range, y.range))
            return false;
        break;
    }
    case node_kind::index_scan:
    {
        const auto& x = static_cast<const index_scan_node&>(a);
        const auto& y = static_cast<const index_scan_node&>(b);
        if (x.index != y.index || x.table != y.table || x.index_only != y.index_only || x.key_only != y.key_only ||
            x.reverse != y.reverse || x.columns != y.columns || x.filter.has_value() != y.filter.has_value() ||
            x.yield_at != y.yield_at || !same_range(x.range, y.range))
            return false;
        break;
    }
    case node_kind::gin_scan:
    {
        const auto& x = static_cast<const gin_scan_node&>(a);
        const auto& y = static_cast<const gin_scan_node&>(b);
        if (x.table != y.table || x.conds.size() != y.conds.size() || x.arm_end != y.arm_end ||
            x.arm_trees.size() != y.arm_trees.size() || x.columns != y.columns)
            return false;
        for (size_t i = 0; i < x.conds.size(); ++i)
            if (x.conds[i].index != y.conds[i].index || x.conds[i].part != y.conds[i].part ||
                x.conds[i].op != y.conds[i].op || x.conds[i].type != y.conds[i].type)
                return false;
        for (size_t i = 0; i < x.arm_trees.size(); ++i)
            if (x.arm_trees[i].has_value() != y.arm_trees[i].has_value() ||
                (x.arm_trees[i] && (x.arm_trees[i]->tree != y.arm_trees[i]->tree ||
                                    !same_range(x.arm_trees[i]->range, y.arm_trees[i]->range))))
                return false;
        break;
    }
    case node_kind::vector_scan:
    {
        const auto& x = static_cast<const vector_scan_node&>(a);
        const auto& y = static_cast<const vector_scan_node&>(b);
        if (x.index != y.index || x.table != y.table || x.columns != y.columns)
            return false;
        break;
    }
    case node_kind::values:
        if (static_cast<const values_node&>(a).rows.size() != static_cast<const values_node&>(b).rows.size())
            return false;
        break;
    case node_kind::sort:
    case node_kind::top_n:
        if (!same_keys(static_cast<const sort_node&>(a).keys, static_cast<const sort_node&>(b).keys))
            return false;
        break;
    case node_kind::unique:
        if (!same_keys(static_cast<const unique_node&>(a).on, static_cast<const unique_node&>(b).on))
            return false;
        break;
    case node_kind::hash_agg:
    case node_kind::sort_agg:
    {
        const auto& x = static_cast<const aggregate_node&>(a);
        const auto& y = static_cast<const aggregate_node&>(b);
        if (x.keys.size() != y.keys.size() || x.grouping_sets != y.grouping_sets)
            return false;
        for (const program& k : y.keys)
            if (reads_param(k))
                return false;
        break;
    }
    case node_kind::window:
    {
        const auto& x = static_cast<const window_node&>(a);
        const auto& y = static_cast<const window_node&>(b);
        if (x.windows.size() != y.windows.size() || x.calls.size() != y.calls.size())
            return false;
        for (size_t i = 0; i < x.windows.size(); ++i)
        {
            const window_spec& u = x.windows[i];
            const window_spec& v = y.windows[i];
            if (u.partition.size() != v.partition.size() || !same_keys(u.order, v.order) ||
                u.frame_mode != v.frame_mode || u.start.k != v.start.k || u.end.k != v.end.k || u.excl != v.excl)
                return false;
            for (const program& k : v.partition)
                if (reads_param(k))
                    return false;
        }
        break;
    }
    default: break;
    }
    for (size_t i = 0; i < a.children.size(); ++i)
        if (!same_nodes(*a.children[i], *b.children[i]))
            return false;
    return true;
}

bool same_plan(const plan& a, const plan& b)
{
    if (a.tag != b.tag || a.names != b.names || a.types != b.types || a.writes != b.writes ||
        a.writes_temp != b.writes_temp || a.unpopulated != b.unpopulated || a.subplans.size() != b.subplans.size() ||
        a.first != b.first || a.after != b.after || a.before_statement.size() != b.before_statement.size() ||
        a.after_statement.size() != b.after_statement.size() || !a.root || !b.root || !same_nodes(*a.root, *b.root))
        return false;
    for (size_t i = 0; i < a.subplans.size(); ++i)
        if (!same_nodes(*a.subplans[i], *b.subplans[i]))
            return false;
    return true;
}

}   // namespace

bool db_session::run_lifted(const plan_text& pt)
{
    if (m_failed || !m_cat_changes.empty() || (!m_txn && deferred(m_next_txn)) ||
        (m_txn && m_txn->awaits_safe_snapshot()))
        return false;
    auto cat = catalog_for_statement();
    if (cat != m_engine.catalog_now())
        return false;
    std::string key = plan_key(binding(*cat), {});
    key += '\1';
    key += pt.key;
    key += '\0';
    key += pt.classes;
    auto e = std::static_pointer_cast<lifted_plan>(m_engine.cached_plan(key, cat.get()));
    if (!e)
    {
        // Its first sighting: noted, and run by the plan of its own text, which is not kept.
        m_engine.cache_plan(std::move(key), cat, std::make_shared<lifted_plan>());
        m_lift_keeps_text = false;
        return false;
    }
    if (e->refused)
        return false;
    m_lift_keeps_text = false;
    if (!e->generic)
    {
        m_lift_seen = std::move(e);
        return false;
    }
    const prepared& g = *e->generic;
    // socketley.debug_move's reads move from the statement's own path.
    if (m_engine.mirror() && (!runs_on_mirror(*g.ast[0]) || guc("socketley.debug_move") != "none"))
        return false;
    // The unnamed portal of the last lifted run, unless a run still holds it.
    if (!m_lift_portal || m_lift_portal.use_count() > 1)
        m_lift_portal = std::make_shared<portal_state>();
    portal_state& ps = *m_lift_portal;
    ps.st = e->generic;
    ps.args.clear();
    ps.params.clear();
    ps.running.reset();
    ps.done = false;
    const size_t n = pt.classes.size();
    m_lift_values.resize(n);
    for (size_t i = 0; i < n; ++i)
        m_lift_values[i] = pg::text_value{false, pt.values[i]};
    // A value that does not read as its parameter's type gets its error from its own text's plan, positioned there.
    pg::sql_error err;
    if (!param_values(*ps.st, m_lift_values, ps.args, ps.params, err))
        return false;
    lifted_go();
    return true;
}

void db_session::lifted_go()
{
    std::weak_ptr<bool> alive = m_alive;
    std::shared_ptr<portal_state> ps = m_lift_portal;
    if (read_through_leader(ps->st->ast[0]->kind, [this, alive](db_error e) {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
                return statement_done(e, {});
            lifted_go();
        }))
        return;
    m_at = 0;
    run_plan_portal(std::move(ps), 0, *m_out, alive,
                    [this, alive](db_error e, std::string tag) {
                        if (alive.expired())
                            return;
                        statement_done(e, std::move(tag));
                    },
                    [] {}, true);
}

void db_session::lift_compare(const prepared& literal)
{
    auto e = std::move(m_lift_seen);
    const plan_text& pt = *m_lift_text;
    auto g = std::make_shared<prepared>();
    g->sql = pt.key;
    g->runs_plan = true;
    for (const char c : pt.classes)
        g->client_types.push_back(c == 'i' ? types::int4 : c == 'l' ? types::int8 : c == 'n' ? types::numeric : 0);
    pg::sql_error err;
    bool same = parse_one(g->sql, g->ast, err) && g->ast.size() == 1 && g->ast[0]->kind == m_stmts[0]->kind &&
                (g->ast[0]->kind != ast::stmt_kind::select || !runs_as_call(*g->ast[0])) && plan_prepared(*g, err) && g->fold_error.sqlstate.empty() &&
                g->shape.rows == literal.shape.rows && g->shape.columns.size() == literal.shape.columns.size() &&
                g->shape.param_types.size() == pt.classes.size() && literal.p && g->p && same_plan(*literal.p, *g->p);
    for (size_t i = 0; same && i < literal.shape.columns.size(); ++i)
    {
        const pg::column& a = literal.shape.columns[i];
        const pg::column& b = g->shape.columns[i];
        same = a.name == b.name && a.type_oid == b.type_oid && a.type_len == b.type_len && a.type_mod == b.type_mod &&
               a.table_oid == b.table_oid && a.table_column == b.table_column;
    }
    // A string's parameter takes the type its place gives it; one left unknown has none to read the value as.
    for (size_t i = 0; same && i < pt.classes.size(); ++i)
        same = g->shape.param_types[i] != 0 && g->shape.param_types[i] != types::unknown;
    if (same)
        e->generic = std::move(g);
    else
        e->refused = true;
}

void db_session::statement_done(const db_error& e, std::string tag)
{
    m_work.reset();
    if (!e.sqlstate.empty())
    {
        m_out->error(to_pg(e));
        // The rest of the query does not run; the implicit transaction rolls back, an explicit one stays failed.
        if (m_explicit)
            m_failed = true;
        pg::result_sink* out = m_out;
        end_implicit(false, [out](db_error) { out->finished(); });
        return;
    }
    if (!tag.empty())
        m_out->complete(tag);
    ++m_at;
    next();
}

void db_session::finish_query()
{
    pg::result_sink* out = m_out;
    end_implicit(true, [out](db_error e) {
        if (!e.sqlstate.empty())
            out->error(to_pg(e));
        out->finished();
    });
}

void db_session::run_statement(const ast::statement& s, std::function<void(db_error, std::string)> done)
{
    using K = ast::stmt_kind;
    if (m_failed && s.kind != K::transaction)
        return done(failed_block(), {});
    if (m_engine.mirror() && !runs_on_mirror(s))
        return done(owner_needed("a statement that writes"), {});
    // READ ONLY DEFERRABLE: the first statement that reads waits for its safe snapshot.
    const bool reads = s.kind != K::transaction && s.kind != K::set && s.kind != K::reset && s.kind != K::show &&
                       s.kind != K::wait;
    // socketley.debug_move: a reading statement on a mirror moves its session, as a page only the owner holds does.
    if (reads && m_engine.mirror() && setting("socketley.debug_move") != "none")
        return done(owner_needed("socketley.debug_move"), {});
    if (reads && !m_txn && deferred(m_next_txn))
        if (db_error e = ensure_txn(); !e.sqlstate.empty())
            return done(e, {});
    if (reads && m_txn && m_txn->awaits_safe_snapshot())
        return m_txn->safe_snapshot([this, alive = std::weak_ptr<bool>(m_alive), &s, done = std::move(done)](db_error e) {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
                return done(e, {});
            run_statement(s, std::move(done));
        });
    if (s.kind == K::select && runs_as_call(s))
        return run_call(s, std::move(done));
    switch (s.kind)
    {
    case K::select:
    case K::insert:
    case K::update:
    case K::delete_:
    {
        auto cat = catalog_for_statement();
        bind_context cx = binding(*cat);
        // A query string of this one statement, under the committed catalog: its plan may be one made before.
        std::string key;
        if (m_stmts.size() == 1 && m_cat_changes.empty() && cat == m_engine.catalog_now())
        {
            key = plan_key(cx);
            if (auto hit = std::static_pointer_cast<prepared>(m_engine.cached_plan(key, cat.get())))
                return run_query(std::move(hit), {}, *m_out, true, 0, std::move(done));
        }
        auto p = std::make_shared<prepared>();
        p->runs_plan = true;
        p->borrowed = &s;
        // Its own text among the query's statements, which another shard's run of a range of it parses again.
        if (s.loc < m_query_text.size() && s.len)
            p->sql = m_query_text.substr(s.loc, s.len);
        // The tree is the simple query's; it is borrowed for the statement's binding, never freed here.
        pg::sql_error err;
        bind_error be;
        if (!db::bind(s, cx, p->q, be))
            return done(failed(be), {});
        p->p = std::make_shared<plan>();
        plan_error pe;
        if (!make_plan(*p->q, planning(cx), *p->p, pe))
            return done(failed(pe), {});
        p->made_at = cat;
        if (!shape_of(*p, err))
            return done(db_error{err.sqlstate, err.message}, {});
        // The simple query's own statement, by its lifted key: compared, and its full text's plan not kept.
        const bool own = !key.empty() && m_lift_text && &s == m_stmts[0].get();
        if (own && m_lift_seen)
            lift_compare(*p);
        if (!key.empty() && (!own || m_lift_keeps_text))
        {
            // Kept, its tree with it: the bound query points into the tree.
            p->ast.push_back(std::move(m_stmts[0]));
            m_engine.cache_plan(std::move(key), cat, p);
        }
        return run_query(p, {}, *m_out, true, 0, std::move(done));
    }
    case K::transaction: return run_transaction(s, std::move(done));
    case K::set:
    case K::reset: return run_set(s, std::move(done));
    case K::show: return run_show(s, std::move(done));
    case K::explain: return run_explain(s, std::move(done));
    case K::vacuum: return run_vacuum(s, std::move(done));
    case K::lock: return run_lock(s, std::move(done));
    case K::wait: return run_wait(static_cast<const ast::wait_statement&>(s), std::move(done));
    case K::checkpoint:
    {
        // ExecCheckpoint: its options first, every checkpoint is one that waits for its pages.
        for (const ast::option& o : static_cast<const ast::checkpoint_statement&>(s).options)
        {
            db_error oe;
            if (o.name == "mode")
            {
                const std::string v = o.k == ast::option::kind::none ? std::string() : o.value;
                if (o.k == ast::option::kind::none)
                    oe = db_error{"42601", "mode requires a parameter"};
                else if (v != "fast" && v != "spread")
                    oe = db_error{"42601", "unrecognized value for CHECKPOINT option \"mode\": \"" + v + "\""};
            }
            else if (o.name == "flush_unlogged")
            {
                std::string v = o.value;
                for (char& c : v)
                    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                if (o.k != ast::option::kind::none && v != "true" && v != "on" && v != "1" && v != "false" &&
                    v != "off" && v != "0")
                    oe = db_error{"42601", "flush_unlogged requires a Boolean value"};
            }
            else
            {
                oe = db_error{"42601", "unrecognized CHECKPOINT option \"" + o.name + "\""};
                oe.position = o.loc + 1;
            }
            if (!oe.sqlstate.empty())
            {
                if (o.name == "mode" && o.k != ast::option::kind::none)
                    oe.position = o.loc + 1;
                return done(oe, {});
            }
        }
        // A superuser's, as pg_checkpoint is no role here; the database's pages, as its shard owns them.
        if (!who(*catalog_for_statement()).superuser)
            return done(db_error{"42501", "permission denied to execute CHECKPOINT command",
                                 "Only roles with privileges of the \"pg_checkpoint\" role may execute this command."},
                        {});
        return m_engine.store().checkpoint_after([done](bool ok) {
            if (!ok)
                return done(db_error{"58030", "could not complete the checkpoint: the disk refused a write"}, {});
            done({}, "CHECKPOINT");
        });
    }
    case K::copy: return run_copy(s, std::move(done));
    case K::set_constraints: return run_set_constraints(s, std::move(done));
    case K::listen:
    case K::notify:
    {
        if (db_error e = ensure_txn(); !e.sqlstate.empty())
            return done(e, {});
        if (s.kind == K::notify)
        {
            const auto& n = static_cast<const ast::notify_statement&>(s);
            db_error e;
            if (!m_notes.notify(n.channel, n.payload, e))
                return done(e, {});
            return done({}, "NOTIFY");
        }
        const auto& l = static_cast<const ast::listen_statement&>(s);
        if (l.unlisten)
            m_notes.unlisten(l.channel);
        else
            m_notes.listen(l.channel);
        return done({}, l.unlisten ? "UNLISTEN" : "LISTEN");
    }
    case K::discard:
    {
        // DiscardCommand: ALL is PLANS, SEQUENCES and TEMP with the settings reset and the listening ended.
        const std::string what = static_cast<const ast::discard_statement&>(s).what;
        std::string tag = what;
        for (char& c : tag)
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        tag = "DISCARD " + tag;
        if (what == "all" && m_explicit)
            return done(db_error{"25001", "DISCARD ALL cannot run inside a transaction block"}, {});
        if (what == "all" || what == "plans")
        {
            m_prepared.clear();
            drop_portals();
        }
        if (what == "all")
        {
            m_cursors.clear();
            m_cursor_bytes = 0;
        }
        if (what == "all" || what == "sequences")
            m_seqs = session_sequences{};
        if (what == "all")
        {
            restore_gucs(m_reset);
            m_notes.unlisten("*");
        }
        if ((what == "all" || what == "temp") && !m_temp_name.empty())
        {
            m_on_commit.clear();
            return run_ddl_text("DROP SCHEMA IF EXISTS " + dq(m_temp_name) + " CASCADE",
                                [done, tag](db_error e) { done(e, e.sqlstate.empty() ? tag : std::string()); });
        }
        return done({}, tag);
    }
    case K::create_database:
        return run_create_database(s, std::move(done));
    case K::prepare:
        return run_sql_prepare(s, std::move(done));
    case K::execute:
        return run_sql_execute(s, std::move(done));
    case K::declare_cursor: return run_declare(s, std::move(done));
    case K::do_: return run_do(s, std::move(done));
    case K::call: return run_call(s, std::move(done));
    case K::fetch: return run_fetch(s, std::move(done));
    case K::close_cursor: return run_close(s, std::move(done));
    case K::deallocate:
    {
        const auto& d = static_cast<const ast::deallocate_statement&>(s);
        if (d.name.empty())
            m_prepared.clear();
        else if (!m_prepared.erase(d.name))
            return done(db_error{"26000", "prepared statement \"" + d.name + "\" does not exist"}, {});
        return done({}, d.name.empty() ? "DEALLOCATE ALL" : "DEALLOCATE");
    }
    default:
        if (s.kind == K::drop && static_cast<const ast::drop_statement&>(s).object == "database")
            return run_drop_database(s, std::move(done));
        if (s.kind == K::create_table)
            if (const auto& ct = static_cast<const ast::create_table_statement&>(s); ct.as_query || ct.as_execute)
                return run_ctas(ct, std::move(done));
        if (is_ddl(s.kind))
            return run_ddl(s, std::move(done));
        return done(db_error{"0A000", "this statement is not supported yet"}, {});
    }
}

bool db_session::shape_of(prepared& p, pg::sql_error&)
{
    p.shape = {};
    for (const type_ref& t : p.p->params)
        p.shape.param_types.push_back(t.oid);
    size_t i = 0;
    const bool rows = p.q->cmd == query::command::select || p.q->cmd == query::command::values;
    const std::vector<target_entry>& targets = rows ? p.q->targets : p.q->returning;
    p.shape.rows = rows || !p.q->returning.empty();
    for (const target_entry& t : targets)
    {
        if (t.junk)
            continue;
        pg::column c;
        c.name = i < p.p->names.size() ? p.p->names[i] : t.name;
        const type_ref ty = i < p.p->types.size() ? p.p->types[i] : t.e->type;
        c.type_oid = ty.oid == types::unknown ? types::text : ty.oid;
        const type_info* info = type_of(c.type_oid);
        c.type_len = info ? info->length : -1;
        c.type_mod = ty.typmod;
        c.table_oid = t.source_table;
        c.table_column = static_cast<uint16_t>(t.source_column);
        p.shape.columns.push_back(std::move(c));
        ++i;
    }
    return true;
}

db_error db_session::replanned(std::shared_ptr<prepared>& p, std::shared_ptr<const catalog_view> cat, bool shown)
{
    auto np = std::make_shared<prepared>();
    np->sql = p->sql;
    np->client_types = p->client_types;
    np->runs_plan = p->runs_plan;
    np->analyze = p->analyze;
    np->borrowed = p->tree();
    if (db_error e = replan(*np, std::move(cat)); !e.sqlstate.empty())
        return e;
    pg::sql_error se;
    if (!shape_of(*np, se) || (shown && !same_columns(p->shape.columns, np->shape.columns)))
        return {"0A000", "cached plan must not change result type"};
    np->was = std::move(p);
    p = std::move(np);
    return {};
}

db_error db_session::replan(prepared& p, std::shared_ptr<const catalog_view> cat)
{
    bind_context cx = binding(*cat, p.client_types);
    bind_error be;
    std::unique_ptr<query> q;
    if (!db::bind(*p.tree(), cx, q, be))
        return failed(be);
    auto np = std::make_shared<plan>();
    plan_error pe;
    if (!make_plan(*q, planning(cx), *np, pe))
        return failed(pe);
    p.q = std::move(q);
    p.p = std::move(np);
    p.made_at = std::move(cat);
    return {};
}

void db_session::run_query(std::shared_ptr<prepared> p, std::vector<std::pair<datum, bool>> params, pg::result_sink& out,
                           bool send_columns, uint32_t max_rows, std::function<void(db_error, std::string)> done,
                           std::function<void()> parked, std::function<void(work&)> prepare)
{
    m_advisory.reset();
    if (db_error e = ensure_txn(); !e.sqlstate.empty())
        return done(e, {});
    // A plan made before the catalog changed is made again (a prepared statement over a table altered since).
    auto cat = catalog_for_reading();
    if (p->made_at != cat && p->tree())
    {
        // Columns already described may not change, as Postgres refuses each run of such a statement.
        auto np = p;
        if (db_error e = replanned(np, cat, !send_columns); !e.sqlstate.empty())
            return done(e, {});
        p->q = std::move(np->q);
        p->p = std::move(np->p);
        p->made_at = std::move(np->made_at);
        p->shape = std::move(np->shape);
    }
    if (p->q && (p->q->cmd == query::command::insert || p->q->cmd == query::command::update))
        if (db_error e = room_to_write(); !e.sqlstate.empty())
        {
            m_txn->abort_with(e);
            return done(e, {});
        }
    // BEFORE STATEMENT triggers run first, then the statement as if it came now.
    if (p->p && !p->p->before_statement.empty() && std::exchange(m_before_fired, nullptr) != p->p.get())
    {
        auto evs = std::make_shared<std::vector<trigger_event>>(p->p->before_statement);
        auto held = std::make_shared<std::vector<std::pair<datum, bool>>>(std::move(params));
        auto saved = std::make_shared<std::unique_ptr<work>>(std::move(m_work));
        std::weak_ptr<bool> alive = m_alive;
        pg::result_sink* to = &out;
        // COPY FROM's data, which the client sends from its CopyInResponse on, waits for the statement's run.
        const bool outer = !std::exchange(m_copy_hold.on, true);
        return fire_triggers(evs, 0, [this, alive, p, held, saved, to, send_columns, max_rows, done, parked, prepare,
                                      outer](db_error e) {
            if (alive.expired())
                return;
            m_work = std::move(*saved);
            if (!outer)
                return finish_before(e, p, held, to, send_columns, max_rows, done, parked, prepare);
            m_copy_hold.on = false;
            auto data = std::make_shared<copy_held>(std::exchange(m_copy_hold, {}));
            auto with_data = [prepare, data](work& w) {
                if (prepare)
                    prepare(w);
                w.copy_pending = std::move(data->bytes);
                w.copy_ended = data->ended;
                w.copy_failed = std::move(data->failed);
            };
            finish_before(e, p, held, to, send_columns, max_rows, done, parked, with_data);
        });
    }
    m_work = std::make_unique<work>();
    work& w = *m_work;
    w.p = p;
    w.keep = p->p;
    w.announce = send_columns ? &out : nullptr;
    w.out.to = &out;
    w.out.tz = &m_zone;
    w.out.cat = cat.get();
    w.out.path = binding(*cat).search_path;
    if (m_cluster)
        w.out.global = m_cluster->global_view();
    w.out.accounts = m_engine.accounts_held();
    w.out.globals.global = w.out.global.get();
    w.out.globals.accounts = w.out.accounts.get();
    w.out.globals.database = m_database;
    w.out.limit = max_rows;
    w.out.parked = std::move(parked);
    w.out.encoded = m_fragment ? &m_fragment->rows : nullptr;
    w.done = std::move(done);
    if (prepare)
        prepare(w);
    // The tables first, in the modes Postgres takes for them, so a concurrent DROP or ALTER waits for this one.
    std::map<tree_id, table_mode> locks;
    tables_of(*w.keep->root, locks);
    for (const auto& s : w.keep->subplans)
        tables_of(*s, locks);
    auto order = std::make_shared<std::vector<std::pair<tree_id, table_mode>>>(locks.begin(), locks.end());
    std::weak_ptr<bool> alive = m_alive;
    auto params_held = std::make_shared<std::vector<std::pair<datum, bool>>>(std::move(params));
    // The steps hold themselves weakly; a lock wait's callback holds them while it waits.
    auto step = std::make_shared<std::function<void(size_t)>>();
    std::weak_ptr<std::function<void(size_t)>> weak_step = step;
    *step = [this, alive, order, params_held, weak_step](size_t i) {
        if (alive.expired() || !m_work)
            return;
        work& w = *m_work;
        if (i < order->size())
        {
            auto step = weak_step.lock();
            m_txn->lock_table((*order)[i].first, (*order)[i].second, lock_wait::block, [this, alive, step, i](db_error e) {
                if (alive.expired() || !m_work)
                    return;
                if (!e.sqlstate.empty())
                {
                    m_txn->abort_with(e);
                    auto d = std::move(m_work->done);
                    return d(e, {});
                }
                (*step)(i + 1);
            });
            return;
        }
        // A DDL that committed while this statement bound or waited for its tables: bound again over the catalog it
        // left, as Postgres plans only once it holds its locks.
        if (m_engine.catalog_behind())
            return m_engine.catalog_changed([alive, step = weak_step.lock(), i] {
                if (!alive.expired())
                    (*step)(i);
            });
        if (snapshot_catalog_owed())
            return read_snapshot_catalog([alive, step = weak_step.lock(), i] {
                if (!alive.expired())
                    (*step)(i);
            });
        if (auto cat = catalog_for_reading(); w.p->made_at != cat && w.p->tree())
        {
            if (db_error e = replanned(w.p, cat, !w.announce); !e.sqlstate.empty())
            {
                m_txn->abort_with(e);
                auto d = std::move(w.done);
                return d(e, {});
            }
            w.keep = w.p->p;
            w.out.cat = cat.get();
            w.out.path = binding(*cat).search_path;
            std::map<tree_id, table_mode> locks;
            tables_of(*w.keep->root, locks);
            for (const auto& s : w.keep->subplans)
                tables_of(*s, locks);
            order->assign(locks.begin(), locks.end());
            return (*weak_step.lock())(0);
        }
        if (w.announce && (w.p->shape.rows || !w.p->shape.columns.empty()))
            w.announce->columns(w.p->shape.columns);
        w.announce = nullptr;
        exec_options o;
        o.temp_dir = m_engine.options().temp_dir;
        o.io = m_engine.io();
        if (uint64_t wm = 0; size_setting(guc("work_mem"), wm) && wm)
            o.work_mem = wm;
        if (const double m = std::strtod(guc("hash_mem_multiplier").c_str(), nullptr); m >= 1)
            o.hash_mem = static_cast<uint64_t>(static_cast<double>(o.work_mem) * m);
        o.now_us = mono_us;
        o.analyze = w.p->analyze;
        // Without shards to run the ranges the split runs them here, one after the other: only when forced, for tests.
        if (setting("debug_parallel_query") != "off")
            o.split = static_cast<uint32_t>(std::strtoul(setting("max_parallel_workers_per_gather").c_str(), nullptr, 10)) + 1;
        else if (m_fragment)
            o.fragment = m_fragment->f;
        else
            split_far(w, *params_held, o);
        if (!m_engine.mirror())
            o.vectors = &m_engine.vectors();
        else
            o.owner_graphs = m_engine.options().owner_graphs.get();
        if (m_track_counts)
            o.stats = &m_engine.rel_stats();
        o.ef_search = static_cast<uint32_t>(std::strtoul(guc("hnsw.ef_search").c_str(), nullptr, 10));
        o.max_scan_tuples = std::strtoull(guc("hnsw.max_scan_tuples").c_str(), nullptr, 10);
        if (const std::string& it = guc("hnsw.iterative_scan"); it != "off")
            o.iterative_scan = it == "strict_order" ? 2 : 1;
        uint64_t timeout = 0;
        if (duration_ms(guc("statement_timeout"), timeout) && timeout)
            o.deadline_us = mono_us() + timeout * 1000;
        o.later = [this, alive](std::function<void()> f) {
            m_engine.later([alive, f = std::move(f)] {
                if (!alive.expired())
                    f();
            });
        };
        eval_context cx{&w.eval, &m_zone, m_xact_start, m_id};
        cx.statement_ts = pg_now_us();
        cx.mysql = m_mysql;
        cx.host = this;
        w.run = std::make_unique<statement_run>(*w.keep, *m_txn, std::move(*params_held), cx, o, w.out);
        if (pg::result_sink* sink = w.out.to)
            w.run->on_copy_drained([sink] { sink->copy_drained(); });
        if (m_cancel)
            w.run->cancel(m_cancel_deadline);
        statement_run* run = w.run.get();
        w.run->start([this, alive](db_error e, uint64_t n) {
            if (alive.expired() || !m_work)
                return;
            work& w = *m_work;
            auto d = std::move(w.done);
            if (!e.sqlstate.empty())
                return d(e, {});
            if (w.keep->mysql)
                m_my_changed = w.run->changed();
            std::string tag = tag_of(*w.keep, w.keep->tag == "SELECT" ? w.out.sent : n);
            // AFTER ROW triggers in the order their rows changed, then AFTER STATEMENT, all before the statement ends.
            std::vector<trigger_event> queued = w.run->take_events();
            if (queued.empty() && w.keep->after_statement.empty())
                return d({}, std::move(tag));
            auto evs = std::make_shared<std::vector<trigger_event>>(std::move(queued));
            evs->insert(evs->end(), w.keep->after_statement.begin(), w.keep->after_statement.end());
            auto saved = std::make_shared<std::unique_ptr<work>>(std::move(m_work));
            m_engine.later([this, alive, evs, saved, d = std::move(d), tag = std::move(tag)] {
                if (alive.expired())
                    return;
                fire_triggers(evs, 0, [this, alive, saved, d, tag](db_error e) {
                    if (alive.expired())
                        return;
                    m_work = std::move(*saved);
                    if (!e.sqlstate.empty())
                    {
                        if (m_txn)
                            m_txn->abort_with(e);
                        return d(e, {});
                    }
                    d({}, tag);
                });
            });
        });
        // COPY's data that came while the locks were taken.
        if (m_work && m_work->run.get() == run)
        {
            work& now = *m_work;
            if (!now.copy_pending.empty())
                run->copy_data(std::exchange(now.copy_pending, {}));
            if (now.copy_failed)
                run->copy_fail(*now.copy_failed);
            else if (now.copy_ended)
                run->copy_done();
        }
    };
    (*step)(0);
}

void db_session::finish_before(const db_error& e, std::shared_ptr<prepared> p,
                               std::shared_ptr<std::vector<std::pair<datum, bool>>> params, pg::result_sink* out,
                               bool send_columns, uint32_t max_rows, std::function<void(db_error, std::string)> done,
                               std::function<void()> parked, std::function<void(work&)> prepare)
{
    if (!e.sqlstate.empty())
    {
        if (m_txn)
            m_txn->abort_with(e);
        return done(e, {});
    }
    m_before_fired = p->p.get();
    run_query(p, std::move(*params), *out, send_columns, max_rows, std::move(done), std::move(parked), std::move(prepare));
}

// ── transaction commands, SET, SHOW, EXPLAIN ────────────────────────────────

void db_session::run_transaction(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& s = static_cast<const ast::transaction_statement&>(st);
    using T = ast::transaction_statement::type;
    const auto options = [&](txn_options& o) -> db_error {
        if (s.isolation == "serializable")
            o.level = isolation::serializable;
        else if (s.isolation == "repeatable read")
            o.level = isolation::repeatable_read;
        else if (s.isolation == "read committed" || s.isolation == "read uncommitted")
            o.level = isolation::read_committed;
        if (!s.isolation.empty())
            o.level_name = s.isolation;
        if (s.access == ast::transaction_statement::rw::read_only)
            o.read_only = true;
        else if (s.access == ast::transaction_statement::rw::read_write)
            o.read_only = false;
        if (s.deferrable != ast::transaction_statement::deferrable_::none)
            o.deferrable = s.deferrable == ast::transaction_statement::deferrable_::yes;
        return {};
    };
    switch (s.t)
    {
    case T::begin:
    case T::start:
    {
        if (m_explicit)
        {
            say(pg::sql_error{"25001", "there is already a transaction in progress", "", "", 0, {}, true});
            return done({}, "BEGIN");
        }
        // In a query string its implicit transaction began with the string, under the default of then.
        txn_options o = in_string() ? m_next_txn : m_default_txn;
        if (db_error e = options(o); !e.sqlstate.empty())
            return done(e, {});
        if (!m_txn)
            m_next_txn = o;
        m_explicit = true;
        if (db_error e = ensure_txn(); !e.sqlstate.empty())
            return done(e, {});
        adopt_now();
        return done({}, "BEGIN");
    }
    case T::commit:
    {
        if (!m_explicit)
        {
            say(pg::sql_error{"25P01", "there is no transaction in progress", "", "", 0, {}, true});
            return done({}, "COMMIT");
        }
        if (m_failed)
        {
            restore_gucs_at_begin();
            drop_txn();
            return done({}, "ROLLBACK");
        }
        m_explicit = false;
        // SET LOCAL ends with the transaction, committed or not.
        for (const auto& [k, v] : m_local_saved)
            if (!set_guc(k, v).sqlstate.empty())
                continue;
        m_local_saved.clear();
        commit_txn([done = std::move(done)](db_error e, bool rolled) {
            if (!e.sqlstate.empty())
                return done(e, {});
            done({}, rolled ? "ROLLBACK" : "COMMIT");
        });
        return;
    }
    case T::rollback:
        if (!m_explicit)
            say(pg::sql_error{"25P01", "there is no transaction in progress", "", "", 0, {}, true});
        else
            restore_gucs_at_begin();
        drop_txn();
        return done({}, "ROLLBACK");
    case T::savepoint:
        if (db_error e = savepoint(s.savepoint); !e.sqlstate.empty())
            return done(e, {});
        return done({}, "SAVEPOINT");
    case T::release:
        if (db_error e = release(s.savepoint); !e.sqlstate.empty())
            return done(e, {});
        return done({}, "RELEASE");
    case T::rollback_to:
    {
        if (!m_explicit)
            return done(db_error{"25P01", "ROLLBACK TO SAVEPOINT can only be used in transaction blocks"}, {});
        if (db_error e = m_txn->rollback_to(s.savepoint); !e.sqlstate.empty())
            return done(e, {});
        part_savepoint("ROLLBACK TO SAVEPOINT", s.savepoint);
        // The DDL after the savepoint goes with it.
        for (size_t i = m_savepoints.size(); i-- > 0;)
            if (m_savepoints[i].name == s.savepoint)
            {
                labels_settle(m_savepoints[i].cat_changes);
                enums_back(m_savepoints[i].cat_changes);
                m_cat_changes.resize(m_savepoints[i].cat_changes);
                m_savepoints.resize(i + 1);
                m_cat_view.reset();
                break;
            }
        m_failed = false;
        return done({}, "ROLLBACK");
    }
    case T::prepare:
        return prepare_txn(s.savepoint, std::move(done));
    case T::commit_prepared:
    case T::rollback_prepared:
        return finish_prepared(s.savepoint, s.t == T::commit_prepared, std::move(done));
    }
    return done(db_error{"0A000", "this transaction statement is not supported"}, {});
}

namespace
{

// What a prepared transaction's session leaves for its COMMIT PREPARED's answer: the change feed's part.
struct prepared_feed
{
    std::shared_ptr<const catalog_view> view;
    std::shared_ptr<logical_log::encoded> enc;
};

}   // namespace

void db_session::prepare_txn(const std::string& gid, std::function<void(db_error, std::string)> done)
{
    if (!m_explicit)
    {
        say(pg::sql_error{"25P01", "there is no transaction in progress", "", "", 0, {}, true});
        return done({}, "ROLLBACK");
    }
    if (m_failed || !m_txn || m_txn->aborted())
    {
        restore_gucs_at_begin();
        drop_txn();
        return done({}, "ROLLBACK");
    }
    // PrepareTransaction's refusals in its order; each ends the transaction as a failed COMMIT does.
    const auto refuse = [&](db_error e) {
        restore_gucs_at_begin();
        drop_txn();
        done(std::move(e), {});
    };
    for (const auto& [name, c] : m_cursors)
        if (c.hold && c.this_txn)
            return refuse(db_error{"0A000", "cannot PREPARE a transaction that has created a cursor WITH HOLD"});
    if (!m_temp_name.empty())
        if (const auto cat = catalog_for_statement())
            if (const schema_desc* sc = cat->schema(m_temp_name))
                for (const auto& r : cat->relations())
                    if (r->schema == sc->id && r->tree && m_txn->changed(r->tree))
                        return refuse(db_error{"0A000", "cannot PREPARE a transaction that has operated on temporary objects"});
    if (!m_notes.empty())
        return refuse(db_error{"0A000", "cannot PREPARE a transaction that has executed LISTEN, UNLISTEN, or NOTIFY"});
    // A partition's rows on another shard are prepared under the coordinator's own gid, as postgres_fdw refuses too.
    if (std::any_of(m_parts.begin(), m_parts.end(), [](const part_use& u) { return u.wrote; }))
        return refuse(db_error{"0A000", "cannot PREPARE a transaction that has written partitions on other shards"});
    part_abort();
    if (gid.size() >= 200)
        return refuse(db_error{"22023", "transaction identifier \"" + gid + "\" is too long"});
    if (m_engine.txns().max_prepared() == 0 && !m_participant)
    {
        db_error e{"55000", "prepared transactions are disabled"};
        e.hint = "Set \"max_prepared_transactions\" to a nonzero value.";
        return refuse(std::move(e));
    }
    auto t = m_txn;
    // The slots' and the change feed's part, as commit_now makes it; its commit carries it when COMMIT PREPARED runs.
    auto feed = std::make_shared<prepared_feed>();
    if (m_engine.changes().on() || m_engine.logical().wants() || t->captured_whole())
        feed->view = catalog_for_statement();
    if (m_engine.logical().wants())
    {
        feed->enc = std::make_shared<logical_log::encoded>();
        m_engine.logical().encode(*t, feed->view, m_cat_written || t->writes_pages(), *feed->enc);
        t->set_feed(std::move(feed->enc->feed));
        if (feed->enc->file && feed->enc->file->fd >= 0 && ::fdatasync(feed->enc->file->fd) != 0)
            return refuse(db_error{"53100", "could not write the changes the replication slots keep of this transaction"});
    }
    // SET LOCAL ends with the block, SET stays, as at COMMIT.
    m_explicit = false;
    for (const auto& [k, v] : m_local_saved)
        if (!set_guc(k, v).sqlstate.empty())
            continue;
    m_local_saved.clear();
    std::weak_ptr<bool> alive = m_alive;
    const uint64_t written = t->peak_bytes();
    m_engine.txns().prepare(t, m_participant ? txn_manager::participant_gid(gid) : gid, current_user(), pg_now_us(), feed,
                            [this, alive, written, done = std::move(done)](db_error e) {
        if (alive.expired())
            return;
        if (!e.sqlstate.empty() || !m_txn || !m_txn->is_prepared())
        {
            drop_txn();
            return e.sqlstate.empty() ? done({}, "ROLLBACK") : done(std::move(e), {});
        }
        m_notes = notify_pending{};
        end_cursors(true);
        m_txn.reset();
        m_zone.xact_ts = 0;
        m_gucs["transaction_isolation"] = level_name(m_next_txn);
        m_failed = false;
        labels_settle(0);
        m_cat_changes.clear();
        m_cat_view.reset();
        m_savepoints.clear();
        m_seq_written.clear();
        m_seq_rebased.clear();
        give_back(m_engine, written);
        done({}, "PREPARE TRANSACTION");
    });
}

void db_session::finish_prepared(const std::string& gid, bool commit, std::function<void(db_error, std::string)> done)
{
    const char* what = commit ? "COMMIT PREPARED" : "ROLLBACK PREPARED";
    if (m_explicit)
        return done(db_error{"25001", std::string(what) + " cannot run inside a transaction block"}, {});
    const auto& all = m_engine.txns().prepared();
    const std::string key = m_participant ? txn_manager::participant_gid(gid) : gid;
    const auto it = all.find(key);
    if (it == all.end() || !it->second.holder)
        return done(db_error{"42704", "prepared transaction with identifier \"" + gid + "\" does not exist"}, {});
    if (it->second.owner != current_user() && !m_superuser && !m_participant)
    {
        db_error e{"42501", "permission denied to finish prepared transaction"};
        e.hint = "Must be superuser or the user that prepared the transaction.";
        return done(std::move(e), {});
    }
    std::weak_ptr<bool> alive = m_alive;
    db_engine* eng = &m_engine;
    m_engine.txns().finish_prepared(key, commit, [this, alive, eng, commit, what, done = std::move(done)](
                                                      db_error e, uint64_t ts, txn_manager::prepared_xact x) {
        // The feed hears the commit in commit order, its session gone or not; a restart's has only its log.
        if (!e && commit && ts)
        {
            auto feed = std::static_pointer_cast<prepared_feed>(x.extra);
            std::vector<txn::captured> cs;
            if (x.t)
                cs = x.t->take_captured();
            const bool on = eng->changes().on();
            const uint64_t lsn = x.t ? x.t->commit_lsn() : eng->store().answer_lsn();
            eng->logical().committed(lsn, x.txid, feed ? feed->enc.get() : nullptr, cs, !on);
            eng->changes().committed(ts, x.txid, x.t && feed && x.t->captured_whole(), std::move(cs),
                                     feed ? feed->view : nullptr, x.t ? &x.t->capture_views() : nullptr);
        }
        if (alive.expired())
            return;
        if (e)
            return done(std::move(e), {});
        if (commit && x.schema)
            return m_engine.catalog_changed([cl = m_cluster, db = m_database, what, done = std::move(done)]() mutable {
                if (!cl)
                    return done({}, what);
                cl->refs_changed(db, [what, done = std::move(done)]() mutable { done({}, what); });
            });
        done({}, what);
    });
}

void db_session::run_set(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    if (st.kind == ast::stmt_kind::reset)
    {
        const auto& r = static_cast<const ast::reset_statement&>(st);
        // RESET returns to the value the session began with, the startup's own included, as Postgres does.
        if (r.name.empty() || r.name == "all")
        {
            for (const auto& [k, v] : m_reset)
                if (!read_only_guc(k) && set_guc(k, v).sqlstate.empty())
                    continue;
            keep_gucs_at_begin();
            m_gucs = m_reset;
            sync_track_counts();
            gucs_changed();
        }
        else
        {
            // Postgres' refusals in its order: an unknown name, one marked GUC_NO_RESET, one this session cannot change.
            const std::string name = lower(r.name);
            if (name == "transaction_isolation" || name == "transaction_read_only" ||
                name == "transaction_deferrable" || name == "seed")
                return done(db_error{"0A000", "parameter \"" + name + "\" cannot be reset"}, {});
            if (!known_setting(name, m_gucs))
                return done(db_error{"42704", "unrecognized configuration parameter \"" + r.name + "\""}, {});
            if (read_only_guc(name))
                return done(set_guc(name, {}), {});
            if (m_reset.count(name))
                if (db_error e = set_guc(name, m_reset.at(name)); !e.sqlstate.empty())
                    return done(e, {});
        }
        return done({}, "RESET");
    }
    const auto& s = static_cast<const ast::set_statement&>(st);
    if (s.transaction)
    {
        // SET TRANSACTION and SET SESSION CHARACTERISTICS AS TRANSACTION.
        txn_options& o = s.characteristics ? m_default_txn : m_next_txn;
        const ast::transaction_statement& t = *s.transaction;
        if (t.isolation == "serializable")
            return done(db_error{"0A000", "SERIALIZABLE is not supported: this database runs READ COMMITTED and "
                                          "REPEATABLE READ, never a weaker level silently"},
                        {});
        // Inside a transaction block it changes that transaction: its level until its first statement, as Postgres'
        // first snapshot, and READ WRITE then too; READ ONLY at any time.
        if (!s.characteristics && m_txn)
        {
            isolation level = m_txn->level();
            bool read_only = m_txn->read_only();
            bool deferrable = m_txn->deferrable();
            if (t.deferrable != ast::transaction_statement::deferrable_::none)
                deferrable = t.deferrable == ast::transaction_statement::deferrable_::yes;
            if (t.isolation == "serializable")
                level = isolation::serializable;
            else if (t.isolation == "repeatable read")
                level = isolation::repeatable_read;
            else if (!t.isolation.empty())
                level = isolation::read_committed;
            if (t.access == ast::transaction_statement::rw::read_only)
                read_only = true;
            else if (t.access == ast::transaction_statement::rw::read_write)
                read_only = false;
            if (m_txn->began() && level != m_txn->level())
                return done(db_error{"25001", "SET TRANSACTION ISOLATION LEVEL must be called before any query"}, {});
            if (m_txn->began() && !read_only && m_txn->read_only())
                return done(db_error{"25001", "transaction read-write mode must be set before any query"}, {});
            if (m_txn->began() && deferrable != m_txn->deferrable())
                return done(db_error{"25001", "SET TRANSACTION [NOT] DEFERRABLE must be called before any query"}, {});
            m_txn->set_access(level, read_only, deferrable);
            return done({}, "SET");
        }
        if (t.isolation == "serializable")
            o.level = isolation::serializable;
        else if (t.isolation == "repeatable read")
            o.level = isolation::repeatable_read;
        else if (!t.isolation.empty())
            o.level = isolation::read_committed;
        if (!t.isolation.empty())
            o.level_name = t.isolation;
        if (t.access == ast::transaction_statement::rw::read_only)
            o.read_only = true;
        else if (t.access == ast::transaction_statement::rw::read_write)
            o.read_only = false;
        if (t.deferrable != ast::transaction_statement::deferrable_::none)
            o.deferrable = t.deferrable == ast::transaction_statement::deferrable_::yes;
        if (s.characteristics)
        {
            if (!in_string())
                m_next_txn = m_default_txn;
            m_gucs["default_transaction_isolation"] = level_name(m_default_txn);
            m_gucs["default_transaction_read_only"] = m_default_txn.read_only ? "on" : "off";
            m_gucs["default_transaction_deferrable"] = m_default_txn.deferrable ? "on" : "off";
            gucs_changed();
        }
        if (!m_txn)
            m_gucs["transaction_isolation"] = level_name(m_next_txn);
        return done({}, "SET");
    }
    const std::string name = lower(s.name);
    if (!known_setting(name, m_gucs))
        return done(db_error{"42704", "unrecognized configuration parameter \"" + s.name + "\""}, {});
    std::string value;
    const bool null = s.values.size() == 1 && s.values[0]->kind == ast::expr_kind::constant &&
                      static_cast<const ast::constant&>(*s.values[0]).t == ast::constant::type::null;
    // NULL is an empty list for a setting that takes one, as Postgres 19 reads it.
    const bool list = name == "search_path" || name == "temp_tablespaces" || name == "local_preload_libraries" ||
                      name == "session_preload_libraries" || name == "createrole_self_grant" ||
                      name == "restrict_nonsystem_relation_kind" || name == "datestyle";
    if (null && !list)
        return done(db_error{"22023", "NULL is an invalid value for " + s.name}, {});
    // NULL is an empty list, and an empty DateStyle changes neither of its parts.
    if (null && name == "datestyle")
        return done({}, "SET");
    for (size_t i = 0; i < s.values.size() && !null; ++i)
    {
        const ast::expr& e = *s.values[i];
        std::string one;
        if (e.kind == ast::expr_kind::constant)
            one = static_cast<const ast::constant&>(e).value;
        else
            one = ast::to_sql(e);
        value += (i ? ", " : "") + one;
    }
    if (s.to_default)
        value = m_reset.count(name) ? m_reset.at(name) : std::string();
    if (s.s == ast::set_statement::scope::local)
    {
        // Outside any transaction SET LOCAL has nothing to last for, as Postgres warns at the top level; in the
        // implicit one of a query string it lasts to that string's end, in a procedure to its transaction's.
        if (!m_explicit && !m_txn && !in_string() && m_atomic.empty())
        {
            say(pg::sql_error{"25P01", "SET LOCAL can only be used in transaction blocks", "", "", 0, {}, true});
            // Its value is still checked, as Postgres checks it, and then the setting is left as it was.
            const auto it = m_gucs.find(name);
            const std::optional<std::string> was = it != m_gucs.end() ? std::optional(it->second) : std::nullopt;
            if (db_error e = set_guc(name, value); !e.sqlstate.empty())
                return done(e, {});
            if (!was)
                m_gucs.erase(name), gucs_changed();
            else if (!set_guc(name, *was).sqlstate.empty()) {}
            return done({}, "SET");
        }
        // In a procedure it belongs to the transaction running, begun now if none is.
        if (!m_atomic.empty())
            if (db_error e = ensure_txn(); !e.sqlstate.empty())
                return done(e, {});
        if (!m_local_saved.count(name))
            m_local_saved[name] = m_gucs.count(name) ? m_gucs[name] : std::string();
    }
    if (db_error e = set_guc(name, value); !e.sqlstate.empty())
        return done(e, {});
    return done({}, "SET");
}

void db_session::restore_gucs(const std::map<std::string, std::string, std::less<>>& to)
{
    keep_gucs_at_begin();
    for (const auto& [k, v] : to)
        if (const auto it = m_gucs.find(k); it == m_gucs.end() || it->second != v)
            if (!read_only_guc(k) && !set_guc(k, v).sqlstate.empty())
                continue;
    m_gucs = to;
    sync_track_counts();
    gucs_changed();
    m_local_saved.clear();
}

void db_session::sync_track_counts()
{
    const auto it = m_gucs.find("track_counts");
    m_track_counts = it == m_gucs.end() || it->second == "on";
}

db_error db_session::set_guc(const std::string& name, std::string value)
{
    keep_gucs_at_begin();
    if (read_only_guc(name))
    {
        // Postgres' words by the setting's context: postmaster, sighup, or internal.
        const bool restart = name == "max_locks_per_transaction" || name == "max_prepared_transactions" ||
                             name == "wal_level" || name == "max_replication_slots" || name == "max_wal_senders";
        return db_error{"55P02", "parameter \"" + name + "\" cannot be changed" +
                                     (restart                                            ? " without restarting the server"
                                      : name == "password_expiration_warning_threshold" ? " now"
                                                                                         : "")};
    }
    if (name == "role" || name == "session_authorization")
        return set_role(name == "session_authorization", std::move(value));
    if (name == "timezone")
    {
        zone z;
        // A number is hours east of UTC (SET TIME ZONE 10.5), named as Postgres' pg_tzset_offset names it.
        char* end = nullptr;
        const double hours = value.empty() ? 0 : std::strtod(value.c_str(), &end);
        if (end && end != value.c_str() && *end == '\0' && std::isfinite(hours) && std::fabs(hours) < 24 * 7)
        {
            const auto west = static_cast<long>(std::llround(-hours * 3600));
            long a = west < 0 ? -west : west;
            std::string off = (a / 3600 < 10 ? "0" : "") + std::to_string(a / 3600);
            a %= 3600;
            const auto two = [](long v) { return (v < 10 ? ":0" : ":") + std::to_string(v); };
            if (a)
                off += two(a / 60) + (a % 60 ? two(a % 60) : std::string());
            zone_of("UTC", z);
            z.name = west > 0 ? "<-" + off + ">+" + off : "<+" + off + ">-" + off;
            z.fixed_offset = static_cast<int32_t>(-west);
            value = z.name;
        }
        else if (!zone_of(value, z))
            return db_error{"22023", "invalid value for parameter \"TimeZone\": \"" + value + "\""};
        // The other settings the zone carries stay as they are.
        z.dates = m_zone.dates;
        z.order = m_zone.order;
        z.intervals = m_zone.intervals;
        z.extra_float_digits = m_zone.extra_float_digits;
        z.bytea_escape = m_zone.bytea_escape;
        z.mysql_floats = m_zone.mysql_floats;
        z.xact_ts = m_zone.xact_ts;
        m_zone = z;
    }
    else if (name == "datestyle")
    {
        if (db_error e = datestyle_of(value, m_zone, value); !e.sqlstate.empty())
            return e;
    }
    else if (name == "intervalstyle")
    {
        const std::string v = lower(value);
        if (v == "postgres")
            m_zone.intervals = interval_style::postgres;
        else if (v == "postgres_verbose")
            m_zone.intervals = interval_style::postgres_verbose;
        else if (v == "sql_standard")
            m_zone.intervals = interval_style::sql_standard;
        else if (v == "iso_8601")
            m_zone.intervals = interval_style::iso_8601;
        else
        {
            db_error e{"22023", "invalid value for parameter \"IntervalStyle\": \"" + value + "\""};
            e.hint = "Available values: postgres, postgres_verbose, sql_standard, iso_8601.";
            return e;
        }
        value = v;
    }
    else if (name == "default_toast_compression")
    {
        const std::string v = lower(value);
        if (v != "pglz" && v != "lz4")
        {
            db_error e{"22023", "invalid value for parameter \"default_toast_compression\": \"" + value + "\""};
            e.hint = "Available values: pglz, lz4.";
            return e;
        }
        value = v;
    }
    else if (name == "bytea_output")
    {
        const std::string v = lower(value);
        if (v != "hex" && v != "escape")
        {
            db_error e{"22023", "invalid value for parameter \"bytea_output\": \"" + value + "\""};
            e.hint = "Available values: escape, hex.";
            return e;
        }
        m_zone.bytea_escape = v == "escape";
        value = v;
    }
    else if (name == "hash_mem_multiplier")
    {
        char* end = nullptr;
        const double v = std::strtod(value.c_str(), &end);
        if (value.empty() || *end || !std::isfinite(v))
            return db_error{"22023", "invalid value for parameter \"hash_mem_multiplier\": \"" + value + "\""};
        char g[32];
        std::snprintf(g, sizeof g, "%g", v);
        if (v < 1 || v > 1000)
            return db_error{"22023", std::string(g) + " is outside the valid range for parameter \"hash_mem_multiplier\" (1 .. 1000)"};
        value = g;
    }
    else if (name == "max_parallel_workers_per_gather")
    {
        char* end = nullptr;
        const long v = std::strtol(value.c_str(), &end, 10);
        if (value.empty() || *end)
            return db_error{"22023", "invalid value for parameter \"max_parallel_workers_per_gather\": \"" + value + "\""};
        if (v < 0 || v > 1024)
            return db_error{"22023", std::to_string(v) + " is outside the valid range for parameter \"max_parallel_workers_per_gather\" (0 .. 1024)"};
        value = std::to_string(v);
    }
    else if (name == "socketley.debug_move")
    {
        // reads: every read on a mirror moves; reads_stale: and names a state the owner no longer holds; reads_lost:
        // and the mirror could not pin its block's snapshot.
        value = lower(value);
        if (value != "none" && value != "reads" && value != "reads_stale" && value != "reads_lost")
            return db_error{"22023", "invalid value for parameter \"socketley.debug_move\": \"" + value + "\""};
    }
    else if (name == "socketley.debug_part_commit")
    {
        // Where a commit over shards stops for a kill to find: before PREPARE, after it, after the decision (hold), or
        // after the first participant's COMMIT PREPARED.
        value = lower(value);
        if (value != "none" && value != "prepare" && value != "prepared" && value != "hold" && value != "partial")
            return db_error{"22023", "invalid value for parameter \"socketley.debug_part_commit\": \"" + value + "\""};
    }
    else if (name == "debug_parallel_query")
    {
        const std::string v = lower(value);
        if (v != "off" && v != "on" && v != "regress" && v != "true" && v != "false")
            return db_error{"22023", "invalid value for parameter \"debug_parallel_query\": \"" + value + "\""};
        value = v == "true" ? "on" : v == "false" ? "off" : v;
    }
    else if (name == "extra_float_digits")
    {
        char* end = nullptr;
        const long v = std::strtol(value.c_str(), &end, 10);
        if (value.empty() || *end)
            return db_error{"22023", "invalid value for parameter \"extra_float_digits\": \"" + value + "\""};
        if (v < -15 || v > 3)
            return db_error{"22023", std::to_string(v) + " is outside the valid range for parameter \"extra_float_digits\" (-15 .. 3)"};
        m_zone.extra_float_digits = static_cast<int>(v);
        value = std::to_string(v);
    }
    else if (name == "statement_timeout" || name == "lock_timeout" || name == "idle_in_transaction_session_timeout")
    {
        double v = 0;
        int64_t ms = 0;
        if (!duration_value(value, v))
            return db_error{"22023", "invalid value for parameter \"" + name + "\": \"" + value + "\""};
        if (db_error e = integer_setting(name, value, v, 0, "ms", ms); !e.sqlstate.empty())
            return e;
        if (name == "lock_timeout" && m_txn)
            m_txn->set_lock_timeout(static_cast<uint64_t>(ms));
        value = unit_text(ms, {{86400000, "d"}, {3600000, "h"}, {60000, "min"}, {1000, "s"}, {1, "ms"}});
    }
    else if (name == "work_mem")
    {
        double b = 0;
        int64_t kb = 0;
        if (!size_value(value, b))
            return db_error{"22023", "invalid value for parameter \"work_mem\": \"" + value + "\""};
        if (db_error e = integer_setting(name, value, b / 1024, 64, "kB", kb); !e.sqlstate.empty())
            return e;
        value = unit_text(kb, {{1 << 30, "TB"}, {1 << 20, "GB"}, {1024, "MB"}, {1, "kB"}});
    }
    else if (name == "client_encoding")
    {
        if (!utf8_encoding(value))
            return db_error{"0A000", "only the UTF8 client encoding is supported"};
        value = "UTF8";   // the encoding's own name, as SHOW gives it
    }
    else if (name == "row_security" || name.starts_with("enable_"))
    {
        bool on = false;
        if (db_error e = bool_setting(name, value, on); e)
            return e;
    }
    else if (name == "standard_conforming_strings")
    {
        bool on = false;
        if (db_error e = bool_setting(name, value, on); e)
            return e;
        if (!on)
            return db_error{"0A000", "non-standard string literals are not supported"};
    }
    else if (name == "default_transaction_isolation")
    {
        const std::string v = lower(value);
        m_default_txn.level = v == "serializable"      ? isolation::serializable
                              : v == "repeatable read" ? isolation::repeatable_read
                                                       : isolation::read_committed;
        m_default_txn.level_name = v;
        if (!m_txn && !in_string())
        {
            m_next_txn.level = m_default_txn.level;
            m_next_txn.level_name = v;
            m_gucs["transaction_isolation"] = v;
        }
    }
    else if (name == "default_transaction_deferrable")
    {
        bool on = false;
        if (db_error e = bool_setting("default_transaction_deferrable", value, on); e)
            return e;
        m_default_txn.deferrable = on;
        if (!m_txn && !in_string())
            m_next_txn.deferrable = on;
    }
    else if (name == "track_counts")
    {
        bool on = true;
        if (db_error e = bool_setting("track_counts", value, on); e)
            return e;
        m_track_counts = on;
    }
    else if (name == "default_transaction_read_only")
    {
        // Postgres' parse_bool: on, off, true, false, yes, no, 1, 0, and a word's unambiguous start.
        bool on = false;
        if (db_error e = bool_setting("default_transaction_read_only", value, on); e)
            return e;
        m_default_txn.read_only = on;
        if (!m_txn && !in_string())
            m_next_txn.read_only = on;
    }
    else if (name == "socketley.read")
    {
        // Where a node of a cluster reads: its own published state, or what its database's leader has answered.
        value = lower(value);
        if (value != "follower" && value != "leader")
        {
            db_error e{"22023", "invalid value for parameter \"socketley.read\": \"" + value + "\""};
            e.hint = "Available values: follower, leader.";
            return e;
        }
    }
    else if (name.starts_with("hnsw.") || name.starts_with("ivfflat."))
    {
        // pgvector's DefineCustom*Variable: integers and a real in their ranges, the iterative scans by name.
        const auto whole = [&](int64_t lo, int64_t hi) -> db_error {
            char* end = nullptr;
            errno = 0;
            const double v = std::strtod(value.c_str(), &end);
            if (value.empty() || *end || errno || (name != "hnsw.scan_mem_multiplier" && v != std::floor(v)))
                return db_error{"22023", "invalid value for parameter \"" + name + "\": \"" + value + "\""};
            if (v < static_cast<double>(lo) || v > static_cast<double>(hi))
                return db_error{"22023", value + " is outside the valid range for parameter \"" + name + "\" (" +
                                             std::to_string(lo) + " .. " + std::to_string(hi) + ")"};
            return {};
        };
        db_error e;
        if (name == "hnsw.ef_search")
            e = whole(1, 1000);
        else if (name == "hnsw.max_scan_tuples")
            e = whole(1, 2147483647);
        else if (name == "hnsw.scan_mem_multiplier")
            e = whole(1, 1000);
        else if (name == "ivfflat.probes" || name == "ivfflat.max_probes")
            e = whole(1, 32768);
        else if (name == "hnsw.iterative_scan" || name == "ivfflat.iterative_scan")
        {
            const bool hnsw = name == "hnsw.iterative_scan";
            const std::string v = lower(value);
            if (v != "off" && v != "relaxed_order" && !(hnsw && v == "strict_order"))
            {
                e = db_error{"22023", "invalid value for parameter \"" + name + "\": \"" + value + "\""};
                e.hint = hnsw ? "Available values: off, relaxed_order, strict_order." : "Available values: off, relaxed_order.";
            }
            value = v;
        }
        if (e)
            return e;
    }
    m_gucs[name] = value;
    gucs_changed();
    return {};
}


// The columns SHOW and EXPLAIN answer with, which Describe gives before they run (Postgres' UtilityTupleDescriptor).
static std::vector<pg::column> utility_columns(const ast::statement& st)
{
    std::vector<pg::column> cols;
    if (st.kind == ast::stmt_kind::wait)
    {
        cols.resize(1);
        cols[0].name = "status";
        return cols;
    }
    if (st.kind == ast::stmt_kind::explain)
    {
        cols.resize(1);
        cols[0].name = "QUERY PLAN";
        for (const ast::option& o : static_cast<const ast::explain_statement&>(st).options)
            if (o.name == "format")
            {
                const std::string v = lower(o.value);
                cols[0].type_oid = v == "json" ? types::json : v == "xml" ? types::xml : types::text;
            }
        return cols;
    }
    const std::string name = lower(static_cast<const ast::show_statement&>(st).name);
    if (name == "all")
    {
        cols.resize(3);
        cols[0].name = "name";
        cols[1].name = "setting";
        cols[2].name = "description";
        return cols;
    }
    cols.resize(1);
    // Postgres names the column as the parameter is spelled (TimeZone, DateStyle).
    cols[0].name = name == "timezone" || name == "time zone" ? "TimeZone" : name == "datestyle" ? "DateStyle"
                 : name == "intervalstyle" ? "IntervalStyle" : name;
    return cols;
}

void db_session::run_show(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    sync_access();
    const auto& s = static_cast<const ast::show_statement&>(st);
    const std::string name = lower(s.name);
    if (name == "all")
    {
        m_out->columns(utility_columns(st));
        for (const auto& [k, v] : m_gucs)
        {
            const pg::text_value row[3] = {{false, k}, {false, v}, {false, ""}};
            m_out->row(row);
        }
        return done({}, "SHOW");
    }
    const auto it = m_gucs.find(name == "time zone" ? "timezone" : name);
    if (it == m_gucs.end())
        return done(db_error{"42704", "unrecognized configuration parameter \"" + s.name + "\""}, {});
    m_out->columns(utility_columns(st));
    const pg::text_value row[1] = {{false, it->second}};
    m_out->row(row);
    return done({}, "SHOW");
}

void db_session::send_explain(const plan& pl, const explain_options& eo, const std::vector<pg::column>& cols,
                              const std::function<void(db_error, std::string)>& done)
{
    if (eo.format == explain_format::mysql)
    {
        std::vector<std::string> names;
        std::vector<std::vector<std::optional<std::string>>> rows;
        m_my_explain(pl, *catalog_for_statement(), names, rows);
        std::vector<pg::column> mc(names.size());
        for (size_t i = 0; i < names.size(); ++i)
            mc[i].name = names[i];
        m_out->columns(mc);
        std::vector<pg::text_value> row(names.size());
        for (const auto& r : rows)
        {
            for (size_t i = 0; i < row.size(); ++i)
                row[i] = i < r.size() && r[i] ? pg::text_value{false, *r[i]} : pg::text_value{true, {}};
            m_out->row(row);
        }
        return done({}, "EXPLAIN");
    }
    m_out->columns(cols);
    const std::string text = explain(pl, eo);
    if (eo.format != explain_format::text)
    {
        // A structured format is one value, the whole document.
        const pg::text_value row[1] = {{false, text}};
        m_out->row(row);
        return done({}, "EXPLAIN");
    }
    size_t at = 0;
    while (at <= text.size())
    {
        const size_t nl = text.find('\n', at);
        const std::string line = text.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
        const pg::text_value row[1] = {{false, line}};
        m_out->row(row);
        if (nl == std::string::npos)
            break;
        at = nl + 1;
    }
    done({}, "EXPLAIN");
}

void db_session::run_explain(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& s = static_cast<const ast::explain_statement&>(st);
    // From a portal: its query's parameters, typed as Describe gave them and valued by the Bind.
    const std::shared_ptr<portal_state> from = std::move(m_stmt_portal);
    explain_options eo;
    bool timing_set = false, summary_set = false;
    for (const ast::option& o : s.options)
    {
        const std::string v = lower(o.value);
        bool on = true;
        if (o.name != "format")
        {
            if (v == "false" || v == "off" || v == "0" || v == "no")
                on = false;
            else if (!v.empty() && v != "true" && v != "on" && v != "1" && v != "yes")
                return done(db_error{"22023", o.name + " requires a Boolean value"}, {});
        }
        if (o.name == "analyze")
            eo.analyze = on;
        else if (o.name == "costs")
            eo.costs = on;
        else if (o.name == "timing")
        {
            eo.timing = on;
            timing_set = on;
        }
        else if (o.name == "summary")
        {
            eo.summary = on;
            summary_set = true;
        }
        else if (o.name == "format")
        {
            if (v == "json")
                eo.format = explain_format::json;
            else if (v == "xml")
                eo.format = explain_format::xml;
            else if (v == "yaml")
                eo.format = explain_format::yaml;
            else if (v == "mysql" && m_mysql && m_my_explain)
                eo.format = explain_format::mysql;
            else if (v != "text")
                return done(db_error{"22023", "unrecognized value for EXPLAIN option \"format\": \"" + o.value + "\""}, {});
        }
        // Options whose figures this engine does not keep are taken and add nothing (Buffers, WAL, Memory...).
        else if (o.name != "verbose" && o.name != "buffers" && o.name != "settings" && o.name != "wal" &&
                 o.name != "memory" && o.name != "serialize" && o.name != "generic_plan")
            return done(db_error{"42601", "unrecognized EXPLAIN option \"" + o.name + "\""}, {});
    }
    if (timing_set && !eo.analyze)
        return done(db_error{"22023", "EXPLAIN option TIMING requires ANALYZE"}, {});
    if (!summary_set)
        eo.summary = eo.analyze;
    const ast::statement* inner = s.stmt.get();
    // CREATE TABLE AS and CREATE MATERIALIZED VIEW explain their query; ANALYZE makes the relation, filled under it.
    const ast::select_stmt* as_query = nullptr;
    const ast::qname* as_name = nullptr;
    bool as_ine = false;
    if (inner->kind == ast::stmt_kind::create_view && static_cast<const ast::create_view_statement&>(*inner).materialized)
    {
        const auto& v = static_cast<const ast::create_view_statement&>(*inner);
        as_query = v.query.get();
        as_name = &v.name;
        as_ine = v.if_not_exists;
    }
    else if (inner->kind == ast::stmt_kind::create_table && static_cast<const ast::create_table_statement&>(*inner).as_query)
    {
        const auto& t = static_cast<const ast::create_table_statement&>(*inner);
        as_query = t.as_query.get();
        as_name = &t.name;
        as_ine = t.if_not_exists;
    }
    auto as_stmts = std::make_shared<std::vector<ast::statement_ptr>>();
    if (as_query)
    {
        auto now = catalog_for_statement();
        bind_context b = binding(*now);
        const schema_desc* sc = as_name->parts.size() == 1 ? nullptr : find_schema(b, as_name->parts[0]);
        const bool exists = as_name->parts.size() == 1 ? now->resolve(as_name->parts[0], b.search_path) != nullptr
                                                       : sc && now->relation(sc->id, as_name->last());
        if (exists)
        {
            if (!as_ine)
                return done(db_error{"42P07", "relation \"" + as_name->last() + "\" already exists"}, {});
            say(pg::sql_error{"42P07", "relation \"" + as_name->last() + "\" already exists, skipping", "", "", 0});
            m_out->columns(utility_columns(st));
            return done({}, "EXPLAIN");
        }
        pg::sql_error perr;
        if (!parse_one(ast::to_sql(*as_query), *as_stmts, perr) || as_stmts->size() != 1)
            return done(db_error{"XX000", "EXPLAIN: its query does not parse again: " + perr.message}, {});
        if (eo.analyze)
        {
            std::weak_ptr<bool> alive = m_alive;
            auto after = [this, alive, cols = utility_columns(st), eo, as_stmts, done](db_error e, std::string) mutable {
                if (alive.expired())
                    return;
                m_explain_fill = false;
                auto p = std::exchange(m_explain_fill_plan, nullptr);
                if (!e.sqlstate.empty())
                    return done(e, {});
                // The INSERT it was filled by shows as the query alone, as ExplainOnePlan shows CREATE TABLE AS.
                if (p && p->p->root && p->p->root->kind == node_kind::insert && !p->p->root->children.empty())
                {
                    node_ptr top = std::move(p->p->root->children[0]);
                    p->p->root = std::move(top);
                }
                else
                {
                    // WITH NO DATA: planned, never run.
                    auto cat = catalog_for_statement();
                    bind_context cx = binding(*cat);
                    p = std::make_shared<prepared>();
                    bind_error be;
                    if (!db::bind(*(*as_stmts)[0], cx, p->q, be))
                        return done(failed(be), {});
                    p->p = std::make_shared<plan>();
                    plan_error pe;
                    if (!make_plan(*p->q, planning(cx), *p->p, pe))
                        return done(failed(pe), {});
                }
                send_explain(*p->p, eo, cols, done);
            };
            m_explain_fill = true;
            m_explain_fill_plan.reset();
            if (inner->kind == ast::stmt_kind::create_table)
                return run_ctas(static_cast<const ast::create_table_statement&>(*inner), std::move(after));
            return run_ddl(*inner, std::move(after));
        }
        inner = (*as_stmts)[0].get();
    }
    if (inner->kind != ast::stmt_kind::select && inner->kind != ast::stmt_kind::insert &&
        inner->kind != ast::stmt_kind::update && inner->kind != ast::stmt_kind::delete_)
        return done(db_error{"0A000", "EXPLAIN of this statement is not supported"}, {});
    auto cat = catalog_for_statement();
    auto p = std::make_shared<prepared>();
    if (from)
        p->client_types.assign(from->st->shape.param_types.begin(), from->st->shape.param_types.end());
    bind_context cx = binding(*cat, p->client_types);
    p->runs_plan = true;
    bind_error be;
    if (!db::bind(*inner, cx, p->q, be))
        return done(failed(be), {});
    p->p = std::make_shared<plan>();
    plan_error pe;
    const uint64_t plan_start = mono_ns();
    if (!make_plan(*p->q, planning(cx), *p->p, pe))
        return done(failed(pe), {});
    eo.planning_ms = static_cast<double>(mono_ns() - plan_start) / 1e6;
    p->made_at = cat;
    p->analyze = eo.analyze;
    const uint64_t run_start = mono_ns();
    auto send = [this, p, eo, run_start, done, as_stmts, cols = utility_columns(st)](db_error e) mutable {
        if (!e.sqlstate.empty())
            return done(e, {});
        if (eo.analyze)
            eo.execution_ms = static_cast<double>(mono_ns() - run_start) / 1e6;
        send_explain(*p->p, eo, cols, done);
    };
    if (!eo.analyze)
        return send({});
    // ANALYZE runs it, its rows counted and dropped, for the figures the nodes then hold.
    struct discard final : pg::result_sink
    {
        void columns(std::span<const pg::column>) override {}
        void row(std::span<const pg::text_value>) override {}
        void complete(std::string_view) override {}
        void suspended() override {}
        void empty() override {}
        void notice(const pg::sql_error&) override {}
        void error(const pg::sql_error&) override {}
        void copy_in(uint16_t, bool) override {}
        void copy_out(uint16_t, bool) override {}
        void copy_data(std::string_view) override {}
        void finished() override {}
    };
    auto sink_keep = std::make_shared<discard>();
    run_query(p, from ? from->params : std::vector<std::pair<datum, bool>>{}, *sink_keep, false, 0,
              [send, sink_keep](db_error e, std::string) mutable { send(e); });
}

// WAIT FOR LSN (ExecWaitStmt): a mirror waits until it has replayed the owner's log to that position, the owner with
// MODE 'primary_flush' until its own commits are there; one row, its status.
void db_session::run_wait(const ast::wait_statement& s, std::function<void(db_error, std::string)> done)
{
    if (m_pl_command)
    {
        db_error e{"0A000", "WAIT can only be executed as a top-level statement"};
        e.detail = "WAIT cannot be used within a function, procedure, or DO block.";
        return done(std::move(e), {});
    }
    uint64_t lsn = 0;
    if (!pg::parse_pg_lsn(s.lsn, lsn))
        return done(db_error{"22P02", "invalid input syntax for type pg_lsn: \"" + s.lsn + "\""}, {});
    std::string mode = "standby_replay";
    uint64_t timeout_ms = 0;
    bool raise = true, seen_mode = false, seen_timeout = false, seen_throw = false;
    for (const ast::option& o : s.options)
    {
        const auto at = [&](db_error e) {
            e.position = o.loc + 1;
            return e;
        };
        bool& seen = o.name == "mode" ? seen_mode : o.name == "timeout" ? seen_timeout : seen_throw;
        if (o.name != "mode" && o.name != "timeout" && o.name != "no_throw")
            return done(at(db_error{"42601", "option \"" + o.name + "\" not recognized"}), {});
        if (seen)
            return done(at(db_error{"42601", "conflicting or redundant options"}), {});
        seen = true;
        if (o.name == "no_throw")
        {
            const std::string v = lower(o.value);
            if (o.k == ast::option::kind::none || v == "true" || v == "on" || v == "1")
                raise = false;
            else if (v != "false" && v != "off" && v != "0")
                return done(db_error{"42601", "no_throw requires a Boolean value"}, {});
            continue;
        }
        if (o.k == ast::option::kind::none)
            return done(db_error{"42601", o.name + " requires a parameter"}, {});
        if (o.name == "mode")
        {
            mode = lower(o.value);
            if (mode != "standby_replay" && mode != "standby_write" && mode != "standby_flush" && mode != "primary_flush")
                return done(at(db_error{"22023", "unrecognized value for WAIT option \"mode\": \"" + o.value + "\""}), {});
            continue;
        }
        double ms = 0;
        if (!duration_value(o.value, ms) || !(ms <= INT_MAX && ms >= INT_MIN))
        {
            db_error e = at(db_error{"22023", "invalid timeout value: \"" + o.value + "\""});
            // parse_int's hints: a number past int, or a number with a unit it does not know; none for no number.
            char* end = nullptr;
            const std::string t = lower(o.value);
            std::strtod(t.c_str(), &end);
            if (end != t.c_str())
                e.hint = !(ms <= INT_MAX && ms >= INT_MIN)
                             ? "Value exceeds integer range."
                             : "Valid units for this parameter are \"us\", \"ms\", \"s\", \"min\", \"h\", and \"d\".";
            return done(std::move(e), {});
        }
        if (std::llrint(ms) < 0)
            return done(at(db_error{"22023", "timeout cannot be negative"}), {});
        timeout_ms = static_cast<uint64_t>(std::llrint(ms));
    }
    // A snapshot held to the end would keep a mirror from replaying what it waits for.
    if (m_explicit && m_txn && m_txn->began() && m_txn->level() != isolation::read_committed)
    {
        db_error e{"55000", "WAIT cannot be executed while the current transaction holds a snapshot"};
        e.detail = "This transaction runs at an isolation level higher than READ COMMITTED, so it holds a snapshot from "
                   "its first query until it ends.";
        return done(std::move(e), {});
    }
    const bool primary = mode == "primary_flush";
    if (primary && m_engine.mirror())
    {
        db_error e{"55000", "recovery is in progress"};
        e.hint = "Waiting for primary_flush can only be done on a primary server. Use standby_flush mode on a standby server.";
        return done(std::move(e), {});
    }
    if (!primary && !m_engine.mirror())
    {
        if (!raise)
            return wait_status("not in recovery", std::move(done));
        db_error e{"55000", "recovery is not in progress"};
        e.hint = "Waiting for the " + mode + " LSN can only be executed during recovery.";
        return done(std::move(e), {});
    }
    wait_lsn(lsn, mode, timeout_ms ? mono_us() + timeout_ms * 1000 : 0, raise, std::move(done));
}

void db_session::wait_status(const char* status, std::function<void(db_error, std::string)> done)
{
    pg::column c;
    c.name = "status";
    m_out->columns(std::vector<pg::column>{c});
    const pg::text_value row[1] = {{false, status}};
    m_out->row(row);
    done({}, "WAIT");
}

// The log's position checked again each millisecond until it reaches `lsn`, the deadline passes or the client cancels.
void db_session::wait_lsn(uint64_t lsn, std::string mode, uint64_t deadline_us, bool raise,
                          std::function<void(db_error, std::string)> done)
{
    if (m_cancel)
        return done(cancelled(), {});
    const uint64_t now = m_engine.store().latest().at().lsn;
    if (now >= lsn)
        return wait_status("success", std::move(done));
    if (deadline_us && mono_us() >= deadline_us)
    {
        if (!raise)
            return wait_status("timeout", std::move(done));
        const char* what = mode == "standby_replay" ? "replayed" : mode == "standby_write" ? "written" : "flushed";
        return done(db_error{"57014", "timed out while waiting for target LSN " + pg::pg_lsn_text(lsn) + " to be " + what +
                                          "; current " + mode + " LSN " + pg::pg_lsn_text(now)},
                    {});
    }
    std::weak_ptr<bool> alive = m_alive;
    auto again = [this, alive, lsn, mode, deadline_us, raise, done]() {
        if (!alive.expired())
            wait_lsn(lsn, mode, deadline_us, raise, done);
    };
    if (!m_engine.after(1, again))
        m_engine.later(std::move(again));
}

void db_session::run_lock(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& s = static_cast<const ast::lock_statement&>(st);
    // LockTableCommand: its locks last to the block's end, so a transaction block (or a query string) is required.
    const bool in_string = m_at < m_stmts.size() && m_stmts.size() > 1;
    if (!m_explicit && !in_string && m_atomic.empty())
        return done(db_error{"25P01", "LOCK TABLE can only be used in transaction blocks"}, {});
    static const char* const names[] = {"access share", "row share", "row exclusive", "share update exclusive",
                                        "share", "share row exclusive", "exclusive", "access exclusive"};
    table_mode mode = table_mode::access_exclusive;
    for (size_t i = 0; i < std::size(names); ++i)
        if (s.mode == names[i])
            mode = static_cast<table_mode>(i);
    // The rights each mode asks, as Postgres' LockTableAclCheck: a stronger right covers a weaker mode.
    const uint32_t needs = mode == table_mode::access_share
                               ? acl::select | acl::insert | acl::update | acl::delete_ | acl::truncate
                           : mode == table_mode::row_exclusive ? acl::insert | acl::update | acl::delete_ | acl::truncate
                                                               : acl::update | acl::delete_ | acl::truncate;
    auto cat = catalog_for_statement();
    const principal p = who(*cat);
    const bind_context cx = binding(*cat);
    std::vector<tree_id> trees;
    std::function<db_error(const relation_desc&, int)> add = [&](const relation_desc& r, int depth) -> db_error {
        if (!p.superuser && !(rights_of(*cat, r.id, acl::object::table, r.owner, p) & needs))
            return db_error{"42501", "permission denied for " + relation_kind_name(r) + " " + r.name};
        if (r.k == relation_desc::kind::table || r.k == relation_desc::kind::materialized_view)
        {
            trees.push_back(r.tree);
            return {};
        }
        // A partitioned table locks its partitions, each checked as Postgres' LockTableRecurse checks a child.
        if (r.k == relation_desc::kind::partitioned && depth <= 32)
        {
            for (const relation_desc* part : cat->partitions(r.id))
                if (db_error err = add(*part, depth + 1); !err.sqlstate.empty())
                    return err;
            return {};
        }
        if (r.k != relation_desc::kind::view || depth > 32)
            return db_error{"42809", "cannot lock relation \"" + r.name + "\"",
                            "This operation is not supported for " + relation_kind_name(r) + "s."};
        // A view locks the tables its query reads, as Postgres' LockViewRecurse.
        std::vector<ast::statement_ptr> stmts;
        ast::parse_error pe;
        std::unique_ptr<query> q;
        bind_error be;
        if (!ast::parse(r.view_sql, stmts, pe) || stmts.size() != 1 || !db::bind(*stmts[0], cx, q, be))
            return db_error{"XX000", "the query of view \"" + r.name + "\" does not bind"};
        std::function<db_error(const query&)> walk = [&](const query& x) -> db_error {
            for (const range_entry& e : x.rtable)
            {
                const relation_desc* base = e.rel ? e.rel.get() : e.view ? e.view.get() : nullptr;
                if (base && base->k != relation_desc::kind::system)
                    if (db_error err = add(*base, depth + 1); !err.sqlstate.empty())
                        return err;
                if (e.sub && !e.view)
                    if (db_error err = walk(*e.sub); !err.sqlstate.empty())
                        return err;
            }
            return {};
        };
        return walk(*q);
    };
    for (const ast::qname& n : s.tables)
    {
        const relation_desc* r = nullptr;
        if (n.parts.size() == 1)
            r = cat->resolve(n.parts[0], cx.search_path);
        else if (n.parts.size() == 2)
            if (const schema_desc* sc = find_schema(cx, n.parts[0]))
                r = cat->relation(sc->id, n.parts[1]);
        if (!r)
            return done(db_error{"42P01", "relation \"" + n.parts.back() + "\" does not exist"}, {});
        if (db_error e = add(*r, 0); !e.sqlstate.empty())
            return done(e, {});
    }
    if (db_error e = ensure_txn(); !e.sqlstate.empty())
        return done(e, {});
    if (m_txn->read_only() && mode > table_mode::row_exclusive)
        return done(db_error{"25006", "cannot execute LOCK TABLE in a read-only transaction"}, {});
    const lock_wait wait = s.nowait ? lock_wait::nowait : lock_wait::block;
    std::weak_ptr<bool> alive = m_alive;
    auto step = std::make_shared<std::function<void(size_t)>>();
    std::weak_ptr<std::function<void(size_t)>> weak_step = step;
    *step = [this, alive, trees, mode, wait, weak_step, done](size_t i) {
        if (alive.expired())
            return;
        if (i == trees.size())
            return done({}, "LOCK TABLE");
        auto keep = weak_step.lock();
        m_txn->lock_table(trees[i], mode, wait, [this, alive, keep, i, done](db_error e) {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
            {
                m_txn->abort_with(e);
                return done(e, {});
            }
            (*keep)(i + 1);
        });
    };
    (*step)(0);
}

void db_session::vacuum_full(const ast::vacuum_statement& s, std::function<void(db_error, std::string)> done)
{
    using cmd = ast::vacuum_statement::command;
    const std::string tag = s.cmd == cmd::repack ? "REPACK" : s.cmd == cmd::cluster ? "CLUSTER" : "VACUUM";
    const std::string what = s.cmd == cmd::vacuum ? "VACUUM FULL" : tag;
    if (m_engine.mirror())
        return done(owner_needed(what), {});
    // Its new trees are page loads, which a database that logs every row (--archive, a node of --nodes) does not take.
    if (!m_engine.store().takes_loads())
    {
        db_error e{"0A000", what + " is not supported on a database that logs every row (--archive, or a node of "
                                  "a cluster with --nodes)"};
        e.hint = "VACUUM without FULL frees the dead rows' room for reuse.";
        return done(std::move(e), {});
    }
    auto cat = catalog_for_statement();
    const bind_context cx = binding(*cat);
    // The tables by name, each looked up again when its turn comes, as get_all_vacuum_rels lists them.
    auto todo = std::make_shared<std::vector<ast::qname>>();
    const auto take = [&](const relation_desc& r, bool named) -> bool {
        const schema_desc* sc = cat->schema(r.schema);
        if (!sc)
            return false;
        if (r.k != relation_desc::kind::table && r.k != relation_desc::kind::materialized_view)
        {
            if (named)
                say(pg::sql_error{"01000", "skipping \"" + r.name + "\" --- cannot vacuum non-tables or "
                                            "special system tables", "", "", 0, {}, true});
            return true;
        }
        if (bind_error re; !check_relation_rights(cx, r, acl::maintain, re))
        {
            say(pg::sql_error{"01000", s.cmd == cmd::vacuum ? "permission denied to vacuum \"" + r.name + "\", skipping it"
                                       : "permission denied to execute " + tag + " on \"" + r.name + "\", skipping it",
                              "", "", 0, {}, true});
            return true;
        }
        ast::qname q;
        q.parts = {sc->name, r.name};
        todo->push_back(std::move(q));
        return true;
    };
    if (s.tables.empty())
    {
        for (const auto& r : cat->relations())
        {
            const schema_desc* sc = cat->schema(r->schema);
            // Another session's temporary tables are its own, as vacuum_rel skips them.
            if (!sc || r->schema == pg_catalog_namespace || r->schema == information_schema_namespace ||
                (sc->name.starts_with("pg_temp_") && sc->name != m_temp_name))
                continue;
            // CLUSTER alone takes the tables with a clustered index, as get_tables_to_repack does.
            if ((r->k == relation_desc::kind::table || r->k == relation_desc::kind::materialized_view) &&
                (!s.index || r->cluster_index))
                take(*r, false);
        }
    }
    else
        for (const auto& [n, cols] : s.tables)
        {
            const relation_desc* r = nullptr;
            if (n.parts.size() == 1)
                r = cat->resolve(n.parts[0], cx.search_path);
            else if (const schema_desc* sc = n.parts.size() == 2 ? find_schema(cx, n.parts[0]) : nullptr)
                r = cat->relation(sc->id, n.parts[1]);
            if (!r)
                return done(db_error{"42P01", "relation \"" + n.last() + "\" does not exist"}, {});
            if (!cols.empty())
                return done(db_error{"0A000", "ANALYZE option must be specified when a column list is provided"}, {});
            take(*r, true);
        }
    // A table whose new trees had to grow the file sits at its end: once the old pages are free it is rebuilt again,
    // into them, so the end can be cut.
    struct run
    {
        std::vector<ast::qname> list, grew;
        size_t at{0};
        int round{0};
    };
    auto r = std::make_shared<run>();
    r->list = std::move(*todo);
    std::weak_ptr<bool> alive = m_alive;
    auto step = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weak_step = step;
    *step = [this, alive, r, weak_step, done, tag, what, c = s.cmd, index = s.index]() {
        if (alive.expired())
            return;
        auto step = weak_step.lock();
        disk_store& st = m_engine.store();
        if (r->at == r->list.size())
        {
            if (!r->grew.empty() && r->round < 2)
            {
                r->list = std::exchange(r->grew, {});
                r->at = 0;
                ++r->round;
                return st.checkpoint_after([this, alive, step, done](bool ok) {
                    if (alive.expired())
                        return;
                    if (!ok)
                        return done(db_error{"58030", "could not complete the checkpoint: the disk refused a write"}, {});
                    (*step)();
                });
            }
            return st.shrink([alive, done, tag](bool ok) {
                if (alive.expired())
                    return;
                if (!ok)
                    return done(db_error{"58030", "could not shorten the database's file: the disk refused it"}, {});
                done({}, tag);
            });
        }
        if (db_error e = ensure_txn(); !e.sqlstate.empty())
            return done(e, {});
        auto v = std::make_shared<ast::vacuum_statement>();
        v->vacuum = v->full = true;
        v->cmd = c;
        v->index = index;
        v->tables.emplace_back(r->list[r->at], std::vector<std::string>{});
        const uint32_t before = st.pool().file_pages();
        const size_t free_before = st.pool().free_count();
        run_ddl(*v, [this, alive, v, r, step, before, free_before, done, what](db_error e, std::string) {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
                return done(e, {});
            commit_txn([this, alive, r, step, before, free_before, done, what](db_error e, bool rolled_back) {
                if (alive.expired())
                    return;
                if (!e.sqlstate.empty())
                    return done(e, {});
                if (rolled_back)
                    return done(db_error{"40001", what + "'s transaction was rolled back"}, {});
                const buffer_pool& pool = m_engine.store().pool();
                if (pool.file_pages() > before)
                    r->grew.push_back(r->list[r->at]);
                ++r->at;
                // A table of many pages leaves as many when its commit is checkpointed, for the next one to take.
                const int64_t took = int64_t(pool.file_pages()) - before + int64_t(free_before) - int64_t(pool.free_count());
                if (took >= 128 && r->at < r->list.size())
                    return m_engine.store().checkpoint_after([alive, step](bool) {
                        if (!alive.expired())
                            (*step)();
                    });
                m_engine.later([alive, step] {
                    if (!alive.expired())
                        (*step)();
                });
            });
        });
    };
    (*step)();
}

// REPACK and CLUSTER (ExecRepack): their options and the cases they refuse, then VACUUM FULL's rewrite under their
// name, marking the index they follow as clustered.
void db_session::run_repack(const ast::vacuum_statement& s, std::function<void(db_error, std::string)> done)
{
    using cmd = ast::vacuum_statement::command;
    const std::string tag = s.cmd == cmd::repack ? "REPACK" : "CLUSTER";
    bool verbose = false, analyze = false, concurrently = false;
    for (const ast::option& o : s.options)
    {
        bool* slot = &verbose;
        if (o.name == "analyze" || o.name == "analyse" || o.name == "concurrently")
        {
            const bool conc = o.name == "concurrently";
            if (s.cmd != cmd::repack)
                return done(db_error{"0A000", std::string(conc ? "CONCURRENTLY" : "ANALYZE") + " option not supported for " + tag},
                            {});
            slot = conc ? &concurrently : &analyze;
        }
        else if (o.name != "verbose")
        {
            db_error e{"42601", "unrecognized " + tag + " option \"" + o.name + "\""};
            e.position = o.loc + 1;
            return done(std::move(e), {});
        }
        const std::string v = lower(o.value);
        if (o.k == ast::option::kind::none || v == "true" || v == "on" || v == "1")
            *slot = true;
        else if (v == "false" || v == "off" || v == "0")
            *slot = false;
        else
            return done(db_error{"42601", o.name + " requires a Boolean value"}, {});
    }
    // VERBOSE's INFO lines report CPU times and page counts of a heap this store does not have.
    (void)verbose;
    // PreventInTransactionBlock's two refusals: inside a PL/pgSQL body first, then inside BEGIN.
    const auto top_only = [this](const std::string& what) {
        return db_error{"25001", what + (m_pl_command ? " cannot be executed from a function or procedure"
                                                      : " cannot run inside a transaction block")};
    };
    const bool block = m_explicit || m_pl_command;
    if (block && (concurrently || analyze))
        return done(top_only(concurrently ? "REPACK (CONCURRENTLY)" : "REPACK (ANALYZE)"), {});
    if (s.tables.empty())
    {
        if (analyze)
            return done(db_error{"0A000", "cannot execute REPACK (ANALYZE) on multiple tables"}, {});
        if (concurrently)
            return done(db_error{"0A000", "REPACK (CONCURRENTLY) requires an explicit table name"}, {});
        if (block)
            return done(top_only(tag), {});
        return vacuum_full(s, std::move(done));
    }
    const auto& [name, cols] = s.tables[0];
    if (!analyze && !cols.empty())
        return done(db_error{"0A000", "ANALYZE option must be specified when a column list is provided"}, {});
    auto cat = catalog_for_statement();
    const bind_context cx = binding(*cat);
    const relation_desc* r = nullptr;
    if (name.parts.size() == 1)
        r = cat->resolve(name.parts[0], cx.search_path);
    else if (const schema_desc* sc = name.parts.size() == 2 ? find_schema(cx, name.parts[0]) : nullptr)
        r = cat->relation(sc->id, name.parts[1]);
    if (!r)
        return done(db_error{"42P01", "relation \"" + name.last() + "\" does not exist"}, {});
    if (r->k != relation_desc::kind::table && r->k != relation_desc::kind::materialized_view)
        return done(db_error{"42809", "\"" + r->name + "\" is not a table or materialized view"}, {});
    if (bind_error re; !check_relation_rights(cx, *r, acl::maintain, re))
        return done(db_error{"42501", "permission denied for " +
                                          std::string(r->k == relation_desc::kind::table ? "table " : "materialized view ") +
                                          r->name},
                    {});
    // The rewrite without the column list, which only ANALYZE reads.
    auto v = std::make_shared<ast::vacuum_statement>();
    v->vacuum = v->full = true;
    v->cmd = s.cmd;
    v->index = s.index;
    v->tables.emplace_back(name, std::vector<std::string>{});
    // Inside a transaction block or a PL/pgSQL body the rewrite is part of its transaction, as cluster_rel runs there.
    if (block)
    {
        if (db_error e = ensure_txn(); !e.sqlstate.empty())
            return done(e, {});
        return run_ddl(*v, [v, tag, done](db_error e, std::string) { done(e, e.sqlstate.empty() ? tag : std::string()); });
    }
    if (!analyze)
        return vacuum_full(*v, [v, done](db_error e, std::string t) { done(e, t); });
    vacuum_full(*v, [this, alive = std::weak_ptr<bool>(m_alive), name, cols, tag, done](db_error e, std::string) {
        if (alive.expired())
            return;
        if (!e.sqlstate.empty())
            return done(e, {});
        auto a = std::make_shared<ast::vacuum_statement>();
        a->analyze = true;
        a->tables.emplace_back(name, cols);
        run_vacuum(*a, [a, tag, done](db_error e, std::string) { done(e, e.sqlstate.empty() ? tag : std::string()); }, true);
    });
}

// REINDEX (ExecReindex): its options and the cases it refuses, then INDEX and TABLE as DDL of the transaction it is
// in, SCHEMA and DATABASE a table at a time, each in a transaction of its own as ReindexMultipleTables runs them.
void db_session::run_reindex(const ast::vacuum_statement& s, std::function<void(db_error, std::string)> done)
{
    bool verbose = false, concurrently = false;
    for (const ast::option& o : s.options)
    {
        if (o.name == "tablespace")
        {
            if (o.k == ast::option::kind::none)
                return done(db_error{"42601", "tablespace requires a parameter"}, {});
            // pg_default is the one tablespace, where the indexes stay.
            if (o.value != "pg_default")
                return done(db_error{"42704", "tablespace \"" + o.value + "\" does not exist"}, {});
            continue;
        }
        if (o.name != "verbose" && o.name != "concurrently")
        {
            db_error e{"42601", "unrecognized REINDEX option \"" + o.name + "\""};
            e.position = o.loc + 1;
            return done(std::move(e), {});
        }
        bool& slot = o.name == "verbose" ? verbose : concurrently;
        const std::string v = lower(o.value);
        if (o.k == ast::option::kind::none || v == "true" || v == "on" || v == "1")
            slot = true;
        else if (v == "false" || v == "off" || v == "0")
            slot = false;
        else
            return done(db_error{"42601", o.name + " requires a Boolean value"}, {});
    }
    // VERBOSE's INFO lines report CPU times of a build this store does not time.
    (void)verbose;
    const auto top_only = [this](const std::string& what) {
        return db_error{"25001", what + (m_pl_command ? " cannot be executed from a function or procedure"
                                                      : " cannot run inside a transaction block")};
    };
    const bool block = m_explicit || m_pl_command;
    if (block && concurrently)
        return done(top_only("REINDEX CONCURRENTLY"), {});
    auto cat = catalog_for_statement();
    const bind_context cx = binding(*cat);
    std::string kind = s.target;
    for (char& c : kind)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    if (s.target == "index" || s.target == "table")
    {
        // A partitioned table's indexes are built a partition at a time, which no transaction block holds.
        const ast::qname& n = s.tables[0].first;
        const relation_desc* r = nullptr;
        if (s.target == "table")
        {
            if (n.parts.size() == 1)
                r = cat->resolve(n.parts[0], cx.search_path);
            else if (const schema_desc* sc = n.parts.size() == 2 ? find_schema(cx, n.parts[0]) : nullptr)
                r = cat->relation(sc->id, n.parts[1]);
        }
        else
            for (const auto& o : cat->relations())
                for (const index_desc& x : o->indexes)
                    if (x.name == n.last() && !r)
                        r = o.get();
        if (r && r->k == relation_desc::kind::partitioned && block)
        {
            db_error e = top_only("REINDEX " + kind);
            const schema_desc* sc = cat->schema(r->schema);
            e.context = "while reindexing partitioned " + std::string(s.target == "table" ? "table" : "index") + " \"" +
                        (sc ? sc->name : std::string()) + "." + (s.target == "table" ? r->name : n.last()) + "\"";
            return done(std::move(e), {});
        }
        if (r && r->k == relation_desc::kind::system && concurrently)
            return done(db_error{"0A000", "cannot reindex system catalogs concurrently"}, {});
        auto v = std::make_shared<ast::vacuum_statement>();
        v->cmd = ast::vacuum_statement::command::reindex;
        v->target = s.target;
        v->tables.emplace_back(n, std::vector<std::string>{});
        v->concurrently = concurrently;
        if (db_error e = ensure_txn(); !e.sqlstate.empty())
            return done(e, {});
        return run_ddl(*v, [v, done](db_error e, std::string) { done(e, e.sqlstate.empty() ? "REINDEX" : std::string()); });
    }
    if (block)
        return done(top_only("REINDEX " + kind), {});
    if (s.target == "system" && concurrently)
        return done(db_error{"0A000", "cannot reindex system catalogs concurrently"}, {});
    const principal p = who(*cat);
    oid schema = 0;
    if (s.target == "schema")
    {
        const std::string& name = s.tables[0].first.last();
        const schema_desc* sc = find_schema(cx, name);
        if (!sc)
            return done(db_error{"3F000", "schema \"" + name + "\" does not exist"}, {});
        if (!p.superuser && !p.has(sc->owner))
            return done(db_error{"42501", "must be owner of schema " + name}, {});
        schema = sc->id;
    }
    else
    {
        if (!s.tables.empty() && s.tables[0].first.last() != m_database)
            return done(db_error{"0A000", "can only reindex the currently open database"}, {});
        const database_desc* d = nullptr;
        auto g = m_cluster ? m_cluster->global_view() : nullptr;
        if (g)
            d = g->database(m_database);
        if (d && !p.superuser && !p.has(d->owner))
            return done(db_error{"42501", "must be owner of database " + m_database}, {});
    }
    // REINDEX SYSTEM: the catalogs are no trees of their own here.
    auto list = std::make_shared<std::vector<ast::qname>>();
    if (s.target != "system")
        for (const auto& r : cat->relations())
        {
            const schema_desc* sc = cat->schema(r->schema);
            if (!sc || r->schema == pg_catalog_namespace || r->schema == information_schema_namespace ||
                (sc->name.starts_with("pg_temp_") && sc->name != m_temp_name) || (schema && r->schema != schema))
                continue;
            if ((r->k != relation_desc::kind::table && r->k != relation_desc::kind::materialized_view) || r->indexes.empty())
                continue;
            // A table whose MAINTAIN this role lacks is passed over without a word, as ReindexMultipleTables does.
            if (bind_error re; !check_relation_rights(cx, *r, acl::maintain, re))
                continue;
            ast::qname q;
            q.parts = {sc->name, r->name};
            list->push_back(std::move(q));
        }
    std::weak_ptr<bool> alive = m_alive;
    auto at = std::make_shared<size_t>(0);
    auto step = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weak_step = step;
    *step = [this, alive, list, at, weak_step, done, concurrently]() {
        if (alive.expired())
            return;
        auto step = weak_step.lock();
        if (*at == list->size())
            return done({}, "REINDEX");
        if (db_error e = ensure_txn(); !e.sqlstate.empty())
            return done(e, {});
        auto v = std::make_shared<ast::vacuum_statement>();
        v->cmd = ast::vacuum_statement::command::reindex;
        v->target = "table";
        v->concurrently = concurrently;
        v->tables.emplace_back((*list)[*at], std::vector<std::string>{});
        run_ddl(*v, [this, alive, v, at, step, done](db_error e, std::string) {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
                return done(e, {});
            commit_txn([this, alive, at, step, done](db_error e, bool rolled_back) {
                if (alive.expired())
                    return;
                if (!e.sqlstate.empty())
                    return done(e, {});
                if (rolled_back)
                    return done(db_error{"40001", "REINDEX's transaction was rolled back"}, {});
                ++*at;
                m_engine.later([alive, step] {
                    if (!alive.expired())
                        (*step)();
                });
            });
        });
    };
    (*step)();
}

void db_session::run_vacuum(const ast::statement& st, std::function<void(db_error, std::string)> done, bool rebuilt)
{
    const auto& s = static_cast<const ast::vacuum_statement&>(st);
    if (s.cmd == ast::vacuum_statement::command::reindex)
        return run_reindex(s, std::move(done));
    if (s.cmd != ast::vacuum_statement::command::vacuum && !rebuilt)
        return run_repack(s, std::move(done));
    const std::string tag = s.vacuum ? "VACUUM" : "ANALYZE";
    if (s.vacuum && m_pl_command)
        return done(db_error{"25001", "VACUUM cannot be executed from a function or procedure"}, {});
    if (s.vacuum && m_explicit)
        return done(db_error{"25001", "VACUUM cannot run inside a transaction block"}, {});
    const uint64_t began = mono_us();
    if (s.vacuum && s.full && !rebuilt)
        return vacuum_full(s, [this, &st, done, began](db_error e, std::string t) {
            const auto& v = static_cast<const ast::vacuum_statement&>(st);
            if (!e.sqlstate.empty() || !v.analyze)
            {
                if (e.sqlstate.empty())
                    e = count_vacuum(v, began);
                return done(e, e.sqlstate.empty() ? t : std::string());
            }
            run_vacuum(st, done, true);
        });
    // The trees are copy-on-write and old versions go with their last reader: VACUUM has nothing to reclaim.
    if (s.vacuum)
        if (db_error e = count_vacuum(s, began); !e.sqlstate.empty())
            return done(e, {});
    if (!s.analyze)
        return done({}, tag);
    if (db_error e = ensure_txn(); !e.sqlstate.empty())
        return done(e, {});
    auto tables = std::make_shared<std::vector<std::shared_ptr<const relation_desc>>>();
    if (db_error e = vacuum_tables(s, *tables); !e.sqlstate.empty())
        return done(e, {});
    // Each table read at the latest committed states (or as its own transaction sees it), its figures written as DDL.
    struct reading
    {
        std::unique_ptr<analyze_run> run;
        tree_id locked{0};
        uint64_t began{0};
    };
    auto cur = std::make_shared<reading>();
    auto at = std::make_shared<size_t>(0);
    std::weak_ptr<bool> alive = m_alive;
    auto go = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weak_go = go;
    *go = [this, alive, tables, cur, at, weak_go, tag, done]() {
        if (alive.expired())
            return;
        auto go = weak_go.lock();
        for (;;)
        {
            if (*at >= tables->size())
                return done({}, tag);
            const auto& r = (*tables)[*at];
            // Postgres' ShareUpdateExclusiveLock: no DDL changes the table while it is read, and the table is taken
            // again once the lock is held, as a DDL that held it may have committed meanwhile (its row is rewritten).
            if (!cur->run && cur->locked != r->tree)
            {
                const tree_id t = r->tree;
                return m_txn->lock_table(t, table_mode::share_update_exclusive, lock_wait::block,
                                         [this, alive, go, cur, tables, at, t, done](db_error e) {
                                             if (alive.expired())
                                                 return;
                                             if (!e.sqlstate.empty())
                                                 return done(e, {});
                                             cur->locked = t;
                                             // A lock given up at a commit comes before the engine read its catalog.
                                             m_engine.catalog_changed([this, alive, go, tables, at] {
                                                 if (alive.expired())
                                                     return;
                                                 const oid id = (*tables)[*at]->id;
                                                 std::shared_ptr<const relation_desc> now;
                                                 if (const auto v = catalog_for_statement())
                                                     for (const auto& sp : v->relations())
                                                         if (sp->id == id)
                                                             now = sp;
                                                 if (!now)
                                                     ++*at;
                                                 else
                                                     (*tables)[*at] = std::move(now);
                                                 (*go)();
                                             });
                                         });
            }
            if (!cur->run)
            {
                cur->began = mono_us();
                // Postgres' ANALYZE counts the rows its own transaction inserted, as a query string's INSERT before it.
                cur->run = std::make_unique<analyze_run>(m_engine.store(), r, m_txn->changed(r->tree) ? m_txn : nullptr);
            }
            const step got = cur->run->run([this, alive, go] {
                m_engine.later([alive, go] {
                    if (!alive.expired())
                        (*go)();
                });
            });
            if (got == step::wait)
                return;
            if (got == step::error)
                return done(db_error{"XX001", "a row of \"" + r->name + "\" does not decode"}, {});
            std::vector<catalog_change> ch;
            catalog::put_statistics(r->id, cur->run->result(), ch);
            relation_desc counted = *r;
            counted.rows = cur->run->result().rows;
            counted.pages = static_cast<uint64_t>(cur->run->result().pages);
            catalog::put_relation(counted, ch);
            for (const catalog_change& c : ch)
                if (db_error e = m_txn->put_statistics(c.key, c.row); !e.sqlstate.empty())
                    return done(e, {});
            m_cat_changes.insert(m_cat_changes.end(), ch.begin(), ch.end());
            m_cat_written = true;
            m_cat_view.reset();
            if (r->tree)
            {
                // As Postgres' pgstat_report_analyze, whether or not the transaction commits.
                rel_stats& rs = m_engine.rel_stats().tables[r->tree];
                const double ms = static_cast<double>(mono_us() - cur->began) / 1000.0;
                (m_autovacuum ? rs.autoanalyze_count : rs.analyze_count)++;
                (m_autovacuum ? rs.total_autoanalyze_ms : rs.total_analyze_ms) += ms;
                (m_autovacuum ? rs.last_autoanalyze : rs.last_analyze) = pg_now_us();
                rs.n_live_tup = static_cast<uint64_t>(cur->run->result().rows);
                rs.n_mod_since_analyze = 0;
            }
            cur->run.reset();
            ++*at;
        }
    };
    (*go)();
}

db_error db_session::vacuum_tables(const ast::vacuum_statement& s, std::vector<std::shared_ptr<const relation_desc>>& out)
{
    auto cat = catalog_for_statement();
    if (s.tables.empty())
    {
        for (const auto& r : cat->relations())
            if (r->k == relation_desc::kind::table && r->schema != pg_catalog_namespace)
                out.push_back(r);
        return {};
    }
    for (const auto& [n, cols] : s.tables)
    {
        const relation_desc* r = nullptr;
        if (n.parts.size() == 1)
            r = cat->resolve(n.parts[0], binding(*cat).search_path);
        else if (const schema_desc* sc = n.parts.size() == 2 ? find_schema(binding(*cat), n.parts[0]) : nullptr)
            r = cat->relation(sc->id, n.parts[1]);
        if (!r)
            return db_error{"42P01", "relation \"" + n.last() + "\" does not exist"};
        for (const auto& sp : cat->relations())
            if (sp.get() == r)
                out.push_back(sp);
    }
    return {};
}

db_error db_session::count_vacuum(const ast::vacuum_statement& s, uint64_t began_us)
{
    std::vector<std::shared_ptr<const relation_desc>> tables;
    if (db_error e = vacuum_tables(s, tables); !e.sqlstate.empty() || !m_track_counts)
        return e;
    const double ms = static_cast<double>(mono_us() - began_us) / 1000.0;
    const int64_t now = pg_now_us();
    for (const auto& r : tables)
        if (r->tree)
        {
            rel_stats& rs = m_engine.rel_stats().tables[r->tree];
            ++rs.vacuum_count;
            rs.total_vacuum_ms += ms;
            rs.last_vacuum = now;
            rs.n_dead_tup = 0;
            rs.n_ins_since_vacuum = 0;
        }
    return {};
}

void db_session::run_set_constraints(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& s = static_cast<const ast::set_constraints_statement&>(st);
    // Postgres warns and does nothing outside a transaction block, the implicit one of a query string included.
    const bool in_string = m_at < m_stmts.size() && m_stmts.size() > 1;
    if (!m_explicit && !in_string && m_atomic.empty())
    {
        say(pg::sql_error{"25P01", "SET CONSTRAINTS can only be used in transaction blocks", "", "", 0, {}, true});
        return done({}, "SET CONSTRAINTS");
    }
    // Each name is every deferrable constraint of that name in the schemas the search path (or its qualifier) gives.
    auto cat = catalog_for_statement();
    const bind_context cx = binding(*cat);
    std::vector<std::string> names;
    for (const ast::qname& q : s.names)
    {
        const std::string want = q.last();
        const std::string qualifier = q.parts.size() >= 2 ? q.parts[q.parts.size() - 2] : std::string();
        bool found = false, deferrable = true;
        // find_schema reads pg_temp as this session's own temporary schema.
        const schema_desc* named = qualifier.empty() ? nullptr : find_schema(cx, qualifier);
        const schema_desc* own_temp = find_schema(cx, "pg_temp");
        for (const auto& r : cat->relations())
        {
            const schema_desc* sc = cat->schema(r->schema);
            const std::string sname = sc ? sc->name : std::string();
            const bool visible =
                qualifier.empty()
                    ? (own_temp && r->schema == own_temp->id) ||
                          std::find(cx.search_path.begin(), cx.search_path.end(), sname) != cx.search_path.end()
                    : named && r->schema == named->id;
            if (!visible)
                continue;
            for (const constraint_desc& c : r->constraints)
                if (c.name == want)
                {
                    found = true;
                    deferrable = deferrable && c.deferrable;
                }
        }
        if (!found)
            return done(db_error{"42704", "constraint \"" + want + "\" does not exist"}, {});
        if (!deferrable)
            return done(db_error{"42809", "constraint \"" + want + "\" is not deferrable"}, {});
        names.push_back(want);
    }
    if (db_error e = ensure_txn(); !e.sqlstate.empty())
        return done(e, {});
    m_txn->set_constraints(std::move(names), s.deferred, [done](db_error e) {
        if (e)
            return done(std::move(e), {});
        done({}, "SET CONSTRAINTS");
    });
}

void db_session::run_copy(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& s = static_cast<const ast::copy_statement&>(st);
    if (s.w != ast::copy_statement::where_::stdio)
        return done(db_error{"0A000", "COPY to or from a file or a program is not supported: use STDIN or STDOUT, as "
                                      "psql's \\copy does"},
                    {});
    if (s.from)
        if (db_error e = room_to_write(); !e.sqlstate.empty())
            return done(e, {});
    // The relation first, then the options, then the columns, as Postgres' DoCopy meets them.
    copy_options opts;
    db_error oe;
    auto cat = catalog_for_statement();
    bind_context cx = binding(*cat);
    auto p = std::make_shared<prepared>();
    p->runs_plan = true;
    p->p = std::make_shared<plan>();
    plan_error pe;
    std::vector<std::string> names;
    if (s.from || !s.query)
    {
        const relation_desc* r = nullptr;
        if (s.table.parts.size() == 1)
            r = cat->resolve(s.table.parts[0], cx.search_path);
        else if (const schema_desc* sc = s.table.parts.size() == 2 ? find_schema(cx, s.table.parts[0]) : nullptr)
            r = cat->relation(sc->id, s.table.parts[1]);
        if (!r)
        {
            db_error ne{"42P01", "relation \"" + s.table.last() + "\" does not exist"};
            return done(ne, {});
        }
        if (bind_error re; !check_relation_rights(cx, *r, s.from ? acl::insert : acl::select, re))
            return done(failed(re), {});
        // COPY FROM writes past the policies' checks, as Postgres refuses it; COPY TO reads through its SELECT.
        if (s.from)
        {
            bool rls = false;
            bind_error re;
            if (!row_security_applies(cx, *r, rls, re))
                return done(failed(re), {});
            if (rls)
            {
                db_error ce{"0A000", "COPY FROM not supported with row-level security"};
                ce.hint = "Use INSERT statements instead.";
                return done(ce, {});
            }
        }
        if (!copy_options_of(s.options, s.from, opts, oe))
            return done(oe, {});
        if (!s.from)
        {
            // COPY t TO reads a table, a partitioned one through its partitions, or a populated materialized view.
            if (r->k == relation_desc::kind::view)
            {
                db_error ke{"42809", "cannot copy from view \"" + r->name + "\""};
                ke.hint = "Try the COPY (SELECT ...) TO variant.";
                return done(ke, {});
            }
            if (r->k == relation_desc::kind::materialized_view && !r->populated)
            {
                db_error ke{"0A000", "cannot copy from unpopulated materialized view \"" + r->name + "\""};
                ke.hint = "Use the REFRESH MATERIALIZED VIEW command.";
                return done(ke, {});
            }
            if (r->k == relation_desc::kind::sequence)
                return done(db_error{"42809", "cannot copy from sequence \"" + r->name + "\""}, {});
            if (r->k != relation_desc::kind::table && r->k != relation_desc::kind::materialized_view &&
                r->k != relation_desc::kind::partitioned)
                return done(db_error{"42809", "cannot copy from non-table relation \"" + r->name + "\""}, {});
        }
        // Postgres' CopyGetAttnums: no generated column, none twice.
        std::vector<uint16_t> cols;
        if (s.columns.empty())
        {
            for (size_t i = 0; i < r->columns.size(); ++i)
                if (!r->columns[i].dropped && !r->columns[i].generated_sql)
                    cols.push_back(static_cast<uint16_t>(i));
        }
        else
            for (const std::string& n : s.columns)
            {
                const column_desc* c = r->column(n);
                if (!c)
                    return done(db_error{"42703", "column \"" + n + "\" of relation \"" + r->name + "\" does not exist"},
                                {});
                if (c->generated_sql)
                    return done(db_error{"42P10", "column \"" + n + "\" is a generated column",
                                         "Generated columns cannot be used in COPY."},
                                {});
                const uint16_t at = static_cast<uint16_t>(c->attnum - 1);
                if (std::find(cols.begin(), cols.end(), at) != cols.end())
                    return done(db_error{"42701", "column \"" + n + "\" specified more than once"}, {});
                cols.push_back(at);
            }
        for (const uint16_t c : cols)
            names.push_back(r->columns[c].name);
        if (s.from)
        {
            std::shared_ptr<const relation_desc> rel;
            for (const auto& sp : cat->relations())
                if (sp.get() == r)
                    rel = sp;
            bound::expr_ptr where;
            if (s.where)
            {
                bind_error be;
                if (!bind_expression(*s.where, rel, cx, type_ref{types::bool_, -1}, where, be, expression_kind::copy_where))
                {
                    db_error we{be.sqlstate, be.message, be.detail};
                    we.hint = be.hint;
                    we.position = be.position;
                    return done(we, {});
                }
            }
            if (r->k == relation_desc::kind::partitioned && opts.freeze)
                return done(db_error{"0A000", "cannot perform COPY FREEZE on a partitioned table"}, {});
            if (r->k != relation_desc::kind::table && r->k != relation_desc::kind::partitioned)
            {
                const char* what = r->k == relation_desc::kind::view                ? "view"
                                   : r->k == relation_desc::kind::materialized_view ? "materialized view"
                                   : r->k == relation_desc::kind::sequence          ? "sequence"
                                                                                    : "non-table relation";
                db_error ke{"42809", std::string("cannot copy to ") + what + " \"" + r->name + "\""};
                if (r->k == relation_desc::kind::view)
                    ke.hint = "To enable copying to a view, provide an INSTEAD OF INSERT trigger.";
                return done(ke, {});
            }
            // FREEZE writes rows nobody else may see before the commit: the table's tree must be this subtransaction's.
            if (opts.freeze && !(m_txn && m_txn->created_in_subtransaction(r->tree)))
                return done(db_error{"55000", "cannot perform COPY FREEZE because the table was not created or "
                                              "truncated in the current subtransaction"},
                            {});
            if (!make_copy_plan(*r, cols, opts, where.get(), planning(cx), *p->p, pe))
                return done(db_error{pe.sqlstate, pe.message}, {});
            p->made_at = cat;
            m_out->copy_in(static_cast<uint16_t>(cols.size()), false);
            return run_query(p, {}, *m_out, false, 0, std::move(done));
        }
        // COPY t TO: the table's rows as SELECT gives them, in its key order.
        std::string sql = "SELECT ";
        const auto quote = [](const std::string& n) {
            std::string q = "\"";
            for (const char ch : n)
                q += ch == '"' ? std::string("\"\"") : std::string(1, ch);
            return q + "\"";
        };
        for (size_t i = 0; i < names.size(); ++i)
            sql += (i ? ", " : "") + quote(names[i]);
        const auto from = [&](const relation_desc& t) {
            const schema_desc* sc = cat->schema(t.schema);
            return (sc ? quote(sc->name) + "." : std::string()) + quote(t.name);
        };
        bind_context leaves_cx = cx;
        bool rls = false;
        if (bind_error re; r->k == relation_desc::kind::partitioned && !row_security_applies(cx, *r, rls, re))
            return done(failed(re), {});
        if (r->k == relation_desc::kind::partitioned && !rls)
        {
            // Postgres 19's COPY TO of a partitioned table: each leaf whole, breadth first and by oid as
            // find_all_inheritors lists them, under the root's rights alone.
            std::vector<const relation_desc*> todo{r};
            const std::string cols = sql.substr(6);
            sql.clear();
            for (size_t i = 0; i < todo.size(); ++i)
            {
                if (todo[i]->k != relation_desc::kind::partitioned)
                    sql += (sql.empty() ? "SELECT " : " UNION ALL SELECT ") + cols + " FROM ONLY " + from(*todo[i]);
                for (const relation_desc* c : cat->partitions(todo[i]->id))
                    todo.push_back(c);
            }
            if (sql.empty())
                sql = "SELECT " + cols + " FROM " + from(*r) + " WHERE false";
            leaves_cx.superuser = true;
            leaves_cx.who.superuser = true;
        }
        else
            sql += " FROM " + from(*r);
        std::vector<ast::statement_ptr> stmts;
        pg::sql_error perr;
        if (!parse_one(sql, stmts, perr))
            return done(db_error{perr.sqlstate, perr.message}, {});
        bind_error be;
        if (!db::bind(*stmts[0], leaves_cx, p->q, be))
            return done(db_error{be.sqlstate, be.message}, {});
    }
    else
    {
        if (!copy_options_of(s.options, s.from, opts, oe))
            return done(oe, {});
        bind_error be;
        detail::binder b(cx, be);
        if (!b.select(*s.query, nullptr, p->q))
            return done(db_error{be.sqlstate, be.message, be.detail}, {});
        for (const target_entry& t : p->q->targets)
            if (!t.junk)
                names.push_back(t.name);
    }
    if (!make_plan(*p->q, planning(cx), *p->p, pe))
        return done(db_error{pe.sqlstate, pe.message}, {});
    p->made_at = cat;
    // FORMAT json sends each row as one text column.
    const bool json = opts.fmt == copy_options::format::json;
    m_out->copy_out(json ? 1 : static_cast<uint16_t>(p->p->types.size()), false);
    auto held = std::make_shared<copy_options>(opts);
    if (json && opts.force_array)
        m_out->copy_data("[\n");
    if (opts.header)
    {
        std::string line;
        copy_header(names, opts, line);
        m_out->copy_data(line);
    }
    std::vector<bool> fq(names.size(), false);
    for (const std::string& n : opts.force_quote)
    {
        const auto it = std::find(names.begin(), names.end(), n);
        if (it == names.end())
            return done(db_error{"42P10", "FORCE_QUOTE column \"" + n + "\" not referenced by COPY"}, {});
        fq[static_cast<size_t>(it - names.begin())] = true;
    }
    const bool closing = json && opts.force_array;
    run_query(
        p, {}, *m_out, false, 0,
        [this, done, closing](db_error e, std::string tag) {
            if (!e.sqlstate.empty())
                return done(e, {});
            if (closing)
                m_out->copy_data("]\n");
            // SELECT's count is COPY's.
            done({}, "COPY" + tag.substr(tag.find(' ')));
        },
        {},
        [held, fq, json, names](work& w) {
            w.copy_opts = *held;
            w.out.copy = &w.copy_opts;
            w.out.force_quote = fq;
            if (json)
                w.out.names = names;
        });
}

void db_session::copy_data(std::string_view bytes)
{
    if (m_copy_hold.on)
        return void(m_copy_hold.bytes.append(bytes));
    if (!m_work)
        return;
    if (m_work->run)
        m_work->run->copy_data(bytes);
    else
        m_work->copy_pending.append(bytes);
}

bool db_session::copy_full() const
{
    // Before its run begins, the data waits in copy_pending, which the run takes whole once it does.
    if (m_copy_hold.on || !m_work)
        return false;
    return m_work->run ? m_work->run->copy_full() : false;
}

void db_session::copy_done(bool fail, std::string_view message)
{
    if (m_copy_hold.on)
    {
        if (fail)
            m_copy_hold.failed = std::string(message);
        else
            m_copy_hold.ended = true;
        return;
    }
    if (!m_work)
        return;
    if (!m_work->run)
    {
        if (fail)
            m_work->copy_failed = std::string(message);
        else
            m_work->copy_ended = true;
        return;
    }
    if (fail)
        m_work->run->copy_fail(std::string(message));
    else
        m_work->run->copy_done();
}

// ── DDL ─────────────────────────────────────────────────────────────────────

void db_session::run_ddl(const ast::statement& s, std::function<void(db_error, std::string)> done)
{
    if (db_error e = ensure_txn(); !e.sqlstate.empty())
        return done(e, {});
    if (m_txn->read_only())
        return done(db_error{"25006", "cannot execute " + ddl_command(s) + " in a read-only transaction"}, {});
    // TRUNCATE's statement triggers: BEFORE ones first, then the TRUNCATE, then AFTER ones, as for a change.
    if (s.kind == ast::stmt_kind::truncate && !std::exchange(m_truncate_fired, false))
    {
        auto before = std::make_shared<std::vector<trigger_event>>(), after = std::make_shared<std::vector<trigger_event>>();
        auto cat = catalog_for_statement();
        const auto path = binding(*cat).search_path;
        for (const ast::qname& n : static_cast<const ast::truncate_statement&>(s).tables)
        {
            const schema_desc* sc = n.parts.size() > 1 ? cat->schema(n.parts[n.parts.size() - 2]) : nullptr;
            const relation_desc* r = sc ? cat->relation(sc->id, n.last()) : cat->resolve(n.last(), path);
            if (!r)
                continue;
            for (const trigger_desc& t : r->triggers)
                if ((t.type & trigger_truncate) && !(t.type & trigger_row) && t.enabled != 'D' && t.enabled != 'R')
                {
                    trigger_event ev;
                    ev.function = t.function;
                    ev.relation = r->id;
                    ev.name = t.name;
                    ev.type = t.type;
                    ev.op = 'T';
                    ev.args = t.args;
                    (t.type & trigger_before ? before : after)->push_back(std::move(ev));
                }
        }
        if (!before->empty() || !after->empty())
        {
            std::weak_ptr<bool> alive = m_alive;
            const ast::statement* st = &s;
            return fire_triggers(before, 0, [this, alive, st, after, done](db_error e) {
                if (alive.expired())
                    return;
                if (!e.sqlstate.empty())
                {
                    if (m_txn)
                        m_txn->abort_with(e);
                    return done(e, {});
                }
                m_truncate_fired = true;
                run_ddl(*st, [this, alive, after, done](db_error e, std::string tag) {
                    if (alive.expired())
                        return;
                    if (!e.sqlstate.empty() || after->empty())
                        return done(e, tag);
                    fire_triggers(after, 0, [this, done, tag](db_error e) {
                        if (e.sqlstate.empty())
                            return done({}, tag);
                        if (m_txn)
                            m_txn->abort_with(e);
                        done(e, {});
                    });
                });
            });
        }
    }
    // What frees room (DROP, TRUNCATE, VACUUM FULL) and a comment run past --max-bytes; what makes or changes does not.
    if (s.kind != ast::stmt_kind::drop && s.kind != ast::stmt_kind::truncate && s.kind != ast::stmt_kind::comment &&
        s.kind != ast::stmt_kind::vacuum)
        if (db_error e = room_to_write(); !e.sqlstate.empty())
        {
            m_txn->abort_with(e);
            return done(e, {});
        }
    if (m_temp_name.empty())
    {
        m_temp_name = "pg_temp_" + std::to_string(m_engine.next_temp());
        gucs_changed();
    }
    std::weak_ptr<bool> alive = m_alive;
    // A DDL another session committed is in the catalog it decides on, as is one it waits for below.
    if (m_engine.catalog_behind())
        return m_engine.catalog_changed([this, alive, st = &s, done]() mutable {
            if (!alive.expired())
                run_ddl(*st, std::move(done));
        });
    auto before = catalog_for_statement();
    bind_context cx = binding(*before);
    txn_env env(*m_txn, m_engine.cat());
    const size_t made = m_txn->created_mark();
    auto again = [this, alive, st = &s, made, done] {
        if (alive.expired() || !m_txn)
            return;
        m_txn->forget_created(made);
        // TRUNCATE's BEFORE triggers fired already.
        m_truncate_fired = st->kind == ast::stmt_kind::truncate;
        run_ddl(*st, done);
    };
    const bool spread = m_cluster && !m_part_held && m_cluster->part_slots() > 1;
    if (spread)
    {
        env.slots = m_cluster->part_slots();
        env.home = m_cluster->home_slot(m_database);
    }
    auto eff = std::make_shared<ddl_effect>();
    bind_error be;
    if (!execute_ddl(s, cx, env, *eff, be))
    {
        db_error e = failed(be);
        m_txn->abort_with(e);
        return done(e, {});
    }
    // Tables on other shards change with it in their participants, in this transaction (plan P3).
    const auto placed = [](const auto& r) { return r->place != 0; };
    eff->parts = spread && eff->view &&
                 (std::ranges::any_of(before->relations(), placed) || std::ranges::any_of(eff->view->relations(), placed));
    // Roles and databases' ACLs go to socketley_global first and stay, whatever the transaction comes to.
    if (!eff->global_changes.empty() && m_cluster)
    {
        auto changes = std::move(eff->global_changes);
        eff->global_changes.clear();
        return m_cluster->write_global(std::move(changes), [this, alive, before, eff, done, again](db_error e) {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
            {
                m_txn->abort_with(e);
                return done(e, {});
            }
            ddl_effects(before, eff, done, again);
        });
    }
    ddl_effects(before, eff, std::move(done), std::move(again));
}

void db_session::ddl_effects(std::shared_ptr<const catalog_view> before, std::shared_ptr<ddl_effect> eff,
                             std::function<void(db_error, std::string)> done, std::function<void()> again)
{
    // The relations it changes or drops are locked AccessExclusive first, as Postgres' DDL takes them.
    std::vector<tree_id> trees;
    for (const auto& r : before->relations())
    {
        const relation_desc* after = eff->view->relation(r->id);
        bool same = false;
        for (const auto& a : eff->view->relations())
            if (a.get() == r.get())
                same = true;
        if ((!after || !same) && r->tree)
            trees.push_back(r->tree);
        (void)after;
    }
    std::weak_ptr<bool> alive = m_alive;
    auto step = std::make_shared<std::function<void(size_t)>>();
    std::weak_ptr<std::function<void(size_t)>> weak_step = step;
    *step = [this, alive, trees, eff, weak_step, done, again, cat0 = before](size_t i) mutable {
        if (alive.expired())
            return;
        if (i < trees.size())
        {
            auto step = weak_step.lock();
            m_txn->lock_table(trees[i], table_mode::access_exclusive, lock_wait::block,
                              [this, alive, step, i, done](db_error e) mutable {
                                  if (alive.expired())
                                      return;
                                  if (!e.sqlstate.empty())
                                  {
                                      m_txn->abort_with(e);
                                      return done(e, {});
                                  }
                                  (*step)(i + 1);
                              });
            return;
        }
        // A DDL that committed while this one waited for its tables: this one is decided again over what it left, as
        // Postgres resolves its names under their locks.
        if (m_engine.catalog_behind())
            return m_engine.catalog_changed([alive, step = weak_step.lock(), i] {
                if (!alive.expired())
                    (*step)(i);
            });
        if (catalog_for_statement() != cat0)
            return again();
        for (const std::string& n : eff->notices)
        {
            // DDL writes a warning with its level in front, as psql shows it.
            constexpr std::string_view w = "WARNING:  ";
            if (n.starts_with(w))
                say(pg::sql_error{"01007", n.substr(w.size()), "", "", 0, {}, true});
            else if (const size_t d = n.find("\nDETAIL:  "); d != std::string::npos)
                say(pg::sql_error{"00000", n.substr(0, d), n.substr(d + 10), "", 0});
            else
                say(pg::sql_error{"00000", n, "", "", 0});
        }
        m_on_commit.insert(m_on_commit.end(), eff->on_commits.begin(), eff->on_commits.end());
        // The catalog's rows, the trees that go, the sequences set.
        for (const catalog_change& c : eff->changes)
        {
            db_error e = c.row ? m_txn->put(catalog_tree, c.key, *c.row) : m_txn->erase(catalog_tree, c.key);
            if (!e.sqlstate.empty())
                return done(e, {});
        }
        for (const auto& [state, v] : eff->sequence_sets)
        {
            const std::string row = sequence_state(v);
            if (db_error e = m_txn->put(state, "", row); !e.sqlstate.empty())
                return done(e, {});
            m_seq_written.push_back(state);
        }
        m_seq_rebased.insert(m_seq_rebased.end(), eff->sequence_rebases.begin(), eff->sequence_rebases.end());
        if (!eff->added_labels.empty())
            if (const auto base = m_engine.catalog_now())
                for (const auto& [type, label] : eff->added_labels)
                    if (std::ranges::any_of(base->enums(), [&](const enum_desc& d) { return d.id == type; }))
                    {
                        m_new_labels.emplace_back(type, label, m_cat_changes.size());
                        enum_label_pending(type, label, this, true);
                    }
        const auto before = m_track_counts && !eff->changes.empty() ? catalog_for_statement() : nullptr;
        if (!eff->changes.empty())
            m_txn->capture_view(before ? before : catalog_for_statement());
        m_cat_changes.insert(m_cat_changes.end(), eff->changes.begin(), eff->changes.end());
        m_cat_written = m_cat_written || !eff->changes.empty();
        m_cat_view.reset();
        if (before)
            count_index_builds(*before);
        if (!eff->truncated.empty())
            m_txn->changed();
        if (m_txn->captures())
            for (const tree_id t : eff->truncated)
                m_txn->capture(t, 't', {}, {}, {});
        // The rows a DDL step writes itself (a rewrite, a fill, a view's query) are none a reader of the feed asked for.
        m_txn->hold_capture(true);
        m_txn->ddl_snapshot(true);
        // The indexes to fill and the constraints to check, one after the other, over the rows the table has.
        auto rewrites = std::make_shared<size_t>(0);
        auto conversions = std::make_shared<size_t>(0);
        auto fills = std::make_shared<size_t>(0);
        auto checks = std::make_shared<size_t>(0);
        auto col_fills = std::make_shared<size_t>(0);
        auto finish = std::make_shared<std::function<void()>>();
        std::weak_ptr<std::function<void()>> weak_finish = finish;
        *finish = [this, alive, eff, rewrites, conversions, fills, col_fills, checks, weak_finish, done]() mutable {
            if (alive.expired())
                return;
            auto finish = weak_finish.lock();
            auto fail = [this, done](db_error e) {
                m_txn->hold_capture(false);
                m_txn->ddl_snapshot(false);
                m_txn->abort_with(e);
                done(e, {});
            };
            if (*rewrites < eff->rewrites.size())
            {
                const auto& w = eff->rewrites[(*rewrites)++];
                return rewrite_table(w.table, w.from, w.same_key, [finish, fail](db_error e) mutable {
                    if (!e.sqlstate.empty())
                        return fail(e);
                    (*finish)();
                });
            }
            if (*conversions < eff->conversions.size())
            {
                const auto& cv = eff->conversions[(*conversions)++];
                return convert_table(cv, [finish, fail](db_error e) mutable {
                    if (!e.sqlstate.empty())
                        return fail(e);
                    (*finish)();
                });
            }
            if (*fills < eff->fills.size())
            {
                const auto& f = eff->fills[(*fills)++];
                return fill_index(f.table, f.index, [finish, fail](db_error e) mutable {
                    if (!e.sqlstate.empty())
                        return fail(e);
                    (*finish)();
                });
            }
            if (*col_fills < eff->column_fills.size())
            {
                const auto& cf = eff->column_fills[(*col_fills)++];
                auto cat = catalog_for_statement();
                const relation_desc* rel = cat->relation(cf.relation);
                const schema_desc* sc = rel ? cat->schema(rel->schema) : nullptr;
                if (!rel || !sc)
                    return (*finish)();
                return run_internal_tag("UPDATE " + quote_identifier(sc->name) + "." + quote_identifier(rel->name) +
                                            " SET " + quote_identifier(cf.column) + " = DEFAULT",
                                        true, [finish, fail](db_error e, uint64_t, std::string) mutable {
                                            if (!e.sqlstate.empty())
                                                return fail(e);
                                            (*finish)();
                                        });
            }
            if (*checks < eff->validations.size())
            {
                const auto& v = eff->validations[(*checks)++];
                return validate(v, [finish, fail](db_error e) mutable {
                    if (!e.sqlstate.empty())
                        return fail(e);
                    (*finish)();
                });
            }
            if (eff->view_rows)
            {
                // A view's query reads at the transaction's snapshot, as Postgres' CREATE ... AS and REFRESH do.
                m_txn->ddl_snapshot(false);
                const ddl_effect::view_fill f = *eff->view_rows;
                eff->view_rows.reset();
                return fill_view(f, [eff, finish, fail](db_error e, uint64_t rows) mutable {
                    if (!e.sqlstate.empty())
                        return fail(e);
                    // CREATE MATERIALIZED VIEW reports the rows it put in, as CREATE TABLE AS does.
                    if (eff->tag == "CREATE MATERIALIZED VIEW")
                        eff->tag = "SELECT " + std::to_string(rows);
                    (*finish)();
                });
            }
            // The trees that go, last: a rewrite and the fills read them until here.
            for (const tree_id t : eff->dropped)
                if (db_error e = m_txn->drop_tree(t); !e.sqlstate.empty())
                    return fail(e);
            m_txn->hold_capture(false);
            m_txn->ddl_snapshot(false);
            done({}, eff->tag);
        };
        // The participants first: a fill here of a table with leaves there reads them by the new columns.
        if (!eff->parts)
            return (*finish)();
        part_ddl(*cat0, *eff->view, eff->truncated, [this, alive, finish, done](db_error e) mutable {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
            {
                m_txn->hold_capture(false);
                m_txn->ddl_snapshot(false);
                m_txn->abort_with(e);
                return done(e, {});
            }
            (*finish)();
        });
    };
    (*step)(0);
}

void db_session::count_index_builds(const catalog_view& before)
{
    // Postgres reads the table once per index it builds, an empty one too, and counts that read as a Seq Scan.
    const auto after = catalog_for_statement();
    const int64_t now = pg_now_us();
    for (const auto& r : after->relations())
    {
        if (!r->tree || r->indexes.empty())
            continue;
        const relation_desc* was = before.relation(r->id);
        uint64_t built = 0;
        for (const index_desc& x : r->indexes)
            built += !was || std::ranges::none_of(was->indexes, [&](const index_desc& y) { return y.id == x.id; });
        if (!built)
            continue;
        auto& st = m_engine.rel_stats().tables[r->tree];
        st.seq_scan += built;
        st.seq_tup_read += built * st.n_live_tup;
        st.last_seq_scan = now;
    }
}

void db_session::fill_view(const ddl_effect::view_fill& f, std::function<void(db_error, uint64_t)> done)
{
    auto cat = catalog_for_statement();
    const relation_desc* r = cat->relation(f.relation);
    const schema_desc* sc = r ? cat->schema(r->schema) : nullptr;
    if (!r || !sc)
        return done({}, 0);
    // The query runs with the rights CREATE checked it with, as Postgres runs it as the view's owner.
    const std::string insert = "INSERT INTO " + quote_identifier(sc->name) + "." + quote_identifier(r->name) + " " + r->view_sql;
    const std::string view = r->name;
    const bool concurrently = f.concurrently;
    std::weak_ptr<bool> alive = m_alive;
    std::function<void()> fill = [this, alive, insert, concurrently, done]() {
        run_internal_tag(insert, true, [alive, concurrently, done](db_error e, uint64_t, std::string tag) {
            if (alive.expired())
                return;
            // A plain REFRESH builds its unique indexes again, and refuses a duplicate as CREATE UNIQUE INDEX does.
            if (e.sqlstate == "23505" && !concurrently)
                if (const size_t a = e.message.find('"'), b = e.message.rfind('"'); a != b && b != std::string::npos)
                {
                    e.message = "could not create unique index " + e.message.substr(a, b - a + 1);
                    if (const size_t d = e.detail.rfind(" already exists."); d != std::string::npos)
                        e.detail = e.detail.substr(0, d) + " is duplicated.";
                }
            const size_t sp = tag.rfind(' ');
            done(e, e.sqlstate.empty() && sp != std::string::npos ? std::strtoull(tag.c_str() + sp + 1, nullptr, 10) : 0);
        }, nullptr, true);
    };
    if (!concurrently)
        return fill();
    // refresh_by_match_merge: the rows no longer there go, the new ones come; a row matches by the unique index's
    // columns and every column's text, as Postgres' join on the key and the record image.
    std::vector<std::string> cols;
    for (const column_desc& c : r->columns)
        if (!c.dropped)
            cols.push_back(quote_identifier(c.name));
    std::string match;
    for (const index_desc& x : r->indexes)
        if (x.unique && !x.where_sql && x.valid && std::none_of(x.columns.begin(), x.columns.end(), [](int16_t a) {
                return a == 0;
            }))
        {
            for (const int16_t a : x.columns)
                if (const column_desc* c = a > 0 && static_cast<size_t>(a) <= r->columns.size() ? &r->columns[a - 1] : nullptr)
                    match += (match.empty() ? "" : " AND ") + ("n." + quote_identifier(c->name)) + " = m." +
                             quote_identifier(c->name);
            break;
        }
    for (const std::string& c : cols)
        match += " AND n." + c + "::text IS NOT DISTINCT FROM m." + c + "::text";
    std::string list;
    for (const std::string& c : cols)
        list += (list.empty() ? "" : ", ") + c;
    const std::string mv = quote_identifier(sc->name) + "." + quote_identifier(r->name);
    const std::string newdata = "(" + r->view_sql + ") n(" + list + ")";
    const std::string del = "DELETE FROM " + mv + " m WHERE NOT EXISTS (SELECT 1 FROM " + newdata + " WHERE " + match + ")";
    const std::string ins = "INSERT INTO " + mv + " SELECT n.* FROM " + newdata + " WHERE NOT EXISTS (SELECT 1 FROM " + mv +
                            " m WHERE " + match + ")";
    const tree_id tree = r->tree;
    fill = [this, alive, del, ins, tree, done]() {
        // ExclusiveLock, as Postgres': readers go on, another refresh or a writer waits.
        m_txn->lock_table(tree, table_mode::exclusive, lock_wait::block, [this, alive, del, ins, done](db_error e) {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
                return done(e, 0);
            run_internal_tag(del, true, [this, alive, ins, done](db_error e, uint64_t, std::string) {
                if (alive.expired())
                    return;
                if (!e.sqlstate.empty())
                    return done(e, 0);
                run_internal_tag(ins, true, [alive, done](db_error e, uint64_t, std::string) {
                    if (!alive.expired())
                        done(e, 0);
                }, nullptr, true);
            }, nullptr, true);
        });
    };
    // The new rows may hold no two equal ones without a NULL.
    auto first = std::make_shared<std::vector<std::optional<std::string>>>();
    run_internal_tag("SELECT x::text FROM (" + r->view_sql + ") x WHERE x IS NOT NULL GROUP BY 1 HAVING count(*) > 1 LIMIT 1",
                     true, [alive, first, view, fill, done](db_error e, uint64_t rows, std::string) {
                         if (alive.expired())
                             return;
                         if (!e.sqlstate.empty())
                             return done(e, 0);
                         if (rows)
                             return done(db_error{"23505", "new data for materialized view \"" + view +
                                                               "\" contains duplicate rows without any null columns",
                                                  "Row: " + (first->empty() ? std::string() : first->front().value_or(""))},
                                         0);
                         fill();
                     }, first);
}

void db_session::convert_table(const ddl_effect::conversion& cv, std::function<void(db_error)> done)
{
    auto cat = catalog_for_statement();
    const relation_desc* r = cv.table ? cat->relation(cv.table->id) : nullptr;
    const relation_desc* h = cat->relation(cv.hidden);
    const schema_desc* sc = r ? cat->schema(r->schema) : nullptr;
    if (!r || !h || !sc)
        return done({});
    std::string cols, exprs;
    for (const column_desc& c : r->columns)
    {
        if (c.dropped)
            continue;
        const auto u = cv.using_sql.find(c.attnum);
        cols += (cols.empty() ? "" : ", ") + quote_identifier(c.name);
        exprs += (exprs.empty() ? "" : ", ") + (u == cv.using_sql.end() ? quote_identifier(c.name) : "(" + u->second + ")");
    }
    const std::string schema = quote_identifier(sc->name);
    const std::string sql = "INSERT INTO " + schema + "." + quote_identifier(r->name) + " (" + cols +
                            ") OVERRIDING SYSTEM VALUE SELECT " + exprs + " FROM " + schema + "." +
                            quote_identifier(h->name) + " AS " + quote_identifier(r->name);
    std::weak_ptr<bool> alive = m_alive;
    run_internal_tag(sql, true, [this, alive, hidden = *h, done](db_error e, uint64_t, std::string) {
        if (alive.expired())
            return;
        if (!e.sqlstate.empty())
            return done(e);
        std::vector<catalog_change> ch;
        catalog::drop_relation(hidden, ch);
        for (const catalog_change& c : ch)
            if (db_error w = c.row ? m_txn->put(catalog_tree, c.key, *c.row) : m_txn->erase(catalog_tree, c.key);
                !w.sqlstate.empty())
                return done(w);
        m_cat_changes.insert(m_cat_changes.end(), ch.begin(), ch.end());
        m_cat_view.reset();
        done({});
    });
}

void db_session::rewrite_table(std::shared_ptr<const relation_desc> table, tree_id from, bool same_key,
                               std::function<void(db_error)> done)
{
    auto cat = catalog_for_statement();
    const relation_desc* r = table ? cat->relation(table->id) : nullptr;
    if (r && same_key)
        return copy_tree(from, r->tree, std::move(done));
    const index_desc* pk = r ? r->primary() : nullptr;
    // Without a primary key (it was dropped) each row takes a hidden row id from the table's new allocator.
    const bool hidden = r && !pk && r->hidden_key && m_txn->created_here(r->rowid_state);
    if (!r || (!pk && !hidden))
        return done({});
    struct state
    {
        std::vector<type_ref> types, key_types;
        std::vector<uint16_t> all, key_cols;
        std::vector<bool> key_desc;
        std::unique_ptr<txn_cursor> cur;
        tree_id to{0}, rowid_state{0};
        std::string relation, pk_name;
        std::vector<std::string> names;
        std::shared_ptr<const missing_values> missing;
    };
    auto st = std::make_shared<state>();
    st->missing = missing_values_of(*r);
    for (size_t i = 0; i < r->columns.size(); ++i)
    {
        st->types.push_back(r->columns[i].type);
        st->all.push_back(static_cast<uint16_t>(i));
        st->names.push_back(r->columns[i].name);
    }
    for (size_t k = 0; pk && k < pk->columns.size(); ++k)
    {
        st->key_cols.push_back(static_cast<uint16_t>(pk->columns[k] - 1));
        st->key_types.push_back(r->columns[static_cast<size_t>(pk->columns[k] - 1)].type);
        st->key_desc.push_back(k < pk->desc.size() && pk->desc[k]);
    }
    st->cur = m_txn->scan(from, {}, false);
    st->to = r->tree;
    st->rowid_state = hidden ? r->rowid_state : 0;
    // New row ids come in order; a primary key's values in any, a repeated one found as the load is sealed.
    const bool load = m_txn->load_tree(st->to, hidden);
    st->relation = r->name;
    st->pk_name = pk ? pk->name : std::string();
    std::weak_ptr<bool> alive = m_alive;
    auto loop = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weak_loop = loop;
    *loop = [this, alive, st, weak_loop, done, load]() {
        if (alive.expired())
            return;
        auto loop = weak_loop.lock();
        const auto again = [this, alive, loop] {
            m_engine.later([alive, loop] {
                if (!alive.expired())
                    (*loop)();
            });
        };
        turn_slice slice;
        arena a;
        std::vector<datum> vals(st->types.size()), kv(st->key_cols.size());
        auto nulls = std::make_unique<bool[]>(st->types.size());
        auto knulls = std::make_unique<bool[]>(st->key_cols.size());
        // The DETAIL of a repeated key, its values as Postgres' _bt_check_unique prints them.
        const auto duplicated = [this, st](std::string_view row) {
            arena da;
            std::vector<datum> v(st->types.size());
            const auto n = std::make_unique<bool[]>(st->types.size() + 1);
            if (!decode_row(st->types, row, st->all, da, v, std::span<bool>(n.get(), st->types.size()), st->missing.get()))
                return std::string("Key is duplicated.");
            std::string names, values;
            for (size_t k = 0; k < st->key_cols.size(); ++k)
            {
                const uint16_t c = st->key_cols[k];
                std::string text = "null";
                if (!n[c])
                {
                    text.clear();
                    to_text(type_ref{st->types[c].oid, -1}, v[c], text, &m_zone);
                }
                names += (k ? ", " : "") + st->names[c];
                values += (k ? ", " : "") + text;
            }
            return "Key (" + names + ")=(" + values + ") is duplicated.";
        };
        for (;;)
        {
            // Before the next row is taken, which a wait would drop.
            if (load && m_txn->load_behind(again))
                return;
            if (slice.spent())
                return again();
            std::string_view key, row;
            const step got = st->cur->next(key, row);
            if (got == step::wait)
            {
                st->cur->when_ready([this, alive, loop] {
                    m_engine.later([alive, loop] {
                        if (!alive.expired())
                            (*loop)();
                    });
                });
                return;
            }
            if (got == step::error)
                return done(m_txn->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : m_txn->read_error());
            if (got == step::end)
            {
                if (!load)
                    return done({});
                return m_txn->finish_load(st->to, [st, done, duplicated](db_error e, std::optional<bulk_load::duplicate> dup) {
                    if (dup)
                        return done(db_error{"23505", "could not create unique index \"" + st->pk_name + "\"", duplicated(dup->row)});
                    done(std::move(e));
                });
            }
            if (st->rowid_state)
            {
                int64_t id = 0;
                db_error err;
                if (!block_allocator::next_in(*m_txn, st->rowid_state, block_allocator::row_ids(), "row ids", id, err))
                    return done(err);
                datum d{};
                d.i64 = id;
                const type_ref i8{types::int8, -1};
                const bool no[1] = {false};
                std::string k;
                encode_key(std::span<const type_ref>(&i8, 1), std::span<const datum>(&d, 1), no, no, k);
                if (db_error e = m_txn->load_put(st->to, k, std::string(row)); !e.sqlstate.empty())
                    return done(e);
                continue;
            }
            a.clear();
            std::span<bool> ns(nulls.get(), st->types.size());
            if (!decode_row(st->types, row, st->all, a, vals, ns, st->missing.get()))
                return done(db_error{"XX001", "a row of \"" + st->relation + "\" does not decode"});
            for (size_t k = 0; k < st->key_cols.size(); ++k)
            {
                if (ns[st->key_cols[k]])
                    return done(db_error{"23502", "column \"" + st->names[st->key_cols[k]] + "\" of relation \"" +
                                                      st->relation + "\" contains null values"});
                kv[k] = vals[st->key_cols[k]];
                knulls[k] = false;
            }
            std::string k;
            const auto descs = std::make_unique<bool[]>(st->key_desc.size());
            for (size_t i = 0; i < st->key_desc.size(); ++i)
                descs[i] = st->key_desc[i];
            encode_key(st->key_types, kv, std::span<const bool>(knulls.get(), st->key_cols.size()),
                       std::span<const bool>(descs.get(), st->key_desc.size()), k);
            if (load)
            {
                if (db_error e = m_txn->load_put(st->to, k, std::string(row), static_cast<uint32_t>(k.size()));
                    !e.sqlstate.empty())
                    return done(e);
                continue;
            }
            // The new tree is this transaction's own: a key it already holds is a duplicate.
            std::string seen;
            const step dup = m_txn->get(st->to, k, seen, [] {});
            if (dup == step::row)
                return done(db_error{"23505", "could not create unique index \"" + st->pk_name + "\"", duplicated(row)});
            if (db_error e = m_txn->put(st->to, k, std::string(row)); !e.sqlstate.empty())
                return done(e);
        }
    };
    (*loop)();
}

void db_session::copy_tree(tree_id from, tree_id to, std::function<void(db_error)> done)
{
    // The keys come in order from the scan, so the load builds the tree from the bottom without sorting.
    if (!m_txn->load_tree(to, true))
        return done(db_error{"XX000", "VACUUM FULL could not load a new tree"});
    struct state
    {
        std::unique_ptr<txn_cursor> cur;
    };
    auto st = std::make_shared<state>();
    st->cur = m_txn->scan(from, {}, false);
    std::weak_ptr<bool> alive = m_alive;
    auto loop = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weak_loop = loop;
    *loop = [this, alive, st, to, weak_loop, done]() {
        if (alive.expired())
            return;
        auto loop = weak_loop.lock();
        const auto again = [this, alive, loop] {
            m_engine.later([alive, loop] {
                if (!alive.expired())
                    (*loop)();
            });
        };
        turn_slice slice;
        for (;;)
        {
            if (m_txn->load_behind(again))
                return;
            if (slice.spent())
                return again();
            std::string_view key, row;
            const step got = st->cur->next(key, row);
            if (got == step::wait)
                return st->cur->when_ready(again);
            if (got == step::error)
                return done(m_txn->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : m_txn->read_error());
            if (got == step::end)
                return m_txn->finish_load(to, [done](db_error e, std::optional<bulk_load::duplicate>) { done(std::move(e)); });
            if (db_error e = m_txn->load_put(to, key, std::string(row)); !e.sqlstate.empty())
                return done(e);
        }
    };
    (*loop)();
}

void db_session::fill_index(std::shared_ptr<const relation_desc> table, oid index, std::function<void(db_error)> done)
{
    // The table as the change paths see it: its types, its key's columns, the index's shape.
    auto cat = catalog_for_statement();
    const relation_desc* r = table ? cat->relation(table->id) : nullptr;
    if (!r)
        return done({});
    bind_context cx = binding(*cat);
    target_table tt;
    plan_error pe;
    if (!target_of(*r, planning(cx), tt, pe))
        return done(failed(pe));
    const index_desc* desc = nullptr;
    for (const index_desc& x : r->indexes)
        if (x.id == index)
            desc = &x;
    if (!desc)
        return done({});
    struct fill_state
    {
        target_table tt;
        size_t ix{0};
        std::vector<type_ref> types;
        std::unique_ptr<txn_cursor> cur;
        std::set<std::string> seen;
        std::vector<uint16_t> all;
        std::string name, relation;
        bool load{false};
        tree_id table{0};
        // An hnsw index: its graph, built from the entries as they are made and linked once all are.
        std::shared_ptr<vec::hnsw_graph> graph;
        std::string prepared;
        bool graph_done{false};
        // An entry of a vector index, checked and fed to the graph; false with the refusal.
        bool vector_entry(std::string_view k, std::string_view entry, db_error& e)
        {
            const std::string_view v = vec::entry_value(entry);
            if (!vec::index_value_ok(tt.slot_types[tt.indexes[ix].columns[0]].oid, v, e))
                return false;
            if (graph && graph->prepare(v, prepared))
                graph->append(k, prepared);
            return true;
        }
    };
    auto fs = std::make_shared<fill_state>();
    fs->tt = std::move(tt);
    for (size_t i = 0; i < fs->tt.indexes.size(); ++i)
        if (fs->tt.indexes[i].tree == desc->tree)
            fs->ix = i;
    fs->types = fs->tt.columns;
    for (size_t i = 0; i < fs->types.size(); ++i)
        fs->all.push_back(static_cast<uint16_t>(i));
    // A partial index or one with a part past the columns (an expression, a column in another collation) runs them
    // over each row, as a change does.
    const std::vector<uint16_t>& parts = fs->tt.indexes[fs->ix].columns;
    const bool computed = desc->where_sql || std::any_of(parts.begin(), parts.end(), [&](uint16_t c) {
                              return c >= fs->tt.columns.size();
                          });
    fs->cur = m_txn->scan(r->tree, {}, false);
    fs->name = desc->name;
    fs->relation = r->name;
    // The entries in any order, sorted as the load is sealed, which finds a repeated unique value then.
    const bool tree_in_lua = desc->method == "gist" && desc->columns.size() == 1 &&
                             fs->tt.indexes[fs->ix].gin.size() == 1 &&
                             fs->tt.indexes[fs->ix].gin[0] == gin::opclass::lua_ops;
    fs->load = !tree_in_lua && m_txn->load_tree(desc->tree, false);
    fs->table = r->tree;
    if (desc->method == "hnsw")
    {
        const type_oid t = fs->tt.slot_types[fs->tt.indexes[fs->ix].columns[0]].oid;
        vec::opclass c{};
        db_error e;
        if (!vec::opclass_for(desc->method, desc->opclass.empty() ? std::string() : desc->opclass[0], t,
                              format_type(t, -1), c, e))
            return done(e);
        fs->graph = vec::new_graph(c, desc->options);
    }
    std::weak_ptr<bool> alive = m_alive;
    auto loop = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weak_loop = loop;
    *loop = [this, alive, fs, weak_loop, done, computed]() mutable {
        if (alive.expired())
            return;
        auto loop = weak_loop.lock();
        const auto again = [this, alive, loop] {
            m_engine.later([alive, loop] {
                if (!alive.expired())
                    (*loop)();
            });
        };
        turn_slice slice;
        arena a;
        std::vector<datum> vals(fs->types.size());
        auto nulls = std::make_unique<bool[]>(fs->types.size());
        for (;;)
        {
            // Before the next row is taken, which a wait would drop.
            if (fs->load && m_txn->load_behind(again))
                return;
            if (slice.spent())
                return again();
            std::string_view key, row;
            const step st = fs->graph_done ? step::end : fs->cur->next(key, row);
            if (st == step::wait)
            {
                fs->cur->when_ready([this, alive, loop] {
                    m_engine.later([alive, loop] {
                        if (!alive.expired())
                            (*loop)();
                    });
                });
                return;
            }
            if (st == step::error)
                return done(m_txn->read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : m_txn->read_error());
            if (st == step::end && fs->graph && !fs->graph_done)
            {
                // The graph linked on helper threads, then the index's commit carries it (built_by).
                fs->graph_done = true;
                auto g = fs->graph;
                const tree_id tree = fs->tt.indexes[fs->ix].tree;
                const unsigned threads = std::max(1u, std::min(8u, std::thread::hardware_concurrency() / 2));
                return g->link_all(m_engine.io(), threads, [this, alive, loop, g, tree] {
                    if (alive.expired())
                        return;
                    g->st = vec::hnsw_graph::state::ready;
                    g->built_by = m_txn ? m_txn->id() : 0;
                    g->publish(true);
                    m_engine.vectors().put(tree, g);
                    (*loop)();
                });
            }
            if (st == step::end)
            {
                if (!fs->load)
                    return done({});
                return m_txn->finish_load(fs->tt.indexes[fs->ix].tree, [this, alive, fs, done](db_error e,
                                                                                            std::optional<bulk_load::duplicate> dup) {
                    if (alive.expired())
                        return;
                    if (!dup)
                        return done(std::move(e));
                    // The message names the values of one of the two rows, read by the table key its entry holds.
                    size_t at = 0;
                    uint64_t len = 0;
                    if (!socketley::bytes::load_uvarint(dup->row.data(), dup->row.size(), at, len) || len > dup->row.size() - at)
                        return done(db_error{"23505", "could not create unique index \"" + fs->name + "\"", "Key is duplicated."});
                    auto key = std::make_shared<std::string>(dup->row.substr(at, len));
                    auto read = std::make_shared<std::function<void()>>();
                    std::weak_ptr<std::function<void()>> weak_read = read;
                    *read = [this, alive, fs, done, key, weak_read] {
                        if (alive.expired())
                            return;
                        auto self = weak_read.lock();
                        std::string row;
                        const step got = m_txn->get(fs->table, *key, row, [this, alive, self] {
                            m_engine.later([alive, self] {
                                if (!alive.expired() && self)
                                    (*self)();
                            });
                        });
                        if (got == step::wait)
                            return;
                        eval_context cx{nullptr, &m_zone, m_xact_start, m_id};
                        cx.host = this;
                        done(db_error{"23505", "could not create unique index \"" + fs->name + "\"",
                                      got == step::row ? stored_key_detail(fs->tt, fs->ix, *key, row, cx, m_txn, "is duplicated.")
                                                       : std::string("Key is duplicated.")});
                    };
                    (*read)();
                });
            }
            // A tree in Lua (db_gist_tree.h): each row inserted in turn, the loop going on once it is in; false while it
            // waits or once it failed.
            const auto into_tree = [&](type_oid t, std::string value, std::string_view tk) {
                struct pending
                {
                    bool in_call{true}, done{false};
                    db_error err;
                };
                auto pd = std::make_shared<pending>();
                gist_tree::insert(m_txn, fs->tt.indexes[fs->ix].tree, gist_tree::class_of(t), std::move(value),
                                  std::string(tk), [this, alive, loop, done, pd](db_error e) {
                                      if (pd->in_call)
                                      {
                                          pd->done = true;
                                          pd->err = std::move(e);
                                          return;
                                      }
                                      if (alive.expired())
                                          return;
                                      if (!e.sqlstate.empty())
                                          return done(e);
                                      m_engine.later([alive, loop] {
                                          if (!alive.expired())
                                              (*loop)();
                                      });
                                  });
                pd->in_call = false;
                if (!pd->done)
                    return false;
                if (!pd->err.sqlstate.empty())
                {
                    done(pd->err);
                    return false;
                }
                return true;
            };
            if (computed)
            {
                bool takes = false, unique = false;
                std::string prefix, k, entry;
                db_error err;
                eval_context cx{nullptr, &m_zone, m_xact_start, m_id};
                cx.host = this;
                std::vector<std::string> gk;
                if (!stored_index_entry(fs->tt, fs->ix, key, row, cx, m_txn, takes, unique, prefix, k, entry, err, &gk))
                    return done(err);
                if (!takes)
                    continue;
                if (fs->tt.indexes[fs->ix].vector)
                {
                    if (k.empty())
                        continue;
                    if (!fs->vector_entry(k, entry, err))
                        return done(err);
                    if (db_error e = m_txn->load_put(fs->tt.indexes[fs->ix].tree, k, std::move(entry), 0); !e.sqlstate.empty())
                        return done(e);
                    continue;
                }
                const target_table::index& cix = fs->tt.indexes[fs->ix];
                if (cix.gin.size() == 1 && cix.gin[0] == gin::opclass::lua_ops)
                {
                    if (!gk.empty() && !into_tree(fs->tt.slot_types[cix.columns[0]].oid, std::move(gk[0]), key))
                        return;
                    continue;
                }
                if (!fs->tt.indexes[fs->ix].gin.empty())
                {
                    for (std::string& g : gk)
                        if (db_error e = m_txn->load_put(fs->tt.indexes[fs->ix].tree, g, entry, 0); !e.sqlstate.empty())
                            return done(e);
                    continue;
                }
                const bool checks = fs->tt.indexes[fs->ix].unique && unique;
                if (checks && !fs->load && !fs->seen.insert(prefix).second)
                    return done(db_error{"23505", "could not create unique index \"" + fs->name + "\"",
                                         stored_key_detail(fs->tt, fs->ix, key, row, cx, m_txn, "is duplicated.")});
                if (db_error e = m_txn->load_put(fs->tt.indexes[fs->ix].tree, k, std::move(entry),
                                                 checks ? static_cast<uint32_t>(prefix.size()) : 0);
                    !e.sqlstate.empty())
                    return done(e);
                continue;
            }
            a.clear();
            std::span<bool> ns(nulls.get(), fs->types.size());
            if (!decode_row(fs->types, row, fs->all, a, vals, ns, fs->tt.missing.get()))
                return done(db_error{"XX001", "a row of \"" + fs->relation + "\" does not decode"});
            const target_table::index& ix = fs->tt.indexes[fs->ix];
            uint32_t unique = 0;
            if (ix.unique)
            {
                bool has_null = false;
                for (const uint16_t c : ix.columns)
                    has_null |= ns[c];
                if (!has_null || ix.nulls_not_distinct)
                {
                    std::string prefix = unique_prefix(ix, fs->types, vals, ns);
                    unique = static_cast<uint32_t>(prefix.size());
                    if (!fs->load && !fs->seen.insert(std::move(prefix)).second)
                    {
                        eval_context cx{nullptr, &m_zone, m_xact_start, m_id};
                        return done(db_error{"23505", "could not create unique index \"" + fs->name + "\"",
                                             stored_key_detail(fs->tt, fs->ix, key, row, cx, m_txn, "is duplicated.")});
                    }
                }
            }
            if (ix.gin.size() == 1 && ix.gin[0] == gin::opclass::lua_ops)
            {
                const uint16_t c = ix.columns[0];
                if (ns[c])
                    continue;
                if (!into_tree(fs->types[c].oid, std::string(vals[c].s.view()), key))
                    return;
                continue;
            }
            std::string k, entry;
            if (!ix.gin.empty())
            {
                std::vector<std::string> gk;
                gin_entries(ix, fs->types, vals, ns, key, gk, entry);
                for (std::string& g : gk)
                    if (db_error e = m_txn->load_put(ix.tree, g, entry, 0); !e.sqlstate.empty())
                        return done(e);
                continue;
            }
            index_entry(ix, fs->types, vals, ns, fs->tt.key, key, k, entry);
            if (ix.vector)
            {
                if (k.empty())
                    continue;
                if (db_error e; !fs->vector_entry(k, entry, e))
                    return done(e);
            }
            if (db_error e = m_txn->load_put(ix.tree, k, std::move(entry), unique); !e.sqlstate.empty())
                return done(e);
        }
    };
    (*loop)();
}

void db_session::validate(const ddl_effect::validation& v, std::function<void(db_error)> done)
{
    auto cat = catalog_for_statement();
    const relation_desc* r = v.table ? cat->relation(v.table->id) : nullptr;
    if (!r)
        return done({});
    const schema_desc* sc = cat->schema(r->schema);
    const auto quote = [](const std::string& n) {
        std::string q = "\"";
        for (const char c : n)
            q += c == '"' ? std::string("\"\"") : std::string(1, c);
        return q + "\"";
    };
    const std::string table = (sc ? quote(sc->name) + "." : std::string()) + quote(r->name);
    std::string sql, state, message;
    switch (v.k)
    {
    case ddl_effect::validation::kind::not_null:
        sql = "SELECT 1 FROM " + table + " WHERE " + quote(v.constraint) + " IS NULL LIMIT 1";
        state = "23502";
        message = "column \"" + v.constraint + "\" of relation \"" + r->name + "\" contains null values";
        break;
    case ddl_effect::validation::kind::domain_not_null:
        sql = "SELECT 1 FROM " + table + " WHERE " + quote(v.constraint) + " IS NULL LIMIT 1";
        state = "23502";
        message = "column \"" + v.constraint + "\" of table \"" + r->name + "\" contains null values";
        break;
    case ddl_effect::validation::kind::rows:
        sql = "SELECT 1 FROM " + table + " WHERE " + v.condition + " LIMIT 1";
        state = "23514";
        message = v.constraint;
        break;
    case ddl_effect::validation::kind::domain_check:
        sql = "SELECT 1 FROM " + table + " WHERE NOT (" + v.condition + ") LIMIT 1";
        state = "23514";
        message = "column \"" + v.constraint + "\" of table \"" + r->name +
                  "\" contains values that violate the new constraint";
        break;
    case ddl_effect::validation::kind::check:
    {
        const constraint_desc* c = nullptr;
        for (const constraint_desc& x : r->constraints)
            if (x.name == v.constraint)
                c = &x;
        if (!c || !c->check_sql)
            return done({});
        sql = "SELECT 1 FROM " + table + " WHERE NOT (" + *c->check_sql + ") LIMIT 1";
        state = "23514";
        message = "check constraint \"" + v.constraint + "\" of relation \"" + r->name + "\" is violated by some row";
        break;
    }
    case ddl_effect::validation::kind::referenced:
    {
        auto first = std::make_shared<std::vector<std::optional<std::string>>>();
        return run_internal_tag(v.condition, true, [first, message = v.constraint, names = v.names, child = r->name,
                                                    done](db_error e, uint64_t rows, std::string) {
            if (!e.sqlstate.empty() || !rows)
                return done(e);
            std::string values;
            for (size_t i = 0; i < first->size(); ++i)
                values += (i ? ", " : "") + ((*first)[i] ? *(*first)[i] : std::string("null"));
            done(db_error{"23503", message,
                          "Key (" + names + ")=(" + values + ") is still referenced from table \"" + child + "\"."});
        }, first);
    }
    case ddl_effect::validation::kind::exclusion:
    {
        // Each pair of rows the index's predicate takes, the operators of every part between them, as Postgres'
        // check_exclusion_constraint finds the first row with a conflict.
        const constraint_desc* c = nullptr;
        for (const constraint_desc& x : r->constraints)
            if (x.name == v.constraint && x.k == constraint_desc::kind::exclusion)
                c = &x;
        const index_desc* ix = nullptr;
        for (const index_desc& x : r->indexes)
            if (c && x.id == c->index)
                ix = &x;
        if (!c || !ix || r->k == relation_desc::kind::partitioned)
            return done({});
        std::string parts, cond, texts, names;
        for (size_t i = 0; i < ix->columns.size(); ++i)
        {
            const std::string e = ix->columns[i] ? quote(r->columns[static_cast<size_t>(ix->columns[i] - 1)].name)
                                                 : "(" + (i < ix->exprs.size() ? ix->exprs[i] : std::string()) + ")";
            const std::string v = "v" + std::to_string(i);
            const std::string op = i < c->exclude_names.size() ? c->exclude_names[i] : std::string("=");
            parts += ", " + e + " AS " + v;
            cond += " AND a." + v + " " + op + " b." + v;
            texts += (i ? ", " : "") + std::string("a.") + v + "::text";
            names += (i ? ", " : "") + (ix->columns[i] ? r->columns[static_cast<size_t>(ix->columns[i] - 1)].name
                                                       : index_expression_text(ix->exprs[i]));
        }
        for (size_t i = 0; i < ix->columns.size(); ++i)
            texts += ", b.v" + std::to_string(i) + "::text";
        const std::string rows = "(SELECT ctid AS k" + parts + " FROM " + table +
                                 (ix->where_sql ? " WHERE (" + *ix->where_sql + ")" : std::string()) + ")";
        sql = "SELECT " + texts + " FROM " + rows + " a, " + rows + " b WHERE a.k <> b.k" + cond + " LIMIT 1";
        const size_t n = ix->columns.size();
        auto first = std::make_shared<std::vector<std::optional<std::string>>>();
        return run_internal_tag(sql, true, [first, n, names, name = v.constraint, done](db_error e, uint64_t rows,
                                                                                        std::string) {
            if (!e.sqlstate.empty() || !rows)
                return done(e);
            std::string mine, other;
            for (size_t i = 0; i < n && n + i < first->size(); ++i)
            {
                mine += (i ? ", " : "") + (*first)[i].value_or("null");
                other += (i ? ", " : "") + (*first)[n + i].value_or("null");
            }
            done(db_error{"23P01", "could not create exclusion constraint \"" + name + "\"",
                          "Key (" + names + ")=(" + mine + ") conflicts with key (" + names + ")=(" + other + ")."});
        }, first);
    }
    case ddl_effect::validation::kind::foreign:
    {
        const constraint_desc* c = nullptr;
        for (const constraint_desc& x : r->constraints)
            if (x.name == v.constraint)
                c = &x;
        const relation_desc* ref = c ? cat->relation(c->ref_relation) : nullptr;
        // A partitioned table's rows are its partitions', each checked by its clone of the key.
        if (!c || !ref || r->k == relation_desc::kind::partitioned)
            return done({});
        const schema_desc* rs = cat->schema(ref->schema);
        std::string cond, notnull;
        for (size_t i = 0; i < c->columns.size(); ++i)
        {
            const std::string a = quote(r->columns[static_cast<size_t>(c->columns[i] - 1)].name);
            const std::string b = quote(ref->columns[static_cast<size_t>(c->ref_columns[i] - 1)].name);
            cond += (i ? " AND " : "") + std::string("p.") + b + " = c." + a;
            notnull += (i ? (c->match_full ? " OR " : " AND ") : "") + std::string("c.") + a + " IS NOT NULL";
        }
        // The first row's key, for the DETAIL Postgres' RI_Initial_Check gives.
        std::string keys, names;
        for (size_t i = 0; i < c->columns.size(); ++i)
        {
            const std::string& n = r->columns[static_cast<size_t>(c->columns[i] - 1)].name;
            keys += (i ? ", " : "") + std::string("c.") + quote(n) + "::text";
            names += (i ? ", " : "") + n;
        }
        sql = "SELECT " + keys + " FROM " + table + " c WHERE (" + notnull + ") AND NOT EXISTS (SELECT 1 FROM " +
              (rs ? quote(rs->name) + "." : std::string()) + quote(ref->name) + " p WHERE " + cond + ") LIMIT 1";
        message = "insert or update on table \"" + r->name + "\" violates foreign key constraint \"" + v.constraint + "\"";
        auto first = std::make_shared<std::vector<std::optional<std::string>>>();
        return run_internal_tag(sql, true, [first, message, names, ref = ref->name, done](db_error e, uint64_t rows,
                                                                                         std::string) {
            if (!e.sqlstate.empty() || !rows)
                return done(e);
            std::string values;
            bool any_null = false;
            for (size_t i = 0; i < first->size(); ++i)
            {
                any_null |= !(*first)[i];
                values += (i ? ", " : "") + ((*first)[i] ? *(*first)[i] : std::string("null"));
            }
            done(db_error{"23503", message,
                          any_null ? std::string("MATCH FULL does not allow mixing of null and nonnull key values.")
                                   : "Key (" + names + ")=(" + values + ") is not present in table \"" + ref + "\"."});
        }, first);
    }
    }
    run_internal(sql, [state, message, done](db_error e, bool found) {
        if (!e.sqlstate.empty())
            return done(e);
        done(found ? db_error{state, message} : db_error{});
    });
}

void db_session::run_internal(const std::string& sql, std::function<void(db_error, bool)> done)
{
    run_internal_tag(sql, true, [done](db_error e, uint64_t rows, std::string) { done(e, rows > 0); });
}

void db_session::run_internal_tag(const std::string& sql, bool superuser,
                                  std::function<void(db_error, uint64_t, std::string)> done,
                                  std::shared_ptr<std::vector<std::optional<std::string>>> first, bool fill_view)
{
    std::vector<ast::statement_ptr> stmts;
    pg::sql_error perr;
    if (!parse_one(sql, stmts, perr) || stmts.size() != 1)
        return done(db_error{"XX000", "an internal statement does not parse: " + perr.message}, 0, {});
    auto cat = catalog_for_statement();
    bind_context cx = binding(*cat);
    cx.superuser = cx.superuser || superuser;
    cx.fill_view = fill_view;
    auto p = std::make_shared<prepared>();
    bind_error be;
    if (!db::bind(*stmts[0], cx, p->q, be))
        return done(failed(be), 0, {});
    p->p = std::make_shared<plan>();
    plan_error pe;
    if (!make_plan(*p->q, planning(cx), *p->p, pe))
        return done(failed(pe), 0, {});
    p->made_at = cat;
    if (m_explain_fill && stmts[0]->kind == ast::stmt_kind::insert)
    {
        p->analyze = true;
        m_explain_fill_plan = p;
    }
    struct counting final : pg::result_sink
    {
        uint64_t rows{0};
        std::shared_ptr<std::vector<std::optional<std::string>>> first;
        void columns(std::span<const pg::column>) override {}
        void row(std::span<const pg::text_value> v) override
        {
            if (!rows++ && first)
                for (const pg::text_value& x : v)
                    first->push_back(x.null ? std::nullopt : std::optional<std::string>(std::string(x.text)));
        }
        void complete(std::string_view) override {}
        void suspended() override {}
        void empty() override {}
        void notice(const pg::sql_error&) override {}
        void error(const pg::sql_error&) override {}
        void copy_in(uint16_t, bool) override {}
        void copy_out(uint16_t, bool) override {}
        void copy_data(std::string_view) override {}
        void finished() override {}
    };
    auto c = std::make_shared<counting>();
    c->first = std::move(first);
    // The DDL's own run is saved: the check runs as a statement of its own and the DDL goes on after it.
    auto saved = std::make_shared<std::unique_ptr<work>>(std::move(m_work));
    run_query(p, {}, *c, false, 0, [this, c, saved, done, p](db_error e, std::string tag) {
        m_work = std::move(*saved);
        done(e, c->rows, std::move(tag));
    });
}

std::string db_session::plan_key(const bind_context& cx, std::string_view text) const
{
    // What binding and planning read besides the text: who (the rights), where (the path), and how constants parse.
    std::string k;
    k.reserve(cx.user.size() + text.size() + 96);
    k += cx.user;
    k += cx.superuser ? '\1' : '\0';
    k += cx.row_security ? '\1' : '\0';
    // MySQL's front binds otherwise: its ON DUPLICATE KEY, its comparisons, its DISTINCT by sql_mode.
    k += static_cast<char>('0' + (cx.mysql ? 1 : 0) + (cx.mysql_full_group_by ? 2 : 0) + (cx.fk_checks ? 0 : 4) +
                           (cx.ci_literals ? 8 : 0));
    if (cx.groups)
        for (const std::string& g : *cx.groups)
        {
            k += g;
            k += ',';
        }
    k += '\0';
    for (const std::string& s : cx.search_path)
    {
        k += s;
        k += ',';
    }
    if (m_key_gucs_at != m_guc_epoch)
    {
        m_key_gucs.clear();
        static constexpr std::string_view styles[] = {"timezone", "datestyle", "intervalstyle"};
        for (const std::string_view g : styles)
        {
            m_key_gucs += '\0';
            m_key_gucs += guc(g);
        }
        // The planner's switches, all enable_* in one walk of the sorted map: a plan made with one off is not one with it on.
        m_key_gucs += '\0';
        constexpr std::string_view enable = "enable_";
        for (auto it = m_gucs.lower_bound(enable); it != m_gucs.end() && it->first.starts_with(enable); ++it)
            m_key_gucs += it->second == "off" ? '0' : '1';
        m_key_gucs += '\0';
        m_key_gucs_at = m_guc_epoch;
    }
    k += m_key_gucs;
    k += text;
    return k;
}

db_error db_session::room_to_write() const
{
    const uint64_t cap = m_engine.options().max_bytes;
    const disk_store* st = m_engine.store_if();
    const uint64_t used = st ? st->used_bytes() : 0;
    if (!cap || used <= cap)
        return {};
    db_error e{"53100", "could not write: the database's pages and log take " + std::to_string(used) +
                            " bytes, past --max-bytes " + std::to_string(cap)};
    e.hint = "DELETE, TRUNCATE or DROP what is not needed; the room comes back with the next checkpoint.";
    return e;
}

void db_session::run_ctas(const ast::create_table_statement& s, std::function<void(db_error, std::string)> done)
{
    if (s.as_execute)
        return done(db_error{"0A000", "CREATE TABLE AS EXECUTE is not supported yet"}, {});
    if (db_error e = ensure_txn(); !e.sqlstate.empty())
        return done(e, {});
    // The query bound once for its columns: their names (or the ones the statement gives) and types make the table.
    const std::string query_sql = ast::to_sql(*s.as_query);
    std::vector<ast::statement_ptr> stmts;
    pg::sql_error perr;
    if (!parse_one(query_sql, stmts, perr) || stmts.size() != 1)
        return done(db_error{"XX000", "CREATE TABLE AS: its query does not parse again: " + perr.message}, {});
    auto cat = catalog_for_statement();
    bind_context cx = binding(*cat);
    std::unique_ptr<query> q;
    bind_error be;
    if (!db::bind(*stmts[0], cx, q, be))
    {
        db_error e = failed(be);
        m_txn->abort_with(e);
        return done(e, {});
    }
    std::string name;
    for (size_t i = 0; i < s.name.parts.size(); ++i)
        name += (i ? "." : "") + quote_identifier(s.name.parts[i]);
    std::string cols;
    size_t i = 0;
    for (const target_entry& t : q->targets)
    {
        if (t.junk)
            continue;
        const std::string col = i < s.columns.size() ? s.columns[i].name : t.name;
        // An untyped literal's column is text, as transformCreateTableAsStmt makes it.
        const type_ref ty = t.e->type.oid == types::unknown ? type_ref{types::text, -1} : t.e->type;
        cols += (i ? ", " : "") + quote_identifier(col) + " " + format_type(ty.oid, ty.typmod);
        ++i;
    }
    if (s.columns.size() > i)
        return done(db_error{"42601", "too many column names were specified"}, {});
    using P = ast::create_table_statement::persistence;
    using C = ast::create_table_statement::on_commit;
    const std::string create = std::string("CREATE ") + (s.p == P::temp ? "TEMPORARY " : "") + "TABLE " +
                               (s.if_not_exists ? "IF NOT EXISTS " : "") + name + " (" + cols + ")" +
                               (s.commit == C::drop          ? " ON COMMIT DROP"
                                : s.commit == C::delete_rows ? " ON COMMIT DELETE ROWS"
                                : s.commit == C::preserve_rows ? " ON COMMIT PRESERVE ROWS"
                                                               : "");
    const auto before = catalog_for_statement();
    const bool existed = s.if_not_exists && [&] {
        bind_context b = binding(*before);
        return s.name.parts.size() == 1 ? before->resolve(s.name.parts[0], b.search_path) != nullptr
                                        : find_schema(b, s.name.parts[0]) &&
                                              before->relation(find_schema(b, s.name.parts[0])->id, s.name.last());
    }();
    std::weak_ptr<bool> alive = m_alive;
    const bool no_data = s.with_no_data;
    run_ddl_text(create, [this, alive, existed, no_data, name, query_sql, done](db_error e) {
        if (alive.expired())
            return;
        if (!e.sqlstate.empty())
            return done(e, {});
        if (existed)
            return done({}, "CREATE TABLE AS");
        if (no_data)
            return done({}, "CREATE TABLE AS");
        run_internal_tag("INSERT INTO " + name + " " + query_sql, false,
                         [this, alive, done](db_error e2, uint64_t, std::string tag) {
                             if (alive.expired())
                                 return;
                             if (!e2.sqlstate.empty())
                             {
                                 m_txn->abort_with(e2);
                                 return done(e2, {});
                             }
                             // The count INSERT gives, as CREATE TABLE AS reports it: SELECT n.
                             const size_t sp = tag.rfind(' ');
                             done({}, "SELECT " + (sp == std::string::npos ? std::string("0") : tag.substr(sp + 1)));
                         });
    });
}

// ── the extended protocol ───────────────────────────────────────────────────

namespace
{

// DECLARE's query: its own text, from its start to the end of DECLARE.
std::string declare_query_text(const std::string& text, const ast::statement& st)
{
    const auto& s = static_cast<const ast::declare_cursor_statement&>(st);
    const size_t end = std::min<size_t>(text.size(), st.loc + st.len);
    const size_t from = std::min<size_t>(s.query->loc, end);
    return text.substr(from, end - from);
}

}   // namespace

bool db_session::prepare(std::string_view name, std::string_view sql, std::span<const uint32_t> param_types,
                         pg::statement_shape& out, pg::sql_error& err)
{
    if (prepare_statement(name, sql, param_types, out, err))
        return true;
    if (m_explicit)
        m_failed = true;
    return false;
}

bool db_session::prepare_statement(std::string_view name, std::string_view sql, std::span<const uint32_t> param_types,
                                   pg::statement_shape& out, pg::sql_error& err)
{
    if (!name.empty() && m_prepared.count(name))
    {
        err = pg::sql_error{"42P05", "prepared statement \"" + std::string(name) + "\" already exists", "", "", 0};
        return false;
    }
    auto p = std::make_shared<prepared>();
    p->sql = std::string(sql);
    if (!parse_one(p->sql, p->ast, err))
        return false;
    if (p->ast.size() > 1)
    {
        err = pg::sql_error{"42601", "cannot insert multiple commands into a prepared statement", "", "", 0};
        return false;
    }
    if (m_failed && !p->ast.empty() && p->ast[0]->kind != ast::stmt_kind::transaction)
    {
        const db_error f = failed_block();
        err = pg::sql_error{f.sqlstate, f.message, "", "", 0};
        return false;
    }
    for (const uint32_t t : param_types)
        p->client_types.push_back(t);
    if (!p->ast.empty())
    {
        const ast::stmt_kind k = p->ast[0]->kind;
        p->runs_plan = k == ast::stmt_kind::select || k == ast::stmt_kind::insert || k == ast::stmt_kind::update ||
                       k == ast::stmt_kind::delete_;
        if (k == ast::stmt_kind::select && runs_as_call(*p->ast[0]))
            p->runs_plan = false;
    }
    // A statement's shape comes from its plan, which needs the catalog: Parse before it is read would describe no
    // rows and Execute would then send them, so it is refused as Postgres refuses a connection while it starts.
    const bool planned = p->runs_plan || (!p->ast.empty() && p->ast[0]->kind == ast::stmt_kind::declare_cursor);
    if (planned && !m_engine.ready())
    {
        err = m_engine.failure().empty()
                  ? pg::sql_error{"57P03", "the database system is starting up", "", "", 0}
                  : pg::sql_error{"58030", m_engine.failure(), "", "", 0};
        return false;
    }
    if (p->runs_plan)
    {
        if (!plan_prepared(*p, err))
            return false;
    }
    else if (!p->ast.empty() && p->ast[0]->kind == ast::stmt_kind::declare_cursor)
    {
        // DECLARE's parameters are its query's, typed as Parse types that query's.
        prepared inner;
        inner.sql = declare_query_text(p->sql, *p->ast[0]);
        if (!parse_one(inner.sql, inner.ast, err) || inner.ast.size() != 1)
        {
            if (err.sqlstate.empty())
                err = pg::sql_error{"42601", "DECLARE CURSOR needs one query", "", "", 0};
            return false;
        }
        inner.client_types = p->client_types;
        inner.runs_plan = true;
        if (!plan_prepared(inner, err))
            return false;
        p->shape.param_types = inner.shape.param_types;
    }
    else
    {
        for (const uint32_t t : param_types)
            p->shape.param_types.push_back(t);
        if (!p->ast.empty() && (p->ast[0]->kind == ast::stmt_kind::call || p->ast[0]->kind == ast::stmt_kind::select) &&
            m_engine.ready())
        {
            if (!call_shape(*p, err))
                return false;
        }
        else if (!p->ast.empty() && (p->ast[0]->kind == ast::stmt_kind::show || p->ast[0]->kind == ast::stmt_kind::explain ||
                                     p->ast[0]->kind == ast::stmt_kind::wait))
        {
            p->shape.columns = utility_columns(*p->ast[0]);
            p->shape.rows = true;
            // EXPLAIN's parameters are its query's, as Postgres' ExplainQuery binds them.
            if (const ast::statement* q = p->ast[0]->kind == ast::stmt_kind::explain
                                              ? static_cast<const ast::explain_statement&>(*p->ast[0]).stmt.get()
                                              : nullptr;
                q && (q->kind == ast::stmt_kind::select || q->kind == ast::stmt_kind::insert ||
                      q->kind == ast::stmt_kind::update || q->kind == ast::stmt_kind::delete_))
            {
                prepared inner;
                const size_t end = std::min<size_t>(p->sql.size(), p->ast[0]->loc + p->ast[0]->len);
                const size_t from = std::min<size_t>(q->loc, end);
                inner.sql = p->sql.substr(from, end - from);
                if (!parse_one(inner.sql, inner.ast, err) || inner.ast.size() != 1)
                {
                    if (err.sqlstate.empty())
                        err = pg::sql_error{"42601", "EXPLAIN needs one query", "", "", 0};
                    return false;
                }
                inner.client_types = p->client_types;
                inner.runs_plan = true;
                if (!plan_prepared(inner, err))
                    return false;
                p->shape.param_types = inner.shape.param_types;
            }
        }
    }
    out = p->shape;
    m_prepared[std::string(name)] = std::move(p);
    return true;
}

bool db_session::plan_prepared(prepared& p, pg::sql_error& err)
{
    auto cat = catalog_for_statement();
    bind_context cx = binding(*cat, p.client_types);
    bind_error be;
    if (!db::bind(*p.ast[0], cx, p.q, be))
    {
        err = to_pg(be);
        return false;
    }
    p.p = std::make_shared<plan>();
    plan_error pe;
    plan_options po = planning(cx);
    p.fold_error = {};
    po.fold_error = &p.fold_error;
    if (!make_plan(*p.q, po, *p.p, pe))
    {
        err = pg::sql_error{pe.sqlstate, pe.message, pe.detail, pe.hint, pe.position, pe.context};
        return false;
    }
    p.made_at = cat;
    return shape_of(p, err);
}

void db_session::run_sql_prepare(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& s = static_cast<const ast::prepare_statement&>(st);
    const ast::statement& inner = *s.stmt;
    using K = ast::stmt_kind;
    if (inner.kind != K::select && inner.kind != K::insert && inner.kind != K::update && inner.kind != K::delete_)
        return done(db_error{"42601", "syntax error at or near \"" + m_query_text.substr(inner.loc, 6) + "\""}, {});
    // The statement's own text, from its start to the end of PREPARE, made a prepared statement as Parse makes one.
    const size_t end = std::min<size_t>(m_query_text.size(), st.loc + st.len);
    const std::string text = inner.loc < end ? m_query_text.substr(inner.loc, end - inner.loc) : std::string();
    std::vector<uint32_t> types;
    if (!s.types.empty())
    {
        auto cat = catalog_for_statement();
        bind_context cx = binding(*cat);
        bind_error be;
        detail::binder b(cx, be);
        for (const ast::type_name& t : s.types)
        {
            type_ref r;
            oid dom = 0;
            if (!b.type_of_name(t, r, &dom))
                return done(failed(be), {});
            types.push_back(dom ? dom : r.oid);
        }
    }
    pg::statement_shape shape;
    pg::sql_error err;
    if (!prepare(s.name, text, types, shape, err))
        return done(db_error{err.sqlstate, err.message, err.detail}, {});
    done({}, "PREPARE");
}

void db_session::run_sql_execute(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& s = static_cast<const ast::execute_statement&>(st);
    const auto it = m_prepared.find(s.name);
    if (it == m_prepared.end())
        return done(db_error{"26000", "prepared statement \"" + s.name + "\" does not exist"}, {});
    std::shared_ptr<prepared> p = it->second;
    const size_t want = p->shape.param_types.size();
    if (s.params.size() != want)
        return done(db_error{"42601", "wrong number of parameters for prepared statement \"" + s.name + "\"",
                             "Expected " + std::to_string(want) + " parameters but got " +
                                 std::to_string(s.params.size()) + "."},
                    {});
    // Each parameter is a constant, a cast one taken as its text: the statement's types read it.
    std::vector<std::string> texts(want);
    std::vector<pg::text_value> values(want);
    for (size_t i = 0; i < want; ++i)
    {
        const ast::expr* e = s.params[i].get();
        while (e->kind == ast::expr_kind::cast)
            e = static_cast<const ast::cast_expr&>(*e).arg.get();
        std::string sign;
        if (e->kind == ast::expr_kind::op && static_cast<const ast::op_expr&>(*e).op == "-" &&
            !static_cast<const ast::op_expr&>(*e).left)
        {
            sign = "-";
            e = static_cast<const ast::op_expr&>(*e).right.get();
        }
        if (e->kind != ast::expr_kind::constant)
            return done(db_error{"0A000", "EXECUTE takes constants as its parameters here"}, {});
        const auto& c = static_cast<const ast::constant&>(*e);
        values[i].null = c.t == ast::constant::type::null;
        texts[i] = sign + (c.t == ast::constant::type::boolean ? (c.value == "t" ? "true" : "false") : c.value);
        values[i].text = texts[i];
    }
    auto args = std::make_shared<arena>();
    std::vector<std::pair<datum, bool>> params;
    pg::sql_error err;
    if (!param_values(*p, values, *args, params, err))
        return done(db_error{err.sqlstate, err.message, err.detail}, {});
    if (!p->runs_plan)
        return done(db_error{"0A000", "EXECUTE of this statement is not supported"}, {});
    run_query(std::move(p), std::move(params), *m_out, true, 0,
              [args, done = std::move(done)](db_error e, std::string tag) { done(std::move(e), std::move(tag)); });
}

void db_session::run_create_database(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& s = static_cast<const ast::create_database_statement&>(st);
    if (m_explicit)
        return done(db_error{"25001", "CREATE DATABASE cannot run inside a transaction block"}, {});
    if (!m_cluster)
        return done(db_error{"0A000", "CREATE DATABASE is not supported here"}, {});
    // A superuser, or a role with CREATEDB, as in Postgres.
    const auto cat = m_engine.catalog_now();
    const auto g = m_cluster->global_view();
    const role_desc* role = cat ? role_catalog(*cat, g.get()).role(current_user()) : nullptr;
    if (!(cat && who(*cat).superuser) && !(role && role->createdb))
        return done(db_error{"42501", "permission denied to create database"}, {});
    if (s.name == "socketley")
        return done(db_error{"42939", "database name \"socketley\" is the console's"}, {});
    database_desc d;
    d.name = s.name;
    d.owner = m_user;
    // The C collation and UTF8 are all there is: any other locale or encoding is refused, never taken silently.
    std::string from;
    const auto bad = [&](const ast::option& o, std::string why) {
        db_error e{"0A000", why};
        e.position = o.loc + 1;
        return done(e, {});
    };
    for (const ast::option& o : s.options)
    {
        const std::string v = lower(o.value);
        const bool dflt = o.k == ast::option::kind::word && v == "default";
        if (o.name == "owner")
            d.owner = dflt ? m_user : o.value;
        else if (o.name == "template")
        {
            // template0 and template1 hold nothing: a database made from them starts empty.
            if (!dflt && v != "template0" && v != "template1" && !(g && g->database(o.value)))
                return done(db_error{"3D000", "template database \"" + o.value + "\" does not exist"}, {});
            if (!dflt && v != "template0" && v != "template1")
                from = o.value;
        }
        else if (o.name == "encoding")
        {
            if (!dflt && v != "utf8" && v != "utf-8" && v != "unicode" && v != "6")
                return bad(o, "encoding \"" + o.value + "\" is not supported: databases are UTF8");
        }
        else if (o.name == "locale" || o.name == "lc_collate" || o.name == "lc_ctype")
        {
            if (!dflt && v != "c" && v != "posix" && v != "c.utf8" && v != "c.utf-8")
                return bad(o, "locale \"" + o.value + "\" is not supported: databases sort by the C collation");
        }
        else if (o.name == "locale_provider")
        {
            if (!dflt && v != "libc" && v != "builtin")
                return bad(o, "locale provider \"" + o.value + "\" is not supported");
        }
        else if (o.name == "is_template")
            d.is_template = v == "true" || v == "on" || v == "1" || v == "yes";
        else if (o.name == "allow_connections")
            d.allow_connections = !(v == "false" || v == "off" || v == "0" || v == "no");
        else if (o.name == "connection_limit")
            d.connection_limit = dflt ? -1 : std::atoi(o.value.c_str());
        else if (o.name == "tablespace")
        {
            if (!dflt && v != "pg_default")
                return bad(o, "tablespace \"" + o.value + "\" does not exist");
        }
        else if (o.name != "strategy" && o.name != "oid" && o.name != "icu_locale" && o.name != "icu_rules" &&
                 o.name != "builtin_locale" && o.name != "collation_version")
        {
            db_error e{"42601", "option \"" + o.name + "\" not recognized"};
            e.position = o.loc + 1;
            return done(e, {});
        }
    }
    m_cluster->create_database(std::move(d), from, m_pid, [done = std::move(done)](db_error e) {
        done(e, e.sqlstate.empty() ? "CREATE DATABASE" : std::string());
    });
}

void db_session::run_drop_database(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& s = static_cast<const ast::drop_statement&>(st);
    if (m_explicit)
        return done(db_error{"25001", "DROP DATABASE cannot run inside a transaction block"}, {});
    if (!m_cluster)
        return done(db_error{"0A000", "DROP DATABASE is not supported here"}, {});
    const std::string name = s.names.empty() ? std::string() : s.names[0].last();
    auto g = m_cluster->global_view();
    const database_desc* d = g ? g->database(name) : nullptr;
    if (!d)
    {
        if (!s.if_exists)
            return done(db_error{"3D000", "database \"" + name + "\" does not exist"}, {});
        say(pg::sql_error{"00000", "database \"" + name + "\" does not exist, skipping", "", "", 0, {}});
        return done({}, "DROP DATABASE");
    }
    if (!m_superuser && d->owner != m_user)
        return done(db_error{"42501", "must be owner of database " + name}, {});
    if (d->is_template)
        return done(db_error{"42809", "cannot drop a template database"}, {});
    if (name == m_database)
        return done(db_error{"55006", "cannot drop the currently open database"}, {});
    m_cluster->drop_database(name, s.force, m_pid, [done = std::move(done)](db_error e) {
        done(e, e.sqlstate.empty() ? "DROP DATABASE" : std::string());
    });
}

bool db_session::statement(std::string_view name, pg::statement_shape& out)
{
    const auto it = m_prepared.find(name);
    if (it == m_prepared.end())
        return false;
    out = it->second->shape;
    const prepared& st = *it->second;
    if (!st.ast.empty() && st.ast[0]->kind == ast::stmt_kind::fetch)
    {
        const auto& f = static_cast<const ast::fetch_statement&>(*st.ast[0]);
        if (const auto c = m_cursors.find(f.name); c != m_cursors.end() && !f.move)
        {
            out.columns = c->second.cols;
            out.rows = true;
        }
    }
    return true;
}

bool db_session::bind(std::string_view portal, std::string_view statement, std::span<const pg::text_value> params,
                      pg::sql_error& err)
{
    if (bind_portal(portal, statement, params, err))
        return true;
    if (m_explicit)
        m_failed = true;
    return false;
}

bool db_session::bind_portal(std::string_view portal, std::string_view statement,
                             std::span<const pg::text_value> params, pg::sql_error& err)
{
    const auto it = m_prepared.find(statement);
    if (it == m_prepared.end())
    {
        err = pg::sql_error{"26000", "prepared statement \"" + std::string(statement) + "\" does not exist", "", "", 0};
        return false;
    }
    // ROLLBACK and COMMIT end a failed block through Bind as through Parse, which psycopg and JDBC send them by.
    if (m_failed && (it->second->ast.empty() || it->second->ast[0]->kind != ast::stmt_kind::transaction))
    {
        const db_error f = failed_block();
        err = pg::sql_error{f.sqlstate, f.message, "", "", 0};
        return false;
    }
    // Postgres plans at Bind, so a constant that does not compute fails here and not at Parse.
    if (!it->second->fold_error.sqlstate.empty())
    {
        const plan_error& f = it->second->fold_error;
        err = pg::sql_error{f.sqlstate, f.message, f.detail, f.hint, 0, f.context};
        return false;
    }
    auto ps = std::make_shared<portal_state>();
    ps->st = it->second;
    const auto& types = ps->st->shape.param_types;
    if (params.size() != types.size())
    {
        err = pg::sql_error{"08P01", "bind message supplies " + std::to_string(params.size()) + " parameters, but "
                                     "prepared statement \"" + std::string(statement) + "\" requires " +
                                     std::to_string(types.size()), "", "", 0};
        return false;
    }
    if (!param_values(*ps->st, params, ps->args, ps->params, err))
    {
        if (!err.context.empty())
            err.context = (portal.empty() ? std::string("unnamed portal ") : "portal \"" + std::string(portal) + "\" ") +
                          err.context;
        return false;
    }
    if (const auto it = m_portals.find(portal); it != m_portals.end())
        it->second->running.reset();
    m_portals[std::string(portal)] = std::move(ps);
    return true;
}

bool db_session::param_values(const prepared& p, std::span<const pg::text_value> params, arena& args,
                              std::vector<std::pair<datum, bool>>& out, pg::sql_error& err)
{
    const auto& types = p.shape.param_types;
    for (size_t i = 0; i < params.size(); ++i)
    {
        datum d{};
        if (!params[i].null)
        {
            db_error e;
            // A relation's name as regclass is its OID, found by the search path as regclassin finds it.
            std::string text(params[i].text);
            const type_info* pti = type_of(types[i]);
            if (pti && pti->element && !text.empty() && text[0] == '{')
            {
                auto cat = catalog_for_statement();
                bind_context cx = binding(*cat);
                bind_error be;
                detail::binder b(cx, be);
                if (!b.reg_array(text, pti->element, 0))
                {
                    err = to_pg(be);
                    return false;
                }
            }
            else if (types[i] == types::regclass && !text.empty() &&
                !std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; }))
            {
                auto cat = catalog_for_statement();
                bind_context cx = binding(*cat);
                bind_error be;
                detail::binder b(cx, be);
                if (!b.regclass_oid(text, 0))
                {
                    err = to_pg(be);
                    return false;
                }
            }
            if (!from_text({types[i], -1}, text, args, d, e, &m_zone))
            {
                err = to_pg(e);
                // The value itself shown as Postgres' log_parameter_max_length_on_error (0) shows it.
                err.context = "parameter $" + std::to_string(i + 1) + " = '...'";
                return false;
            }
        }
        out.emplace_back(d, params[i].null);
    }
    return true;
}

bool db_session::portal(std::string_view name, pg::statement_shape& out)
{
    const auto it = m_portals.find(name);
    if (it == m_portals.end())
    {
        // A DECLAREd cursor is a portal of the same name, as in Postgres: psycopg describes it so after the DECLARE.
        const auto c = m_cursors.find(name);
        if (c == m_cursors.end())
            return false;
        out.columns = c->second.cols;
        out.rows = true;
        return true;
    }
    out.columns = it->second->st->shape.columns;
    out.rows = it->second->st->shape.rows;
    // FETCH answers with its cursor's rows, as Postgres' UtilityTupleDescriptor describes them.
    const prepared& st = *it->second->st;
    if (!st.ast.empty() && st.ast[0]->kind == ast::stmt_kind::fetch)
    {
        const auto& f = static_cast<const ast::fetch_statement&>(*st.ast[0]);
        if (const auto c = m_cursors.find(f.name); c != m_cursors.end() && !f.move)
        {
            out.columns = c->second.cols;
            out.rows = true;
        }
    }
    return true;
}

void db_session::execute(std::string_view name, uint32_t max_rows, pg::result_sink& out)
{
    const auto it = m_portals.find(name);
    if (it == m_portals.end())
    {
        out.error(pg::sql_error{"34000", "portal \"" + std::string(name) + "\" does not exist", "", "", 0});
        out.finished();
        return;
    }
    // The catalog is still being read at start: the portal runs once it is, its statement planned then by run_query.
    if (!m_engine.ready())
    {
        if (!m_engine.failure().empty())
        {
            out.error(pg::sql_error{"58030", m_engine.failure(), "", "", 0});
            out.finished();
            return;
        }
        std::weak_ptr<bool> alive = m_alive;
        m_engine.when_ready([this, alive, n = std::string(name), max_rows, &out] {
            if (!alive.expired())
                execute(n, max_rows, out);
        });
        return;
    }
    auto ps = it->second;
    if (!m_txn && deferred(m_next_txn))
        if (db_error e = ensure_txn(); !e.sqlstate.empty())
        {
            out.error(to_pg(e));
            out.finished();
            return;
        }
    if (m_txn && m_txn->awaits_safe_snapshot())
        return m_txn->safe_snapshot([this, alive = std::weak_ptr<bool>(m_alive), n = std::string(name), max_rows,
                                     &out](db_error e) {
            if (alive.expired())
                return;
            if (e.sqlstate.empty())
                return execute(n, max_rows, out);
            out.error(to_pg(e));
            out.finished();
        });
    // A portal's first Execute reads through the leader; one a row limit stopped goes on at its snapshot.
    const auto resume = [this, alive = std::weak_ptr<bool>(m_alive), n = std::string(name), max_rows, &out](db_error e) {
        if (alive.expired())
            return;
        if (e.sqlstate.empty())
            return execute(n, max_rows, out);
        out.error(to_pg(e));
        out.finished();
    };
    if (!ps->running && !ps->st->ast.empty() && read_through_leader(ps->st->ast.front()->kind, resume))
        return;
    m_out = &out;
    m_cancel = m_cancel_deadline = false;
    // The text is the prepared statement's, as Postgres shows it; the point read pays one compare for it.
    if (m_query != ps->st->sql)
        m_query = ps->st->sql;
    m_query_start = pg_now_us();
    std::weak_ptr<bool> alive = m_alive;
    // An Execute ends: the implicit transaction is committed with it (the extended protocol's Sync then finds none).
    auto finish = [this, alive, ps, &out](db_error e, std::string tag) {
        if (alive.expired())
            return;
        ps->done = true;
        ps->running.reset();
        m_work.reset();
        if (!e.sqlstate.empty())
        {
            out.error(to_pg(e));
            if (m_explicit)
                m_failed = true;
            end_implicit(false, [&out](db_error) { out.finished(); });
            return;
        }
        if (!tag.empty())
            out.complete(tag);
        end_implicit(true, [&out](db_error e2) {
            if (!e2.sqlstate.empty())
                out.error(to_pg(e2));
            out.finished();
        });
    };
    if (ps->running)
    {
        // A run its row limit stopped: the held rows, then the run again.
        m_work = std::move(ps->running);
        m_work->out.to = &out;
        m_work->done = finish;
        if (!m_work->out.more(max_rows))
        {
            ps->running = std::move(m_work);
            out.suspended();
            out.finished();
            return;
        }
        m_work->out.parked = [this, alive, ps, &out] {
            if (alive.expired())
                return;
            ps->running = std::move(m_work);
            out.suspended();
            out.finished();
        };
        auto resume = std::move(m_work->out.resume);
        if (resume)
            resume();
        return;
    }
    if (ps->done)
    {
        out.complete("SELECT 0");
        out.finished();
        return;
    }
    if (!ps->st->runs_plan)
    {
        // A command through the extended protocol (BEGIN, SET, DDL ...): run as a statement of its own.
        if (ps->st->ast.empty())
        {
            out.empty();
            out.finished();
            return;
        }
        // DECLARE and PREPARE read their inner statement's text from the statement's own.
        m_query_text = ps->st->sql;
        m_stmt_portal = ps;
        run_statement(*ps->st->ast[0], finish);
        m_stmt_portal.reset();
        return;
    }
    if (m_failed)
        return finish(failed_block(), {});
    auto parked = [this, alive, ps, &out] {
        if (alive.expired())
            return;
        ps->running = std::move(m_work);
        out.suspended();
        out.finished();
    };
    // MySQL's binary result describes its columns with each run, so they come from the plan the run settles on.
    run_plan_portal(std::move(ps), max_rows, out, alive, std::move(finish), std::move(parked), m_mysql);
}

// The lambdas stay themselves to the lock's callback: a std::function each would be one allocation more per Execute.
template <class Finish, class Parked>
void db_session::run_plan_portal(std::shared_ptr<portal_state> ps, uint32_t max_rows, pg::result_sink& out,
                                 const std::weak_ptr<bool>& alive, Finish finish, Parked parked, bool columns)
{
    // A point read without the executor; a row limit, which may suspend the portal, goes the executor's way.
    prepared& st = *ps->st;
    if (st.p && st.point_of != st.p.get())
    {
        st.point = point_read_of(*st.p);
        st.point_change = st.point ? nullptr : point_write_of(*st.p);
        st.point_of = st.p.get();
    }
    if (!max_rows && st.point)
    {
        if (db_error e = ensure_txn(); !e.sqlstate.empty())
            return finish(e, {});
        if (st.made_at == catalog_for_reading())
            return m_txn->lock_table(st.point->tree, table_mode::access_share, lock_wait::block,
                                     [this, alive, ps, &out, finish, parked, columns](db_error e) {
                                         if (alive.expired())
                                             return;
                                         point_select(ps, e, out, finish, parked, columns);
                                     });
    }
    if (!max_rows && st.point_change)
    {
        if (db_error e = ensure_txn(); !e.sqlstate.empty())
            return finish(e, {});
        if (st.made_at == catalog_for_reading())
            return m_txn->lock_table(st.point_change->table, st.point_change->lock, lock_wait::block,
                                     [this, alive, ps, &out, finish, parked, columns](db_error e) {
                                         if (alive.expired())
                                             return;
                                         point_change(ps, e, out, finish, parked, columns);
                                     });
    }
    auto params = ps->params;
    run_query(ps->st, std::move(params), out, columns, max_rows, finish, parked);
}

void db_session::point_rebound(std::shared_ptr<portal_state> ps, pg::result_sink& out,
                               std::function<void(db_error, std::string)> finish, std::function<void()> parked, bool columns)
{
    // The executor's way, which waits for the catalog the DDL left; the statement, which other sessions may share, is
    // planned again for this run alone.
    auto st = ps->st;
    if (auto cat = catalog_for_reading(); st->made_at != cat && st->tree())
        if (db_error e = replanned(st, cat, !columns); !e.sqlstate.empty())
        {
            m_txn->abort_with(e);
            return finish(e, {});
        }
    auto params = ps->params;
    run_query(std::move(st), std::move(params), out, columns, 0, std::move(finish), std::move(parked));
}

void db_session::point_change(std::shared_ptr<portal_state> ps, db_error e, pg::result_sink& out,
                              std::function<void(db_error, std::string)> finish, std::function<void()> parked, bool columns)
{
    if (e.sqlstate.empty() && m_cancel)
        e = cancelled();
    if (!e.sqlstate.empty())
    {
        m_txn->abort_with(e);
        return finish(e, {});
    }
    point_write& w = *ps->st->point_change;
    // A read-only transaction's refusal, and the room a change needs, are the executor's to answer.
    const auto executor = [this, ps, &out, finish, parked] {
        auto params = ps->params;
        run_query(ps->st, std::move(params), out, false, 0, finish, parked);
    };
    // A DDL that committed while it waited for its table: the executor's way binds it again.
    if (m_engine.catalog_behind() || snapshot_catalog_owed() || ps->st->made_at != catalog_for_reading())
        return point_rebound(ps, out, std::move(finish), std::move(parked), columns);
    if (const prepared& st = *ps->st; columns && (st.shape.rows || !st.shape.columns.empty()))
        out.columns(st.shape.columns);
    if (m_txn->read_only() || ((w.update || w.insert) && !room_to_write().sqlstate.empty()))
        return executor();
    if (db_error b = m_txn->statement_begin(); !b.sqlstate.empty())
        return finish(b, {});
    eval_context cx{nullptr, &m_zone, m_xact_start, m_id};
    cx.statement_ts = pg_now_us();
    cx.host = this;
    std::weak_ptr<bool> alive = m_alive;
    run_point_write(w, *m_txn, ps->params, cx, [this, alive, ps, &out, finish, executor](point_step st, db_error err) {
        if (alive.expired() || !m_txn)
            return;
        if (st == point_step::error)
            m_txn->abort_with(err);
        m_txn->statement_end();
        if (st == point_step::error)
            return finish(err, {});
        if (st == point_step::wait)
            return executor();
        point_write& w = *ps->st->point_change;
        const uint64_t n = st == point_step::row ? w.count : 0;
        // The point path writes without write_change, so its rows are counted here.
        if (n && (w.insert || w.update))
            (w.insert ? m_txn->tups_of(w.table).ins : m_txn->tups_of(w.table).upd) += n;
        if (!w.insert && m_track_counts)
            count_key_read(m_engine.rel_stats(), w.read.counted, w.read.tree, n, m_xact_start);
        if (!w.update && !w.insert && n)
        {
            std::vector<pg::text_value> v(w.text.size());
            for (size_t i = 0; i < w.text.size(); ++i)
                if (!w.null[i])
                    v[i] = {false, w.text[i]};
            out.row(v);
        }
        finish({}, tag_of(*ps->st->p, n));
    });
}

void db_session::point_select(std::shared_ptr<portal_state> ps, db_error e, pg::result_sink& out,
                              std::function<void(db_error, std::string)> finish, std::function<void()> parked, bool columns)
{
    // As statement_run ends a statement: an error aborts the transaction, the snapshot goes with the statement.
    if (e.sqlstate.empty() && m_cancel)
        e = cancelled();
    if (!e.sqlstate.empty())
    {
        m_txn->abort_with(e);
        return finish(e, {});
    }
    // A DDL that committed while it waited for its table: the executor's way binds it again.
    if (m_engine.catalog_behind() || snapshot_catalog_owed() || ps->st->made_at != catalog_for_reading())
        return point_rebound(ps, out, std::move(finish), std::move(parked), columns);
    if (columns)
        out.columns(ps->st->shape.columns);
    if (db_error b = m_txn->statement_begin(); !b.sqlstate.empty())
        return finish(b, {});
    std::vector<std::string>& text = m_point_text;
    std::vector<bool>& null = m_point_null;
    const point_step st = run_point_read(*ps->st->point, *m_txn, ps->params, &m_zone, text, null, e);
    if (st == point_step::error)
        m_txn->abort_with(e);
    m_txn->statement_end();
    if (st == point_step::error)
        return finish(e, {});
    if (st == point_step::wait)
    {
        // Its page is read from disk by the executor, which waits on the ring for it.
        auto params = ps->params;
        return run_query(ps->st, std::move(params), out, false, 0, std::move(finish), std::move(parked));
    }
    ++m_point_reads;
    if (m_track_counts)
        count_key_read(m_engine.rel_stats(), ps->st->point->counted, ps->st->point->tree, st == point_step::row,
                       m_xact_start);
    if (st == point_step::row)
    {
        std::vector<pg::text_value>& v = m_point_row;
        v.assign(text.size(), pg::text_value{});
        for (size_t i = 0; i < text.size(); ++i)
            if (!null[i])
                v[i] = {false, text[i]};
        out.row(v);
    }
    finish({}, tag_of(*ps->st->p, st == point_step::row ? 1 : 0));
}

// A parked run's callbacks hold its portal, which holds the run: the run goes first, or neither is ever freed.
void db_session::drop_portals()
{
    for (auto& [name, ps] : m_portals)
        ps->running.reset();
    m_portals.clear();
}

void db_session::close(char kind, std::string_view name)
{
    if (kind == 'S')
    {
        if (const auto it = m_prepared.find(name); it != m_prepared.end())
            m_prepared.erase(it);
    }
    else if (const auto it = m_portals.find(name); it != m_portals.end())
    {
        it->second->running.reset();
        m_portals.erase(it);
    }
}

void db_session::sync()
{
    // Each Execute outside a block commits as it ends; the unnamed portal goes with the Sync.
    if (const auto it = m_portals.find(""); it != m_portals.end() && !it->second->running)
        m_portals.erase(it);
}

void db_session::cancel(bool deadline)
{
    m_cancel = true;
    m_cancel_deadline = m_cancel_deadline || deadline;
    if (m_work && m_work->run)
        m_work->run->cancel(deadline);
    if (m_txn)
        m_txn->stop_waiting(cancelled());
}

db_error db_session::cancelled() const
{
    return db_error{"57014", m_cancel_deadline ? "canceling statement due to statement timeout"
                                               : "canceling statement due to user request"};
}

// ── cursors ─────────────────────────────────────────────────────────────────

namespace
{

// A cursor's rows as DECLARE reads them, stopped by a cancel once they pass what the session may hold.
struct cursor_sink final : pg::result_sink
{
    std::vector<pg::column> cols;
    std::vector<std::string> cells;
    std::vector<uint8_t> nulls;
    size_t rows{0}, bytes{0}, room{0};
    bool over{false};
    std::function<void()> stop;
    void columns(std::span<const pg::column> c) override { cols.assign(c.begin(), c.end()); }
    void row(std::span<const pg::text_value> v) override
    {
        if (over)
            return;
        for (const pg::text_value& x : v)
        {
            cells.emplace_back(x.null ? std::string_view() : x.text);
            nulls.push_back(x.null ? 1 : 0);
            bytes += x.text.size() + sizeof(std::string) + 1;
        }
        ++rows;
        if (bytes > room)
        {
            over = true;
            stop();
        }
    }
    void complete(std::string_view) override {}
    void suspended() override {}
    void empty() override {}
    void notice(const pg::sql_error&) override {}
    void error(const pg::sql_error&) override {}
    void copy_in(uint16_t, bool) override {}
    void copy_out(uint16_t, bool) override {}
    void copy_data(std::string_view) override {}
    void finished() override {}
};

// The one expression of a plan that is SELECT expr and nothing more, over parameters alone, whose text needs no
// catalog: what Postgres' exec_simple_check_plan lets exec_eval_simple_expr compute without the executor.
const program* pl_simple_of(const plan& pl)
{
    if (!pl.root || pl.root->kind != node_kind::project || pl.root->children.size() != 1 || !pl.subplans.empty() ||
        !pl.first.empty() || !pl.after.empty() || pl.writes || pl.writes_temp || !pl.part_slots.empty() ||
        !pl.before_statement.empty() || !pl.after_statement.empty() || !pl.unpopulated.empty())
        return nullptr;
    const auto& pr = static_cast<const project_node&>(*pl.root);
    const node& in = *pl.root->children[0];
    if (pr.exprs.size() != 1 || in.kind != node_kind::values || !in.children.empty())
        return nullptr;
    const auto& vs = static_cast<const values_node&>(in);
    if (vs.rows.size() != 1 || !vs.rows[0].empty() || !simple_program(pr.exprs[0]))
        return nullptr;
    // reg* values are written as names through the catalog, records may hold them.
    const type_oid t = pr.exprs[0].type.oid;
    const type_info* ti = type_of(t);
    if (!ti || is_row_type(t) || (ti->cat == category::array && is_row_type(ti->element)))
        return nullptr;
    for (const type_oid r : {type_oid{24}, type_oid{2202}, type_oid{2203}, type_oid{2204}, type_oid{2205},
                             type_oid{2206}, type_oid{3734}, type_oid{3769}, type_oid{4089}, type_oid{4096},
                             type_oid{4191}, type_oid{6490}})
        if (t == r || (ti->cat == category::array && ti->element == r))
            return nullptr;
    return &pr.exprs[0];
}

// A PL/pgSQL statement's rows: how many, and the first one's values.
struct pl_rows_sink final : pg::result_sink
{
    uint64_t rows{0};
    std::vector<std::optional<std::string>> first;
    std::vector<pg::column> cols;
    // all: every row kept, to `room` bytes (`over` past them)
    bool all{false}, over{false};
    size_t bytes{0}, room{0};
    std::vector<std::vector<std::optional<std::string>>> kept;
    void columns(std::span<const pg::column> c) override { cols.assign(c.begin(), c.end()); }
    void row(std::span<const pg::text_value> v) override
    {
        if (all && !over)
        {
            auto& out = kept.emplace_back();
            for (const pg::text_value& x : v)
            {
                if (x.null)
                    out.emplace_back();
                else
                    out.emplace_back(std::in_place, x.text);
                bytes += x.text.size() + 32;
            }
            over = bytes > room;
        }
        if (rows++)
            return;
        for (const pg::text_value& x : v)
            if (x.null)
                first.emplace_back();
            else
                first.emplace_back(std::in_place, x.text);
    }
    void complete(std::string_view) override {}
    void suspended() override {}
    void empty() override {}
    void notice(const pg::sql_error&) override {}
    void error(const pg::sql_error&) override {}
    void copy_in(uint16_t, bool) override {}
    void copy_out(uint16_t, bool) override {}
    void copy_data(std::string_view) override {}
    void finished() override {}
};

}   // namespace

// The rows a command tag counts: its last number.
uint64_t tag_rows(std::string_view tag)
{
    const size_t sp = tag.rfind(' ');
    uint64_t n = 0;
    if (sp == std::string_view::npos)
        return 0;
    for (const char c : tag.substr(sp + 1))
        if (c >= '0' && c <= '9')
            n = n * 10 + static_cast<uint64_t>(c - '0');
        else
            return 0;
    return n;
}

namespace
{

// The SQLSTATE a RAISE's condition or ERRCODE names: a condition name, or five characters of SQLSTATE.
bool raise_state(const std::string& name, std::string& out, db_error& err)
{
    std::string s = pl_condition_state(name);
    if (s.empty() && name.size() == 5 &&
        std::all_of(name.begin(), name.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)) ||
                                                                  std::isupper(static_cast<unsigned char>(c)); }))
        s = name;
    if (s.empty())
    {
        err = db_error{"42704", "unrecognized exception condition \"" + name + "\""};
        return false;
    }
    out = std::move(s);
    return true;
}

}   // namespace

// A PL/pgSQL body as the session runs it: its tree, its frame's slots and their values as text.
struct db_session::pl_run
{
    std::shared_ptr<const pl_block> block;
    std::shared_ptr<pl_frame> frame;
    std::vector<std::optional<std::string>> values;
    size_t vars_first{0};
    std::string label{"inline_code_block"};   // how CONTEXT names it: a DO block's, or f(integer)
    bool placed{false};                       // an error's CONTEXT names the statement it failed at already
    // FOR over integers: the slot of each one's variable, hidden outside its loop.
    std::unordered_map<const pl_stmt*, size_t> int_slot;
    // An EXIT (1) or a CONTINUE (2) leaving the steps up to the loop or block labelled `jump_label` (empty: the
    // innermost loop), passed up as `returned`.
    uint8_t jump{0};
    std::string jump_label;
    // Each statement's plan with the frame's shape it was bound at (a loop's variable seen, a record's fields), used
    // again while that shape and the catalog stay: a loop runs its statements on every turn.
    uint32_t shape{0};
    std::unordered_map<std::string, std::pair<uint32_t, std::shared_ptr<prepared>>> plans;
    // pl_query's columns, and with `all` its rows.
    std::vector<pg::column> cols;
    std::vector<std::vector<std::optional<std::string>>> rows;
    std::string text;                         // a run of EXECUTE: its command string
    // statement_timeout from the run's start, read at its first check (-1 before it).
    uint64_t started_us{mono_us()};
    int64_t timeout_us{-1};
    // The steps on the stack, and whether the last one ended inside its own call with no statement run (pl_simple):
    // then the next starts at once, up to 32 deep, instead of on a later turn.
    uint32_t nest{0};
    bool fast{false};
    bool sync() const { return fast && nest && nest < 32; }
    // pl_query's plans by their expression's place in the body (pl_simple_at), with the shape they were made at.
    std::unordered_map<const void*, std::pair<uint32_t, std::shared_ptr<prepared>>> sites;
    // pl_eval's evaluator, parameters and arenas, made once.
    std::unique_ptr<simple_evaluator> eval;
    std::vector<std::pair<datum, bool>> eval_params;
    arena eval_args, eval_out;
};

namespace
{

// A slot of its own for each FOR over integers' variable, hidden until its loop runs.
void pl_loop_slots(std::shared_ptr<pl_frame>& frame, std::unordered_map<const pl_stmt*, size_t>& slots,
                   const pl_block& b)
{
    std::vector<const pl_stmt*> loops;
    pl_int_loops(b.body, loops);
    for (const pl_stmt* st : loops)
    {
        slots[st] = frame->slots.size();
        frame->slots.push_back({std::string(pl_frame::hidden), st->targets[0], {types::int4, -1}});
    }
}

}   // namespace

struct db_session::pl_fast
{
    struct op
    {
        enum class kind : uint8_t { assign, test, jump, exit_, continue_ } k{kind::assign};
        const program* prog{nullptr};   // assign: the value; test, exit_, continue_: the condition (none: always)
        uint32_t to{0};                 // assign: the slot set; test: the op after a false condition; jump: the next op
        bool not_null{false};
        const pl_stmt* st{nullptr};     // the statement an error names
        const scalar_program* sp{nullptr};   // `prog` over one row, where it runs so
    };
    std::vector<op> ops;
    const program* cond{nullptr};                 // WHILE's
    const scalar_program* cond_sp{nullptr};
    std::vector<std::unique_ptr<scalar_program>> scalars;
    std::unique_ptr<pl_ints> ints;                // the body as integer steps over registers, where it is one
    std::vector<std::pair<datum, bool>> slots;    // the frame as values, those in `used` set
    std::vector<uint32_t> used, written;
    arena a[2];                                   // the values' bytes, moved to the other one as they pile up
    uint8_t cur{0};
    simple_evaluator ev;
};

struct db_session::pl_loop_state
{
    const pl_stmt* st{nullptr};
    int64_t i{0}, upper{0}, step{1};
    size_t slot{0};                                              // for_int's, foreach_'s variable
    std::vector<size_t> slots;                                   // a loop over rows: what each row sets
    std::vector<std::vector<std::optional<std::string>>> rows;   // its rows, or FOREACH's elements
    size_t k{0};
    bool any{false};
    std::function<void(db_error, bool)> done;                    // the loop's caller
    std::unique_ptr<pl_fast> fast;
    uint8_t tries{0};                                            // turns pl_fast_start looked at
};

// A LANGUAGE lua run that may ask: its task, and the context and arena every resume of it reads.
struct db_session::lua_run
{
    std::unique_ptr<routine_task> task;
    arena a;
    std::function<uint64_t()> clock{mono_us};
    std::vector<type_oid> types;
    eval_context cx;
    explicit lua_run(db_session& s) : cx{&a, &s.m_zone, s.m_xact_start, s.m_id} {}
};

void db_session::run_do(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& s = static_cast<const ast::do_statement&>(st);
    m_atomic.push_back(!tx_control_allowed(false));
    done = [this, d = std::move(done)](db_error e, std::string tag) {
        m_atomic.pop_back();
        d(std::move(e), std::move(tag));
    };
    if (s.language == "lua" || s.language == "luau")
    {
        // An untrusted language: only a superuser runs a block in it, as Postgres' DO checks lanpltrusted.
        routine_runner* lua = m_engine.options().routines;
        if (!lua)
            return done(db_error{"42704", "language \"" + s.language + "\" does not exist"}, {});
        auto cat = catalog_for_statement();
        if (!who(*cat).superuser)
            return done(db_error{"42501", "permission denied for language " + s.language}, {});
        // A run of its own, which sql.query and sql.exec stop to ask the session for their statements.
        auto r = lua_start();
        db_error e;
        r->task = lua->start_block(s.language, s.code, e);
        if (!r->task)
            return done(e, {});
        return lua_drive(r, nullptr, [this, text = m_query_text, done](db_error e) {
            m_query_text = text;
            done(e, e.sqlstate.empty() ? "DO" : std::string());
        });
    }
    if (!s.language.empty() && s.language != "plpgsql")
        return done(db_error{"0A000", "language \"" + s.language + "\" is not supported in DO"}, {});
    auto blk = std::make_shared<pl_block>();
    db_error err;
    if (!parse_plpgsql(s.code, *blk, err))
        return done(err, {});
    auto r = std::make_shared<pl_run>();
    r->block = blk;
    r->frame = std::make_shared<pl_frame>(block_frame());
    r->vars_first = r->frame->slots.size();
    auto cat = catalog_for_statement();
    bind_error be;
    if (!declare_vars(*blk, binding(*cat), *r->frame, be))
        return done(failed(be), {});
    pl_loop_slots(r->frame, r->int_slot, *blk);
    r->values.assign(r->frame->slots.size(), std::nullopt);
    r->values[0] = "f";
    // The query string's text, which its later statements read their own from, comes back after the block.
    auto finish = [this, text = m_query_text, done = std::move(done)](db_error e, bool) {
        m_query_text = text;
        done(e, e.sqlstate.empty() ? "DO" : std::string());
    };
    std::weak_ptr<bool> alive = m_alive;
    pl_init(r, 0, [this, alive, r, finish](db_error e) {
        if (alive.expired())
            return;
        if (!e.sqlstate.empty())
            return finish(e, false);
        pl_steps(r, &r->block->body, 0, [this, alive, r, finish](db_error e, bool returned) {
            // Never inside a step's own call: the body's end on a turn of its own then.
            if (!r->nest)
                return finish(e, returned);
            m_engine.later([alive, finish, e = std::move(e), returned] {
                if (!alive.expired())
                    finish(e, returned);
            });
        });
    });
}

void db_session::pl_init(std::shared_ptr<pl_run> r, size_t i, std::function<void(db_error)> done)
{
    const auto& vars = r->block->vars;
    while (i < vars.size() && !vars[i].init)
    {
        if (vars[i].not_null)
            return done(db_error{"22004", "variable \"" + vars[i].name + "\" must have a default value, since it's "
                                          "declared NOT NULL"});
        ++i;
    }
    if (i == vars.size())
        return done({});
    std::weak_ptr<bool> alive = m_alive;
    pl_assign(r, r->vars_first + i, *vars[i].init, {}, [this, alive, r, i, done](db_error e) {
        if (alive.expired())
            return;
        if (!e.sqlstate.empty())
        {
            pl_add_context(e, r->label, r->block->line, "during statement block local variable initialization");
            return done(e);
        }
        pl_init(r, i + 1, done);
    });
}

struct db_session::pl_seq
{
    const std::vector<pl_stmt>* steps{nullptr};
    std::function<void(db_error, bool)> done;
};

namespace
{

// The innermost statement names where it failed; an IF around it adds nothing.
void pl_place(db_session::pl_run& r, const pl_stmt& st, db_error& e)
{
    if (e.sqlstate.empty() || std::exchange(r.placed, true))
        return;
    const bool sql = st.k == pl_stmt::kind::sql || st.k == pl_stmt::kind::perform || st.k == pl_stmt::kind::select_into;
    std::string_view what = pl_stmt_name(st.k);
    if (st.k == pl_stmt::kind::sql)
    {
        const std::string first = lower(st.text.substr(0, st.text.find_first_of(" \t\n(;")));
        what = first == "call" ? "CALL" : first == "commit" ? "COMMIT" : first == "rollback" ? "ROLLBACK" : what;
    }
    pl_add_context(e, r.label, st.line, what, sql ? std::string_view(st.text) : std::string_view());
}

}   // namespace

void db_session::pl_steps(std::shared_ptr<pl_run> r, const std::vector<pl_stmt>* steps, size_t i,
                          std::function<void(db_error, bool)> done)
{
    if (i == steps->size())
        return done({}, false);
    auto q = std::make_shared<pl_seq>();
    q->steps = steps;
    q->done = std::move(done);
    pl_seq_run(std::move(r), std::move(q), i);
}

void db_session::pl_seq_run(std::shared_ptr<pl_run> r, std::shared_ptr<pl_seq> q, size_t i)
{
    // `q` is held here while its `done` runs, which may drop the last other hold of it.
    for (;; ++i)
    {
        if (i == q->steps->size())
            return q->done({}, false);
        const pl_stmt& st = (*q->steps)[i];
        // A cancel is seen as a statement starts, as Postgres' exec_stmts sees it, and names that statement.
        if (pl_late(*r))
        {
            db_error e = cancelled();
            pl_place(*r, st, e);
            return q->done(e, false);
        }
        if (st.k == pl_stmt::kind::assign && pl_assign_now(*r, st))
        {
            r->fast = true;
            continue;
        }
        break;
    }
    // The next step on a later turn, so a run never starts inside the callback of the one before; after a step that
    // ran none, at once.
    std::weak_ptr<bool> alive = m_alive;
    r->fast = false;
    ++r->nest;
    pl_step(r, (*q->steps)[i], [this, alive, r, q, i](db_error e, bool returned) {
        pl_place(*r, (*q->steps)[i], e);
        const bool end = !e.sqlstate.empty() || returned;
        if (r->sync())
        {
            if (!end)
                return pl_seq_run(r, q, i + 1);
            return q->done(std::move(e), returned);
        }
        m_engine.later([this, alive, r, q, i, e = std::move(e), returned, end] {
            if (alive.expired())
                return;
            if (!end)
                return pl_seq_run(r, q, i + 1);
            q->done(e, returned);
        });
    });
    --r->nest;
}

namespace
{

// The frame's slot a target names: a variable, or a field of NEW or OLD.
int pl_target(const pl_frame& f, const std::string& name)
{
    const size_t dot = name.find('.');
    if (dot == std::string::npos)
        return f.find("", name);
    return f.find(name.substr(0, dot), name.substr(dot + 1));
}

// RECORD variable `rec` given a row of the run's last columns (NULLs for `none`), shaped as they are.
void pl_put_row(db_session::pl_run& r, const std::string& rec, const std::vector<std::optional<std::string>>& row,
                bool none)
{
    std::vector<std::string> names;
    std::vector<type_ref> types;
    for (const pg::column& c : r.cols)
    {
        names.push_back(c.name);
        types.push_back({c.type_oid, c.type_mod});
    }
    bool changed = false;
    pl_shape(*r.frame, rec, names, types, changed);
    if (changed)
    {
        r.values.resize(r.frame->slots.size());
        ++r.shape;
    }
    const pl_frame::record* x = r.frame->record_of(rec);
    for (size_t i = 0; x && i < x->count; ++i)
        r.values[x->first + i] = none || i >= row.size() ? std::nullopt : row[i];
}

// `sql` with its columns cast to `types` in order, as an INTO of variables takes them.
std::string pl_cast_columns(const std::string& sql, const std::vector<std::string>& types)
{
    std::string cols, casts;
    for (size_t i = 0; i < types.size(); ++i)
    {
        cols += (i ? ", c" : "c") + std::to_string(i + 1);
        casts += (i ? ", CAST(pl_into.c" : "CAST(pl_into.c") + std::to_string(i + 1) + " AS " + types[i] + ")";
    }
    return "WITH pl_into(" + cols + ") AS (" + sql + ") SELECT " + casts + " FROM pl_into";
}

}   // namespace

void db_session::pl_set(std::shared_ptr<pl_run> r, size_t at, std::optional<std::string> v, db_error& err)
{
    if (at >= r->vars_first && at - r->vars_first < r->block->vars.size())
    {
        const pl_var& var = r->block->vars[at - r->vars_first];
        if (!v && var.not_null)
        {
            err = db_error{"22004", "null value cannot be assigned to variable \"" + var.name + "\" declared NOT NULL"};
            return;
        }
    }
    r->values[at] = std::move(v);
}

void db_session::pl_assign(std::shared_ptr<pl_run> r, size_t at, const std::string& expr, std::string_view lead,
                           std::function<void(db_error)> done)
{
    // An expression seen before at this frame shape and catalog: its value without its statement's text.
    if (const prepared* p = pl_simple_at(*r, &expr))
    {
        db_error e;
        std::optional<std::string> v;
        if (pl_eval(*r, *p, e, v))
        {
            pl_set(r, at, std::move(v), e);
            r->fast = true;
        }
        return done(std::move(e));
    }
    auto cat = catalog_for_statement();
    const type_ref t = r->frame->slots[at].type;
    static constexpr std::string_view head = "SELECT CAST((";
    const std::string sql = std::string(head) + expr + ") AS " + format_type(*cat, t.oid, t.typmod, binding(*cat).search_path) + ")";
    const pl_shown shown{lead.empty() ? "PL/pgSQL expression" : "PL/pgSQL assignment", std::string(lead) + expr,
                         static_cast<uint32_t>(lead.size()), static_cast<uint32_t>(head.size())};
    pl_query(r, sql, false, [this, r, at, done = std::move(done)](db_error e, std::string, uint64_t,
                                                                 std::vector<std::optional<std::string>> first) {
        if (!e.sqlstate.empty())
            return done(e);
        pl_set(r, at, first.empty() ? std::nullopt : std::move(first[0]), e);
        done(e);
    }, &shown, false, &expr);
}

void db_session::pl_query(std::shared_ptr<pl_run> r, const std::string& sql, bool command,
                          std::function<void(db_error, std::string, uint64_t, std::vector<std::optional<std::string>>)> done,
                          const pl_shown* shown, bool all, const void* site)
{
    // The plan this statement had when the frame's shape and the catalog were the same, as a loop's next turn finds.
    std::shared_ptr<prepared> p;
    if (const auto it = r->plans.find(sql); it != r->plans.end() && it->second.first == r->shape)
    {
        if (db_error e = ensure_txn(); !e.sqlstate.empty())
            return done(e, {}, 0, {});
        if (it->second.second->made_at == catalog_for_statement())
            p = it->second.second;
        if (p && command && p->ast[0]->kind == ast::stmt_kind::select)
        {
            db_error e{"42601", "query has no destination for result data"};
            e.hint = "If you want to discard the results of a SELECT, use PERFORM instead.";
            return done(e, {}, 0, {});
        }
    }
    if (!p)
    {
        std::vector<ast::statement_ptr> stmts;
        pg::sql_error perr;
        if (!parse_one(sql, stmts, perr) || stmts.size() != 1)
            return done(db_error{perr.sqlstate.empty() ? "42601" : perr.sqlstate, perr.message}, {}, 0, {});
        const ast::stmt_kind k = stmts[0]->kind;
        const bool plans = k == ast::stmt_kind::select || k == ast::stmt_kind::insert || k == ast::stmt_kind::update ||
                           k == ast::stmt_kind::delete_;
        if (k == ast::stmt_kind::transaction)
        {
            auto tp = std::make_shared<prepared>();
            tp->ast = std::move(stmts);
            r->fast = false;
            return routine_tx(*tp->ast[0], [tp, done](db_error e, std::string tag) {
                done(std::move(e), std::move(tag), 0, {});
            });
        }
        if (!plans)
        {
            // A command (DDL, SET ...) runs as the statement it is, without the frame.
            auto cp = std::make_shared<prepared>();
            cp->sql = sql;
            cp->ast = std::move(stmts);
            const std::string text = std::exchange(m_query_text, sql);
            const bool was = std::exchange(m_pl_command, true);
            r->fast = false;
            return run_statement(*cp->ast[0], [this, cp, text, was, done](db_error e, std::string tag) {
                m_query_text = text;
                m_pl_command = was;
                done(std::move(e), std::move(tag), 0, {});
            });
        }
        if (command && k == ast::stmt_kind::select)
        {
            db_error e{"42601", "query has no destination for result data"};
            e.hint = "If you want to discard the results of a SELECT, use PERFORM instead.";
            return done(e, {}, 0, {});
        }
        if (db_error e = ensure_txn(); !e.sqlstate.empty())
            return done(e, {}, 0, {});
        auto cat = catalog_for_statement();
        p = std::make_shared<prepared>();
        p->sql = sql;
        p->ast = std::move(stmts);
        for (const pl_frame::slot& sl : r->frame->slots)
            p->client_types.push_back(sl.type.oid);
        bind_context cx = binding(*cat, p->client_types);
        cx.frame = r->frame.get();
        bind_error be;
        db_error planned;
        if (!db::bind(*p->ast[0], cx, p->q, be))
            planned = failed(be);
        p->p = std::make_shared<plan>();
        plan_error pe;
        if (planned.sqlstate.empty() && !make_plan(*p->q, planning(cx), *p->p, pe))
            planned = failed(pe);
        if (!planned.sqlstate.empty())
        {
            if (shown)
                pl_expr_error(planned, *shown);
            return done(std::move(planned), {}, 0, {});
        }
        p->made_at = cat;
        p->runs_plan = true;
        // The columns a loop over rows shapes its record by, and FOREACH reads its array's type from.
        if (pg::sql_error se; !shape_of(*p, se))
            p->shape = {};
        r->plans[sql] = {r->shape, p};
    }
    if (!p->simple_checked)
    {
        p->simple = pl_simple_of(*p->p);
        p->simple_checked = true;
    }
    if (site)
        r->sites[site] = {r->shape, p};
    if (p->simple && !command && !all)
        return pl_simple(*r, *p, done);
    // The frame's values made the slots' types, each statement's parameters.
    auto args = std::make_shared<arena>();
    std::vector<std::pair<datum, bool>> params;
    params.reserve(r->values.size());
    for (size_t i = 0; i < r->values.size(); ++i)
    {
        datum d{};
        db_error e;
        if (r->values[i] && !pl_from_text(r->frame->slots[i].type, *r->values[i], *args, d, e))
            return done(e, {}, 0, {});
        params.emplace_back(d, !r->values[i]);
    }
    r->fast = false;
    auto c = std::make_shared<pl_rows_sink>();
    c->all = all;
    c->room = cursor_bytes_max;
    auto saved = std::make_shared<std::unique_ptr<work>>(std::move(m_work));
    run_query(p, std::move(params), *c, false, 0, [this, r, c, saved, args, p, command, done](db_error e, std::string tag) {
        m_work = std::move(*saved);
        if (e.sqlstate.empty() && command && c->rows)
            e = db_error{"42601", "query has no destination for result data"};
        if (e.sqlstate.empty() && c->over)
        {
            e = db_error{"54000", "the rows of a PL/pgSQL loop or EXECUTE passed the " +
                                      std::to_string(cursor_bytes_max >> 20) + " MB a session's cursors may hold"};
            e.hint = "The sql runtime keeps a loop's rows in memory; narrow the query.";
        }
        // A run without a Describe tells the sink no columns: the plan's shape has them.
        r->cols = c->cols.empty() ? p->shape.columns : std::move(c->cols);
        r->rows = std::move(c->kept);
        done(std::move(e), std::move(tag), c->rows, std::move(c->first));
    });
}

namespace
{
// The reg* type `t` is, or the element of a reg* array; 0 for any other type.
type_oid reg_of(type_oid t)
{
    switch (t)
    {
    case types::regclass: case types::regtype: case types::regnamespace: case types::regproc:
    case types::regprocedure: case types::regrole: case types::regdatabase:
        return t;
    case 2210: return types::regclass;
    case 2211: return types::regtype;
    case 4090: return types::regnamespace;
    case 1008: return types::regproc;
    case 2207: return types::regprocedure;
    case 4097: return types::regrole;
    case 6491: return types::regdatabase;
    default: return 0;
    }
}
}   // namespace

bool db_session::pl_from_text(type_ref t, const std::string& text, arena& a, datum& d, db_error& err)
{
    const type_oid reg = reg_of(t.oid);
    if (!reg || text.empty() || std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return from_text(t, text, a, d, err, &m_zone);
    // The frame holds reg* values by name, as row_out shows them; regclassin and its siblings find their OIDs again.
    std::string oid_text = text;
    auto cat = catalog_for_statement();
    bind_context cx = binding(*cat);
    bind_error be;
    detail::binder b(cx, be);
    const bool ok = reg != t.oid                ? b.reg_array(oid_text, reg, 0)
                    : reg == types::regclass     ? b.regclass_oid(oid_text, 0)
                    : reg == types::regtype      ? b.regtype_oid(oid_text, 0)
                    : reg == types::regnamespace ? b.regnamespace_oid(oid_text, 0)
                    : reg == types::regrole || reg == types::regdatabase
                        ? b.reg_global_oid(reg, oid_text, 0)
                        : b.regproc_oid(oid_text, reg == types::regprocedure, 0);
    if (!ok)
    {
        err = failed(be);
        return false;
    }
    return from_text(t, oid_text, a, d, err, &m_zone);
}

bool db_session::pl_eval(pl_run& r, const prepared& p, db_error& err, std::optional<std::string>& value)
{
    const program& prog = *p.simple;
    // Only the slots the expression reads are made their types, the rest stay NULL.
    r.eval_args.clear();
    r.eval_params.assign(r.values.size(), {datum{}, true});
    for (const instruction& in : prog.code)
        if (in.op == opcode::param && in.b < r.values.size() && r.eval_params[in.b].second && r.values[in.b])
        {
            if (!pl_from_text(r.frame->slots[in.b].type, *r.values[in.b], r.eval_args, r.eval_params[in.b].first, err))
                return false;
            r.eval_params[in.b].second = false;
        }
    static const std::function<uint64_t()> clock = [] { return mono_us(); };
    r.eval_out.clear();
    eval_context cx{&r.eval_out, &m_zone, m_xact_start, m_id};
    cx.statement_ts = pg_now_us();
    cx.mysql = m_mysql;
    cx.host = this;
    if (r.timeout_us > 0)
    {
        cx.deadline_us = r.started_us + static_cast<uint64_t>(r.timeout_us);
        cx.now_us = &clock;
    }
    if (!r.eval)
        r.eval = std::make_unique<simple_evaluator>();
    datum v{};
    bool null = true;
    if (!r.eval->eval(prog, r.eval_params, cx, v, null, err))
        return false;
    if (null)
        value.reset();
    else
        to_text(prog.type, v, value.emplace(), &m_zone);
    return true;
}

const db_session::prepared* db_session::pl_simple_at(pl_run& r, const void* site)
{
    const auto it = r.sites.find(site);
    if (it == r.sites.end() || it->second.first != r.shape || !it->second.second->simple)
        return nullptr;
    // A transaction that cannot go on, or a catalog changed since: pl_query says so, or plans again.
    if (!ensure_txn().sqlstate.empty() || it->second.second->made_at != catalog_for_statement())
        return nullptr;
    return it->second.second.get();
}

bool db_session::pl_assign_now(pl_run& r, const pl_stmt& st)
{
    const prepared* p = pl_simple_at(r, &st.text);
    if (!p || st.targets.empty())
        return false;
    const int at = pl_target(*r.frame, st.targets[0]);
    if (at < 0)
        return false;
    const size_t slot = static_cast<size_t>(at);
    const pl_var* var = slot >= r.vars_first && slot - r.vars_first < r.block->vars.size()
                            ? &r.block->vars[slot - r.vars_first]
                            : nullptr;
    if (var && var->constant)
        return false;
    db_error e;
    std::optional<std::string> v;
    if (!pl_eval(r, *p, e, v) || (!v && var && var->not_null))
        return false;
    r.values[slot] = std::move(v);
    return true;
}

bool db_session::pl_test(pl_run& r, const void* site, bool& truth, db_error& err)
{
    const prepared* p = pl_simple_at(r, site);
    if (!p)
        return false;
    std::optional<std::string> v;
    if (pl_eval(r, *p, err, v))
        r.fast = true;
    truth = v && *v == "t";
    return true;
}

void db_session::pl_simple(pl_run& r, const prepared& p,
                           const std::function<void(db_error, std::string, uint64_t, std::vector<std::optional<std::string>>)>& done)
{
    db_error err;
    std::vector<std::optional<std::string>> first(1);
    if (!pl_eval(r, p, err, first[0]))
        return done(std::move(err), {}, 0, {});
    r.cols = p.shape.columns;
    r.rows.clear();
    r.fast = true;
    done({}, "SELECT 1", 1, std::move(first));
}

void db_session::pl_step(std::shared_ptr<pl_run> r, const pl_stmt& st, std::function<void(db_error, bool)> done)
{
    using K = pl_stmt::kind;
    const size_t found = static_cast<size_t>(r->frame->find("", "found"));
    switch (st.k)
    {
    case K::sql:
    case K::perform:
        return pl_query(r, st.text, st.k == K::sql,
                        [this, r, found, done](db_error e, std::string tag, uint64_t rows, auto) {
                            if (e.sqlstate.empty() && (tag.starts_with("INSERT") || tag.starts_with("UPDATE") ||
                                                       tag.starts_with("DELETE") || tag.starts_with("SELECT")))
                                r->values[found] = rows || tag_rows(tag) ? "t" : "f";
                            done(std::move(e), false);
                        });
    case K::assign:
    {
        const int at = pl_target(*r->frame, st.targets.empty() ? std::string() : st.targets[0]);
        if (at < 0)
            return done(db_error{"42601", "\"" + (st.targets.empty() ? std::string() : st.targets[0]) +
                                              "\" is not a known variable"}, false);
        if (static_cast<size_t>(at) >= r->vars_first && r->block->vars[static_cast<size_t>(at) - r->vars_first].constant)
            return done(db_error{"22005", "variable \"" + st.targets[0] + "\" is declared CONSTANT"}, false);
        return pl_assign(r, static_cast<size_t>(at), st.text, st.lead,
                         [done = std::move(done)](db_error e) { done(std::move(e), false); });
    }
    case K::if_:
        return pl_if(r, &st, 0, std::move(done));
    case K::return_:
        return done({}, true);
    case K::block:
        return pl_steps(r, &st.body, 0, [r, label = st.label, done](db_error e, bool returned) {
            // An EXIT of this block's label ends the block alone.
            if (returned && r->jump == 1 && r->jump_label == label)
            {
                r->jump = 0;
                r->jump_label.clear();
                returned = false;
            }
            done(std::move(e), returned);
        });
    case K::exit_:
    case K::continue_:
    {
        const uint8_t jump = st.k == K::exit_ ? 1 : 2;
        if (st.text.empty())
        {
            r->jump = jump;
            r->jump_label = st.label;
            return done({}, true);
        }
        bool truth = false;
        if (db_error e; pl_test(*r, &st.text, truth, e))
        {
            if (!e.sqlstate.empty() || !truth)
                return done(std::move(e), false);
            r->jump = jump;
            r->jump_label = st.label;
            return done({}, true);
        }
        const pl_shown shown{"PL/pgSQL expression", st.text, 0, 8};
        return pl_query(r, "SELECT (" + st.text + ")::boolean", false,
                        [r, jump, label = &st.label, done = std::move(done)](db_error e, std::string, uint64_t,
                                                                            std::vector<std::optional<std::string>> v) {
                            if (!e.sqlstate.empty())
                                return done(e, false);
                            if (v.empty() || !v[0] || *v[0] != "t")
                                return done({}, false);
                            r->jump = jump;
                            r->jump_label = *label;
                            done({}, true);
                        }, &shown, false, &st.text);
    }
    case K::loop:
    case K::while_:
    case K::for_int:
    case K::for_query:
    case K::for_execute:
    case K::foreach_:
        return pl_loop(r, &st, std::move(done));
    case K::execute:
        return pl_execute(r, &st, std::move(done));
    case K::select_into:
    {
        // INTO a RECORD variable: the statement as written, the record shaped as its columns.
        if (st.targets.size() == 1)
            if (const pl_frame::record* rec = r->frame->record_of(st.targets[0]); rec && !rec->row_type)
            {
                const bool strict = st.strict;
                return pl_query(r, st.text, false,
                                [this, r, found, name = rec->name, strict, done](db_error e, std::string, uint64_t rows,
                                                                                 std::vector<std::optional<std::string>> first) {
                                    if (!e.sqlstate.empty())
                                        return done(e, false);
                                    if (strict && rows != 1)
                                    {
                                        db_error s = rows ? db_error{"P0003", "query returned more than one row"}
                                                          : db_error{"P0002", "query returned no rows"};
                                        if (rows)
                                            s.hint = "Make sure the query returns a single row, or use LIMIT 1.";
                                        return done(s, false);
                                    }
                                    pl_put_row(*r, name, first, rows == 0);
                                    r->values[found] = rows ? "t" : "f";
                                    done({}, false);
                                });
            }
        // The targets' values cast to their types, each a column of the statement's first row.
        auto cat = catalog_for_statement();
        const auto path = binding(*cat).search_path;
        std::string cols, casts;
        std::vector<size_t> slots;
        const pl_frame::record* rec = nullptr;
        if (bind_error be; !pl_targets(*r->frame, st.targets, slots, rec, be))
            return done(db_error{be.sqlstate, be.message}, false);
        for (size_t i = 0; i < slots.size(); ++i)
        {
            const type_ref t = r->frame->slots[slots[i]].type;
            cols += (i ? ", c" : "c") + std::to_string(i + 1);
            casts += (i ? ", CAST(pl_into.c" : "CAST(pl_into.c") + std::to_string(i + 1) + " AS " +
                     format_type(*cat, t.oid, t.typmod, path) + ")";
        }
        const std::string sql = "WITH pl_into(" + cols + ") AS (" + st.text + ") SELECT " + casts + " FROM pl_into";
        const bool strict = st.strict;
        return pl_query(r, sql, false,
                        [this, r, found, slots, strict, done](db_error e, std::string, uint64_t rows,
                                                              std::vector<std::optional<std::string>> first) {
                            if (!e.sqlstate.empty())
                                return done(e, false);
                            if (strict && rows != 1)
                            {
                                db_error s = rows ? db_error{"P0003", "query returned more than one row"}
                                                  : db_error{"P0002", "query returned no rows"};
                                if (rows)
                                    s.hint = "Make sure the query returns a single row, or use LIMIT 1.";
                                return done(s, false);
                            }
                            for (size_t i = 0; i < slots.size(); ++i)
                            {
                                pl_set(r, slots[i], i < first.size() ? first[i] : std::nullopt, e);
                                if (!e.sqlstate.empty())
                                    return done(e, false);
                            }
                            r->values[found] = rows ? "t" : "f";
                            done({}, false);
                        });
    }
    case K::raise:
    case K::assert_:
        return pl_raise(r, &st, std::move(done));
    case K::return_next:
    case K::return_query:
        // A block or a procedure returns no set, as Postgres' compiler refuses it there.
        return done(db_error{"42804", std::string("cannot use RETURN ") + (st.k == K::return_next ? "NEXT" : "QUERY") +
                                          " in a non-SETOF function"}, false);
    }
    done({}, false);
}

void db_session::pl_if(std::shared_ptr<pl_run> r, const pl_stmt* st, size_t branch, std::function<void(db_error, bool)> done)
{
    if (branch == st->branches.size())
        return pl_steps(r, &st->otherwise, 0, std::move(done));
    std::weak_ptr<bool> alive = m_alive;
    const std::string& cond = st->branches[branch].first;
    bool truth = false;
    if (db_error e; pl_test(*r, &cond, truth, e))
    {
        if (!e.sqlstate.empty())
            return done(std::move(e), false);
        if (truth)
            return pl_steps(r, &st->branches[branch].second, 0, std::move(done));
        return pl_if(r, st, branch + 1, std::move(done));
    }
    const pl_shown shown{"PL/pgSQL expression", cond, 0, 8};
    pl_query(r, "SELECT (" + cond + ")::boolean", false,
             [this, alive, r, st, branch, done = std::move(done)](db_error e, std::string, uint64_t,
                                                                  std::vector<std::optional<std::string>> v) {
                 auto next = [this, alive, r, st, branch, done, e, truth = !v.empty() && v[0] && *v[0] == "t"] {
                     if (alive.expired())
                         return;
                     if (!e.sqlstate.empty())
                         return done(e, false);
                     if (truth)
                         return pl_steps(r, &st->branches[branch].second, 0, done);
                     pl_if(r, st, branch + 1, done);
                 };
                 if (r->sync())
                     return next();
                 m_engine.later(std::move(next));
             }, &shown, false, &cond);
}

void db_session::pl_loop(std::shared_ptr<pl_run> r, const pl_stmt* st, std::function<void(db_error, bool)> done)
{
    using K = pl_stmt::kind;
    auto l = std::make_shared<pl_loop_state>();
    l->st = st;
    std::weak_ptr<bool> alive = m_alive;
    if (st->k == K::loop || st->k == K::while_)
        return pl_turn(r, l, std::move(done));
    auto cat = catalog_for_statement();
    const auto path = binding(*cat).search_path;
    const auto type_name = [&](type_ref t) { return format_type(*cat, t.oid, t.typmod, path); };
    if (st->k == K::for_int)
    {
        // The bounds read once, as integers, before the variable is seen.
        std::string sql = "SELECT CAST((" + st->text + ") AS integer), CAST((" + st->upper + ") AS integer)";
        if (!st->by.empty())
            sql += ", CAST((" + st->by + ") AS integer)";
        return pl_query(r, sql, false, [this, alive, r, l, done](db_error e, std::string, uint64_t,
                                                                std::vector<std::optional<std::string>> v) {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
                return done(e, false);
            static const char* null_of[3] = {"lower bound of FOR loop cannot be null",
                                             "upper bound of FOR loop cannot be null",
                                             "BY value of FOR loop cannot be null"};
            int64_t b[3] = {0, 0, 1};
            for (size_t i = 0; i < 3 && i < v.size(); ++i)
            {
                if (!v[i])
                    return done(db_error{"22004", null_of[i]}, false);
                b[i] = std::strtoll(v[i]->c_str(), nullptr, 10);
            }
            if (b[2] <= 0)
                return done(db_error{"22023", "BY value of FOR loop must be greater than zero"}, false);
            l->i = b[0];
            l->upper = b[1];
            l->step = b[2];
            l->slot = r->int_slot.at(l->st);
            r->frame->slots[l->slot].record.clear();
            ++r->shape;
            pl_turn(r, l, done);
        });
    }
    if (st->k == K::foreach_)
    {
        const int at = pl_target(*r->frame, st->targets[0]);
        if (at < 0)
            return done(db_error{"42601", "\"" + st->targets[0] + "\" is not a known variable"}, false);
        l->slot = static_cast<size_t>(at);
        const type_ref var = r->frame->slots[l->slot].type;
        return pl_query(r, "SELECT (" + st->text + ")", false,
                        [this, alive, r, l, var, cat, path, done](db_error e, std::string, uint64_t,
                                                                  std::vector<std::optional<std::string>> v) {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
                return done(e, false);
            const pl_stmt* st = l->st;
            const type_ref got = r->cols.empty() ? type_ref{types::text, -1}
                                                 : type_ref{r->cols[0].type_oid, r->cols[0].type_mod};
            const type_info* gi = type_of(got.oid);
            const type_info* vi = type_of(var.oid);
            if (!gi || !gi->element)
                return done(db_error{"42804", "FOREACH expression must yield an array, not type " +
                                                  format_type(*cat, got.oid, got.typmod, path)}, false);
            const bool var_array = vi && vi->element;
            if (st->slice == 0 && var_array)
                return done(db_error{"42804", "FOREACH loop variable must not be of an array type"}, false);
            if (st->slice > 0 && !var_array)
                return done(db_error{"42804", "FOREACH ... SLICE loop variable must be of an array type"}, false);
            if (v.empty() || !v[0])
                return done(db_error{"22004", "FOREACH expression must not be null"}, false);
            // The elements, or the slices, each as the text of the variable's type.
            arena a;
            datum d{};
            db_error fe;
            if (!pl_from_text(got, *v[0], a, d, fe))
                return done(fe, false);
            array_value arr;
            array_read(d.s, a, arr);
            if (static_cast<size_t>(st->slice) > arr.dims.size())
                return done(db_error{"2202E", "slice dimension (" + std::to_string(st->slice) +
                                                  ") is out of the valid range 0.." + std::to_string(arr.dims.size())},
                            false);
            size_t inner = 1;
            for (size_t k = arr.dims.size() - static_cast<size_t>(st->slice); k < arr.dims.size(); ++k)
                inner *= static_cast<size_t>(arr.dims[k]);
            for (size_t k = 0; inner && k < arr.items.size(); k += inner)
            {
                if (st->slice == 0)
                {
                    if (arr.nulls[k])
                    {
                        l->rows.push_back({std::nullopt});
                        continue;
                    }
                    std::string t;
                    to_text({gi->element, got.typmod}, arr.items[k], t, &m_zone);
                    l->rows.push_back({std::move(t)});
                    continue;
                }
                array_value part;
                part.elem = arr.elem;
                part.dims.assign(arr.dims.end() - st->slice, arr.dims.end());
                part.lbounds.assign(arr.lbounds.end() - st->slice, arr.lbounds.end());
                part.items.assign(arr.items.begin() + static_cast<std::ptrdiff_t>(k),
                                  arr.items.begin() + static_cast<std::ptrdiff_t>(k + inner));
                part.nulls.assign(arr.nulls.begin() + static_cast<std::ptrdiff_t>(k),
                                  arr.nulls.begin() + static_cast<std::ptrdiff_t>(k + inner));
                arena pa;
                datum pd{};
                pd.s = array_write(part, pa);
                std::string t;
                to_text(got, pd, t, &m_zone);
                l->rows.push_back({std::move(t)});
            }
            l->slots = {l->slot};
            // An element of another type than the variable's is cast as an assignment casts it.
            const type_oid elem_want = st->slice > 0 ? var.oid : (vi ? vi->array : 0);
            if (l->rows.empty() || elem_want == got.oid || !elem_want)
                return pl_turn(r, l, done);
            std::string lit = "'";
            for (const char c : *v[0])
                lit += c == '\'' ? std::string("''") : std::string(1, c);
            lit += "'";
            l->rows.clear();
            const std::string want = st->slice > 0 ? format_type(*cat, var.oid, var.typmod, path)
                                                   : format_type(*cat, var.oid, var.typmod, path) + "[]";
            pl_query(r, "SELECT CAST(CAST(" + lit + " AS " + format_type(*cat, got.oid, got.typmod, path) + ") AS " +
                            want + ")",
                     false, [this, alive, r, l, done](db_error e, std::string, uint64_t,
                                                      std::vector<std::optional<std::string>> cv) {
                         if (alive.expired())
                             return;
                         if (!e.sqlstate.empty())
                             return done(e, false);
                         const type_ref ct = r->cols.empty() ? type_ref{types::text, -1}
                                                             : type_ref{r->cols[0].type_oid, r->cols[0].type_mod};
                         const type_info* ci = type_of(ct.oid);
                         arena a;
                         datum d{};
                         db_error fe;
                         if (cv.empty() || !cv[0] || !ci || !pl_from_text(ct, *cv[0], a, d, fe))
                             return done(fe.sqlstate.empty() ? db_error{"XX000", "FOREACH's array did not cast"} : fe,
                                         false);
                         array_value arr;
                         array_read(d.s, a, arr);
                         size_t inner = 1;
                         for (size_t k = arr.dims.size() - static_cast<size_t>(l->st->slice); k < arr.dims.size(); ++k)
                             inner *= static_cast<size_t>(arr.dims[k]);
                         for (size_t k = 0; inner && k < arr.items.size(); k += inner)
                         {
                             if (l->st->slice == 0)
                             {
                                 std::string t;
                                 if (!arr.nulls[k])
                                     to_text({ci->element, -1}, arr.items[k], t, &m_zone);
                                 l->rows.push_back({arr.nulls[k] ? std::nullopt : std::optional<std::string>(t)});
                                 continue;
                             }
                             array_value part;
                             part.elem = arr.elem;
                             part.dims.assign(arr.dims.end() - l->st->slice, arr.dims.end());
                             part.lbounds.assign(arr.lbounds.end() - l->st->slice, arr.lbounds.end());
                             part.items.assign(arr.items.begin() + static_cast<std::ptrdiff_t>(k),
                                               arr.items.begin() + static_cast<std::ptrdiff_t>(k + inner));
                             part.nulls.assign(arr.nulls.begin() + static_cast<std::ptrdiff_t>(k),
                                               arr.nulls.begin() + static_cast<std::ptrdiff_t>(k + inner));
                             arena pa;
                             datum pd{};
                             pd.s = array_write(part, pa);
                             std::string t;
                             to_text(ct, pd, t, &m_zone);
                             l->rows.push_back({std::move(t)});
                         }
                         pl_turn(r, l, done);
                     });
        });
    }
    // A loop over rows: a RECORD variable shaped as the rows come, other targets given them cast to their types.
    const pl_frame::record* rec = st->targets.size() == 1 ? r->frame->record_of(st->targets[0]) : nullptr;
    const bool raw = rec && !rec->row_type;
    std::vector<std::string> casts;
    if (!raw)
    {
        const pl_frame::record* any = nullptr;
        bind_error be;
        if (!pl_targets(*r->frame, st->targets, l->slots, any, be))
            return done(db_error{"42601", "loop variable of loop over rows must be a record variable or list of "
                                          "scalar variables"}, false);
        for (const size_t at : l->slots)
            casts.push_back(type_name(r->frame->slots[at].type));
    }
    auto rows_in = [this, alive, r, l, raw, done](db_error e, std::shared_ptr<pl_run> from) {
        if (alive.expired())
            return;
        if (!e.sqlstate.empty())
            return done(e, false);
        l->rows = std::move(from->rows);
        if (raw)
        {
            // The record's shape now, its fields the slots each row sets.
            std::vector<std::string> names;
            std::vector<type_ref> ts;
            for (const pg::column& c : from->cols)
            {
                names.push_back(c.name);
                ts.push_back({c.type_oid, c.type_mod});
            }
            bool changed = false;
            pl_shape(*r->frame, l->st->targets[0], names, ts, changed);
            if (changed)
            {
                r->values.resize(r->frame->slots.size());
                ++r->shape;
            }
            const pl_frame::record* x = r->frame->record_of(l->st->targets[0]);
            for (size_t i = 0; i < x->count; ++i)
                l->slots.push_back(x->first + i);
        }
        pl_turn(r, l, done);
    };
    if (st->k == K::for_execute)
        return pl_dynamic(r, st, true, [this, r, l, raw, casts, rows_in](db_error e, std::shared_ptr<pl_run> x) {
            if (!e.sqlstate.empty())
                return rows_in(e, x);
            pl_query(x, raw ? x->text : pl_cast_columns(x->text, casts), false,
                     [x, rows_in](db_error e, std::string, uint64_t, auto) { rows_in(std::move(e), x); }, nullptr, true);
        });
    pl_query(r, raw ? st->text : pl_cast_columns(st->text, casts), false,
             [r, rows_in](db_error e, std::string, uint64_t, auto) { rows_in(std::move(e), r); }, nullptr, true);
}

bool db_session::pl_late(pl_run& r)
{
    if (r.timeout_us < 0)
    {
        uint64_t ms = 0;
        r.timeout_us = duration_ms(guc("statement_timeout"), ms) ? static_cast<int64_t>(ms * 1000) : 0;
    }
    if (!m_cancel && r.timeout_us && mono_us() - r.started_us >= static_cast<uint64_t>(r.timeout_us))
        cancel(true);
    return m_cancel;
}

void db_session::pl_end(pl_run& r, pl_loop_state& l, db_error e, bool returned)
{
    using K = pl_stmt::kind;
    const pl_stmt* st = l.st;
    if (st->k == K::for_int)
    {
        r.frame->slots[l.slot].record = pl_frame::hidden;
        ++r.shape;
    }
    if (e.sqlstate.empty() && (st->k == K::for_int || st->k == K::for_query || st->k == K::for_execute))
        r.values[static_cast<size_t>(r.frame->find("", "found"))] = l.any ? "t" : "f";
    auto done = std::move(l.done);
    done(std::move(e), returned);
}

void db_session::pl_body(std::shared_ptr<pl_run> r, std::shared_ptr<pl_loop_state> l)
{
    using K = pl_stmt::kind;
    std::weak_ptr<bool> alive = m_alive;
    const std::vector<pl_stmt>* body = &l->st->body;
    // A body that ends inside this call counts as a step on the stack for the turn after it.
    ++r->nest;
    pl_steps(r, body, 0, [this, alive, r, l](db_error e, bool returned) {
        if (alive.expired())
            return;
        if (!e.sqlstate.empty())
            return pl_end(*r, *l, std::move(e), false);
        if (returned)
        {
            // This loop's EXIT or CONTINUE, or one that passes it to a loop or block outside, or a RETURN.
            if (!r->jump || (!r->jump_label.empty() && r->jump_label != l->st->label))
                return pl_end(*r, *l, {}, true);
            const bool exit = r->jump == 1;
            r->jump = 0;
            r->jump_label.clear();
            if (exit)
                return pl_end(*r, *l, {}, false);
        }
        // A body of statements sees a cancel as its first one starts; an empty one here, naming the loop.
        if (l->st->body.empty() && pl_late(*r))
            return pl_end(*r, *l, cancelled(), false);
        if (l->st->k == K::for_int)
        {
            if (l->st->strict ? l->i - l->step < INT32_MIN : l->i + l->step > INT32_MAX)
                return pl_end(*r, *l, {}, false);
            l->i += l->st->strict ? -l->step : l->step;
        }
        if (r->sync())
            return pl_turn(r, l, {});
        m_engine.later([this, alive, r, l] {
            if (!alive.expired())
                pl_turn(r, l, {});
        });
    });
    --r->nest;
}

void db_session::pl_turn(std::shared_ptr<pl_run> r, std::shared_ptr<pl_loop_state> l,
                         std::function<void(db_error, bool)> done)
{
    using K = pl_stmt::kind;
    const bool first = static_cast<bool>(done);
    if (first)
        l->done = std::move(done);
    const pl_stmt* st = l->st;
    switch (st->k)
    {
    case K::loop:
    case K::while_:
    case K::for_int:
        // A later turn, once the first planned the body's expressions.
        if (!first && (l->fast || (l->tries < 16 && pl_fast_start(*r, *l))))
            return pl_fast_run(r, l);
        break;
    default:
        break;
    }
    switch (st->k)
    {
    case K::loop:
        return pl_body(r, l);
    case K::while_:
    {
        bool truth = false;
        if (db_error e; pl_test(*r, &st->text, truth, e))
        {
            if (!e.sqlstate.empty() || !truth)
                return pl_end(*r, *l, std::move(e), false);
            return pl_body(r, l);
        }
        std::weak_ptr<bool> alive = m_alive;
        const pl_shown shown{"PL/pgSQL expression", st->text, 0, 8};
        return pl_query(r, "SELECT (" + st->text + ")::boolean", false,
                        [this, alive, r, l](db_error e, std::string, uint64_t, std::vector<std::optional<std::string>> v) {
                            if (alive.expired())
                                return;
                            if (!e.sqlstate.empty())
                                return pl_end(*r, *l, std::move(e), false);
                            if (v.empty() || !v[0] || *v[0] != "t")
                                return pl_end(*r, *l, {}, false);
                            pl_body(r, l);
                        }, &shown, false, &st->text);
    }
    case K::for_int:
        if (st->strict ? l->i < l->upper : l->i > l->upper)
            return pl_end(*r, *l, {}, false);
        r->values[l->slot] = std::to_string(l->i);
        l->any = true;
        return pl_body(r, l);
    default:
    {
        if (l->k == l->rows.size())
            return pl_end(*r, *l, {}, false);
        const auto& row = l->rows[l->k++];
        db_error e;
        for (size_t i = 0; i < l->slots.size() && e.sqlstate.empty(); ++i)
            pl_set(r, l->slots[i], i < row.size() ? row[i] : std::nullopt, e);
        if (!e.sqlstate.empty())
            return pl_end(*r, *l, std::move(e), false);
        l->any = true;
        return pl_body(r, l);
    }
    }
}

bool db_session::pl_fast_ops(pl_run& r, const pl_loop_state& l, const std::vector<pl_stmt>& steps, pl_fast& f)
{
    using K = pl_stmt::kind;
    using O = pl_fast::op::kind;
    for (const pl_stmt& st : steps)
        switch (st.k)
        {
        case K::assign:
        {
            const prepared* p = pl_simple_at(r, &st.text);
            const int at = p && !st.targets.empty() ? pl_target(*r.frame, st.targets[0]) : -1;
            if (at < 0 || static_cast<size_t>(at) >= r.values.size())
                return false;
            const size_t slot = static_cast<size_t>(at);
            const pl_var* var = slot >= r.vars_first && slot - r.vars_first < r.block->vars.size()
                                    ? &r.block->vars[slot - r.vars_first]
                                    : nullptr;
            if (var && var->constant)
                return false;
            f.ops.push_back({O::assign, p->simple, static_cast<uint32_t>(slot), var && var->not_null, &st});
            break;
        }
        case K::if_:
        {
            std::vector<size_t> ends;
            for (const auto& [cond, body] : st.branches)
            {
                const prepared* p = pl_simple_at(r, &cond);
                if (!p)
                    return false;
                const size_t test = f.ops.size();
                f.ops.push_back({O::test, p->simple, 0, false, &st});
                if (!pl_fast_ops(r, l, body, f))
                    return false;
                ends.push_back(f.ops.size());
                f.ops.push_back({O::jump, nullptr, 0, false, &st});
                f.ops[test].to = static_cast<uint32_t>(f.ops.size());
            }
            if (!pl_fast_ops(r, l, st.otherwise, f))
                return false;
            for (const size_t e : ends)
                f.ops[e].to = static_cast<uint32_t>(f.ops.size());
            break;
        }
        case K::exit_:
        case K::continue_:
        {
            if (!st.label.empty() && st.label != l.st->label)
                return false;
            const prepared* p = st.text.empty() ? nullptr : pl_simple_at(r, &st.text);
            if (!st.text.empty() && !p)
                return false;
            f.ops.push_back({st.k == K::exit_ ? O::exit_ : O::continue_, p ? p->simple : nullptr, 0, false, &st});
            break;
        }
        default:
            return false;
        }
    return true;
}

bool db_session::pl_fast_start(pl_run& r, pl_loop_state& l)
{
    ++l.tries;
    auto f = std::make_unique<pl_fast>();
    if (l.st->k == pl_stmt::kind::while_)
    {
        const prepared* p = pl_simple_at(r, &l.st->text);
        if (!p)
            return false;
        f->cond = p->simple;
    }
    if (!pl_fast_ops(r, l, l.st->body, *f))
        return false;
    // The slots the programs read and the assignments set, made their types once.
    std::vector<uint8_t> use(r.values.size(), 0);
    const auto reads = [&](const program* p) {
        if (p)
            for (const instruction& in : p->code)
                if (in.op == opcode::param && in.b < use.size())
                    use[in.b] |= 1;
    };
    reads(f->cond);
    for (const pl_fast::op& o : f->ops)
    {
        reads(o.prog);
        if (o.k == pl_fast::op::kind::assign)
            use[o.to] |= 2;
    }
    if (l.st->k == pl_stmt::kind::for_int)
        use[l.slot] |= 2;
    const auto scalar = [&](const program* p) -> const scalar_program* {
        auto sp = p ? scalar_program::make(*p) : nullptr;
        if (!sp)
            return nullptr;
        f->scalars.push_back(std::move(sp));
        return f->scalars.back().get();
    };
    f->cond_sp = scalar(f->cond);
    for (pl_fast::op& o : f->ops)
        o.sp = scalar(o.prog);
    f->slots.assign(r.values.size(), {datum{}, true});
    db_error e;
    for (size_t i = 0; i < use.size(); ++i)
    {
        if (!use[i])
            continue;
        f->used.push_back(static_cast<uint32_t>(i));
        if (use[i] & 2)
            f->written.push_back(static_cast<uint32_t>(i));
        if (r.values[i])
        {
            if (!pl_from_text(r.frame->slots[i].type, *r.values[i], f->a[0], f->slots[i].first, e))
                return false;
            f->slots[i].second = false;
        }
    }
    if (l.st->k == pl_stmt::kind::for_int || l.st->k == pl_stmt::kind::while_)
    {
        std::vector<pl_ints::stmt> body;
        body.reserve(f->ops.size());
        for (const pl_fast::op& o : f->ops)
            body.push_back({static_cast<pl_ints::stmt::kind>(o.k), o.prog, o.to, o.not_null});
        std::vector<uint8_t> widths(r.values.size(), 0);
        for (size_t i = 0; i < widths.size(); ++i)
        {
            const type_oid t = r.frame->slots[i].type.oid;
            widths[i] = t == types::int2 ? 2 : t == types::int4 ? 4 : t == types::int8 ? 8 : 0;
        }
        f->ints = pl_ints::make(body, f->cond, widths,
                                l.st->k == pl_stmt::kind::for_int ? static_cast<int64_t>(l.slot) : -1, opcode::param,
                                false);
        if (f->ints)
            for (const uint32_t s : f->ints->slots())
                f->ints->load(s, f->slots[s].first, f->slots[s].second);
    }
    l.fast = std::move(f);
    return true;
}

void db_session::pl_fast_run(std::shared_ptr<pl_run> r, std::shared_ptr<pl_loop_state> l)
{
    using K = pl_stmt::kind;
    using O = pl_fast::op::kind;
    pl_fast& f = *l->fast;
    const pl_stmt& st = *l->st;
    static const std::function<uint64_t()> clock = [] { return mono_us(); };
    eval_context cx{&f.a[f.cur], &m_zone, m_xact_start, m_id};
    cx.statement_ts = pg_now_us();
    cx.mysql = m_mysql;
    cx.host = this;
    if (r->timeout_us > 0)
    {
        cx.deadline_us = r->started_us + static_cast<uint64_t>(r->timeout_us);
        cx.now_us = &clock;
    }
    const uint64_t from = mono_us();
    db_error e;
    const pl_stmt* failed_at = nullptr;
    datum v{};
    bool null = true;
    const auto run = [&](const program& p, const scalar_program* sp) {
        return sp ? sp->run(f.slots, nullptr, nullptr, cx, v, null, e) : f.ev.eval(p, f.slots, cx, v, null, e);
    };
    // The loop's end: the values set written back as the frame's text.
    const auto end = [&]() {
        for (const uint32_t s : f.written)
        {
            if (f.slots[s].second)
                r->values[s].reset();
            else
                to_text(r->frame->slots[s].type, f.slots[s].first, r->values[s].emplace(), &m_zone);
        }
        if (failed_at)
            pl_place(*r, *failed_at, e);
        auto hold = std::move(l->fast);
        pl_end(*r, *l, std::move(e), false);
    };
    if (f.ints)
    {
        // The registers' values into the slots, which `end` writes back as text.
        const auto ints_end = [&]() {
            for (const uint32_t s : f.ints->slots())
                if (f.ints->writes(s))
                    f.ints->store(s, f.slots[s].first, f.slots[s].second);
            end();
        };
        for (;;)
        {
            uint32_t ran = 0;
            int32_t at = -1;
            const pl_ints::stop s = f.ints->run(256, l->i, l->upper, l->step, st.strict, ran, e, at);
            if (ran && st.k == K::for_int)
                l->any = true;
            if (s == pl_ints::stop::error)
            {
                failed_at = at >= 0 ? f.ops[static_cast<size_t>(at)].st : nullptr;
                return ints_end();
            }
            if (s == pl_ints::stop::not_null)
            {
                const pl_fast::op& o = f.ops[static_cast<size_t>(at)];
                e = db_error{"22004", "null value cannot be assigned to variable \"" +
                                      r->block->vars[o.to - r->vars_first].name + "\" declared NOT NULL"};
                failed_at = o.st;
                return ints_end();
            }
            if (s != pl_ints::stop::turns)
                return ints_end();
            if (pl_late(*r))
            {
                e = cancelled();
                if (!st.body.empty())
                    failed_at = &st.body[0];
                return ints_end();
            }
            if (mono_us() - from > 1000)
            {
                std::weak_ptr<bool> alive = m_alive;
                m_engine.later([this, alive, r, l] {
                    if (!alive.expired())
                        pl_turn(r, l, {});
                });
                return;
            }
        }
    }
    for (uint32_t turns = 1;; ++turns)
    {
        if (st.k == K::while_)
        {
            if (!run(*f.cond, f.cond_sp))
                return end();
            if (null || !v.b)
                return end();
        }
        else if (st.k == K::for_int)
        {
            if (st.strict ? l->i < l->upper : l->i > l->upper)
                return end();
            f.slots[l->slot].first.i32 = static_cast<int32_t>(l->i);
            f.slots[l->slot].second = false;
            l->any = true;
        }
        bool exit = false;
        for (size_t pc = 0; pc < f.ops.size();)
        {
            const pl_fast::op& o = f.ops[pc];
            if (o.k == O::jump)
            {
                pc = o.to;
                continue;
            }
            if (o.prog && !run(*o.prog, o.sp))
            {
                failed_at = o.st;
                return end();
            }
            switch (o.k)
            {
            case O::assign:
                if (null && o.not_null)
                {
                    e = db_error{"22004", "null value cannot be assigned to variable \"" +
                                          r->block->vars[o.to - r->vars_first].name + "\" declared NOT NULL"};
                    failed_at = o.st;
                    return end();
                }
                f.slots[o.to] = {v, null};
                ++pc;
                break;
            case O::test:
                pc = !null && v.b ? pc + 1 : o.to;
                break;
            default:
                if (o.prog && (null || !v.b))
                {
                    ++pc;
                    break;
                }
                exit = o.k == O::exit_;
                pc = f.ops.size();
                break;
            }
        }
        if (exit)
            return end();
        if (st.k == K::for_int)
        {
            if (st.strict ? l->i - l->step < INT32_MIN : l->i + l->step > INT32_MAX)
                return end();
            l->i += st.strict ? -l->step : l->step;
        }
        // The values' bytes into the other arena once they pile up.
        if (f.a[f.cur].bytes() > (256u << 10))
        {
            arena& to = f.a[f.cur ^ 1];
            to.clear();
            for (const uint32_t s : f.used)
                if (!f.slots[s].second)
                {
                    const datum d = f.slots[s].first;
                    exec::copy_value(r->frame->slots[s].type, d, to, f.slots[s].first);
                }
            f.a[f.cur].clear();
            f.cur ^= 1;
            cx.out = &f.a[f.cur];
        }
        // A cancel or the timeout every 256 turns; the worker's other sessions after a millisecond.
        if (!(turns & 255))
        {
            if (pl_late(*r))
            {
                e = cancelled();
                if (!st.body.empty())
                    failed_at = &st.body[0];
                return end();
            }
            if (mono_us() - from > 1000)
            {
                std::weak_ptr<bool> alive = m_alive;
                m_engine.later([this, alive, r, l] {
                    if (!alive.expired())
                        pl_turn(r, l, {});
                });
                return;
            }
        }
    }
}

void db_session::pl_dynamic(std::shared_ptr<pl_run> r, const pl_stmt* st, bool,
                            std::function<void(db_error, std::shared_ptr<pl_run>)> then)
{
    // The command string and the USING values in one row; the values are the statement's $1 ... in a frame of
    // their own, where no variable of the body is seen.
    std::string sql = "SELECT CAST((" + st->text + ") AS text)";
    for (const std::string& a : st->args)
        sql += ", (" + a + ")";
    std::weak_ptr<bool> alive = m_alive;
    pl_query(r, sql, false, [alive, r, then](db_error e, std::string, uint64_t, std::vector<std::optional<std::string>> v) {
        if (alive.expired())
            return;
        if (!e.sqlstate.empty())
            return then(e, nullptr);
        if (v.empty() || !v[0])
            return then(db_error{"22004", "query string argument of EXECUTE is null"}, nullptr);
        auto x = std::make_shared<pl_run>();
        x->block = r->block;
        x->label = r->label;
        x->frame = std::make_shared<pl_frame>();
        x->text = *v[0];
        for (size_t i = 1; i < v.size() && i < r->cols.size(); ++i)
        {
            const type_oid t = r->cols[i].type_oid == types::unknown ? types::text : r->cols[i].type_oid;
            x->frame->slots.push_back({std::string(pl_frame::hidden), "", {t, r->cols[i].type_mod}});
            x->values.push_back(v[i]);
        }
        x->vars_first = x->frame->slots.size();
        then({}, x);
    }, nullptr, true);
}

void db_session::pl_execute(std::shared_ptr<pl_run> r, const pl_stmt* st, std::function<void(db_error, bool)> done)
{
    std::weak_ptr<bool> alive = m_alive;
    pl_dynamic(r, st, false, [this, alive, r, st, done](db_error e, std::shared_ptr<pl_run> x) {
        if (alive.expired())
            return;
        if (!e.sqlstate.empty())
            return done(e, false);
        std::vector<ast::statement_ptr> stmts;
        pg::sql_error perr;
        if (!parse_one(x->text, stmts, perr))
            return done(db_error{perr.sqlstate.empty() ? "42601" : perr.sqlstate, perr.message}, false);
        for (const auto& s : stmts)
            if (s->kind == ast::stmt_kind::transaction)
                return done(db_error{"0A000", "EXECUTE of transaction commands is not implemented"}, false);
        if (st->targets.empty())
        {
            // Each statement of the string in turn, their rows let go.
            auto texts = std::make_shared<std::vector<std::string>>();
            for (const auto& s : stmts)
                texts->push_back(stmts.size() == 1 ? x->text : x->text.substr(s->loc, s->len));
            auto next = std::make_shared<std::function<void(size_t)>>();
            *next = [this, alive, x, texts, next, done](size_t i) {
                if (i == texts->size())
                {
                    auto d = done;
                    *next = nullptr;
                    return d({}, false);
                }
                pl_query(x, (*texts)[i], false, [this, alive, next, i, done](db_error e, std::string, uint64_t, auto) {
                    if (alive.expired())
                        return;
                    if (!e.sqlstate.empty())
                    {
                        *next = nullptr;
                        return done(e, false);
                    }
                    m_engine.later([alive, next, i] {
                        if (!alive.expired() && *next)
                            (*next)(i + 1);
                    });
                });
            };
            return (*next)(0);
        }
        if (stmts.size() != 1)
            return done(db_error{"42601", "cannot insert multiple commands into a prepared statement"}, false);
        const ast::stmt_kind k = stmts[0]->kind;
        if (k != ast::stmt_kind::select && k != ast::stmt_kind::insert && k != ast::stmt_kind::update &&
            k != ast::stmt_kind::delete_)
            return done(db_error{"42601", "INTO used with a command that cannot return data"}, false);
        // INTO: a RECORD variable shaped as the row, other targets given its columns cast to their types.
        const pl_frame::record* rec = st->targets.size() == 1 ? r->frame->record_of(st->targets[0]) : nullptr;
        const bool raw = rec && !rec->row_type;
        std::vector<size_t> slots;
        std::vector<std::string> casts;
        if (!raw)
        {
            const pl_frame::record* any = nullptr;
            bind_error be;
            if (!pl_targets(*r->frame, st->targets, slots, any, be))
                return done(db_error{be.sqlstate, be.message}, false);
            auto cat = catalog_for_statement();
            const auto path = binding(*cat).search_path;
            for (const size_t at : slots)
                casts.push_back(format_type(*cat, r->frame->slots[at].type.oid, r->frame->slots[at].type.typmod, path));
        }
        const bool strict = st->strict;
        pl_query(x, raw ? x->text : pl_cast_columns(x->text, casts), false,
                 [this, r, x, raw, slots, strict, name = st->targets[0], done](db_error e, std::string, uint64_t rows,
                                                                              std::vector<std::optional<std::string>> first) {
                     if (!e.sqlstate.empty())
                         return done(e, false);
                     if (strict && rows != 1)
                     {
                         db_error s = rows ? db_error{"P0003", "query returned more than one row"}
                                           : db_error{"P0002", "query returned no rows"};
                         if (rows)
                             s.hint = "Make sure the query returns a single row, or use LIMIT 1.";
                         return done(s, false);
                     }
                     if (raw)
                     {
                         r->cols = std::move(x->cols);
                         pl_put_row(*r, name, first, rows == 0);
                         return done({}, false);
                     }
                     db_error se;
                     for (size_t i = 0; i < slots.size() && se.sqlstate.empty(); ++i)
                         pl_set(r, slots[i], i < first.size() && rows ? first[i] : std::nullopt, se);
                     done(se, false);
                 });
    });
}

void db_session::pl_raise(std::shared_ptr<pl_run> r, const pl_stmt* st, std::function<void(db_error, bool)> done)
{
    if (st->k == pl_stmt::kind::assert_)
    {
        // ASSERT: the message read only when the condition does not hold.
        std::string sql = "SELECT (" + st->text + ")::boolean";
        if (!st->args.empty())
            sql += ", CASE WHEN (" + st->text + ") THEN NULL ELSE (" + st->args[0] + ")::text END";
        return pl_query(r, sql, false, [done](db_error e, std::string, uint64_t, std::vector<std::optional<std::string>> v) {
            if (!e.sqlstate.empty())
                return done(e, false);
            if (!v.empty() && v[0] && *v[0] == "t")
                return done({}, false);
            done(db_error{"P0004", v.size() > 1 && v[1] ? *v[1] : std::string("assertion failed")}, false);
        });
    }
    if (st->level == "log" || st->level == "debug")
        return done({}, false);
    // The format's arguments as their types' output functions write them (a boolean t, a regclass[] its names), and
    // USING's options as text, each a column of one row.
    std::string sql;
    for (const std::string& a : st->args)
        sql += (sql.empty() ? "SELECT (" : ", (") + a + ")";
    for (const auto& [name, value] : st->options)
        sql += (sql.empty() ? "SELECT (" : ", (") + value + ")::text";
    auto raise = [this, st](std::vector<std::optional<std::string>> v) -> db_error {
        const bool exception = st->level.empty() || st->level == "exception";
        db_error out;
        std::string state;
        if (!st->condition.empty() && !raise_state(st->condition, state, out))
            return out;
        std::optional<std::string> message;
        if (st->format)
            message = pl_format(*st->format, std::vector<std::optional<std::string>>(
                                                 v.begin(), v.begin() + static_cast<std::ptrdiff_t>(std::min(v.size(), st->args.size()))));
        std::string detail, hint;
        for (size_t i = 0; i < st->options.size(); ++i)
        {
            const std::optional<std::string>& x = st->args.size() + i < v.size() ? v[st->args.size() + i] : std::nullopt;
            const std::string& name = st->options[i].first;
            if (!x)
                return db_error{"22004", "RAISE statement option cannot be null"};
            if (name == "errcode")
            {
                if (!raise_state(*x, state, out))
                    return out;
            }
            else if (name == "message")
            {
                if (message)
                    return db_error{"42601", "RAISE option already specified: MESSAGE"};
                message = *x;
            }
            else if (name == "detail")
                detail = *x;
            else if (name == "hint")
                hint = *x;
        }
        if (!message)
            message = !st->condition.empty() ? st->condition : state.empty() ? std::string() : state;
        if (exception)
        {
            out = db_error{state.empty() ? "P0001" : state, *message, detail};
            out.hint = hint;
            return out;
        }
        // RAISE INFO reaches the client whatever client_min_messages says, LOG and DEBUG never at its levels here.
        const pg::sql_error n{state.empty() ? (st->level == "warning" ? "01000" : "00000") : state, *message, detail,
                              hint, 0, {}, st->level == "warning"};
        if (st->level == "info" && m_out)
            m_out->notice(n);
        else if (st->level != "log" && !st->level.starts_with("debug"))
            say(n);
        return {};
    };
    if (sql.empty())
        return done(raise({}), false);
    pl_query(r, sql, false, [raise, done](db_error e, std::string, uint64_t, std::vector<std::optional<std::string>> v) {
        if (!e.sqlstate.empty())
            return done(e, false);
        done(raise(std::move(v)), false);
    });
}

// ── triggers ────────────────────────────────────────────────────────────────

void db_session::fire_triggers(std::shared_ptr<std::vector<trigger_event>> evs, size_t i, std::function<void(db_error)> done)
{
    if (i == evs->size())
        return done({});
    std::weak_ptr<bool> alive = m_alive;
    fire_trigger((*evs)[i], [this, alive, evs, i, done](db_error e) {
        m_engine.later([this, alive, evs, i, done, e] {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
                return done(e);
            if (m_cancel)
                return done(cancelled());
            fire_triggers(evs, i + 1, done);
        });
    });
}

void db_session::fire_trigger(const trigger_event& ev, std::function<void(db_error)> done)
{
    // Postgres' recursion ends at max_stack_depth; here at a count of nested calls, with its error.
    static constexpr uint32_t depth_max = 256;
    if (m_trigger_depth >= depth_max)
    {
        db_error e{"54001", "stack depth limit exceeded"};
        e.hint = "Increase the configuration parameter \"max_stack_depth\" (currently 2048kB), after ensuring the "
                 "platform's stack depth limit is adequate.";
        return done(e);
    }
    auto cat = catalog_for_statement();
    const function_desc* f = cat->function(ev.function);
    const relation_desc* rel = cat->relation(ev.relation);
    // A trigger dropped by the statement that fired it fires no more.
    if (!f || !rel)
        return done({});
    if (f->lua())
    {
        // Its rows from their text, by the table's columns; what it returns an AFTER trigger does not read.
        arena a;
        eval_context cx{&a, &m_zone, m_xact_start, m_id};
        cx.statement_ts = pg_now_us();
        cx.host = this;
        const std::function<uint64_t()> clock = mono_us;
        if (uint64_t timeout = 0; duration_ms(guc("statement_timeout"), timeout) && timeout)
        {
            cx.deadline_us = mono_us() + timeout * 1000;
            cx.now_us = &clock;
        }
        std::vector<std::string> columns;
        std::vector<type_ref> types;
        for (const column_desc& c : rel->columns)
            columns.push_back(c.name), types.push_back(c.type);
        trigger_args ta;
        const schema_desc* sc = cat->schema(rel->schema);
        const std::string op = ev.op == 'I' ? "INSERT" : ev.op == 'U' ? "UPDATE" : ev.op == 'D' ? "DELETE" : "TRUNCATE";
        ta.name = ev.name;
        ta.when = ev.type & trigger_before ? "BEFORE" : "AFTER";
        ta.level = ev.type & trigger_row ? "ROW" : "STATEMENT";
        ta.op = op;
        ta.table = rel->name;
        ta.schema = sc ? std::string_view(sc->name) : std::string_view();
        ta.args = ev.args;
        ta.columns = columns;
        ta.types = types;
        const auto row = [&](const std::vector<std::optional<std::string>>& text, std::vector<datum>& v,
                             std::vector<bool>& n, db_error& e) {
            for (size_t c = 0; c < columns.size(); ++c)
            {
                v.emplace_back();
                n.push_back(c >= text.size() || !text[c]);
                if (!n.back() && !from_text(types[c], *text[c], a, v.back(), e, &m_zone))
                    return false;
            }
            return true;
        };
        db_error e;
        ta.has_new = !ev.new_row.empty();
        ta.has_old = !ev.old_row.empty();
        if ((ta.has_new && !row(ev.new_row, ta.new_values, ta.new_nulls, e)) ||
            (ta.has_old && !row(ev.old_row, ta.old_values, ta.old_nulls, e)))
            return done(e);
        // A run that may ask, as nothing reads what an AFTER or statement-level trigger returns.
        routine_runner* lua = m_engine.options().routines;
        if (!lua)
            return done(db_error{"0A000", "a trigger function in language lua is not supported"});
        auto r = lua_start();
        r->task = lua->start_trigger(*routine_info(*f)->routine, cx, ta, e);
        if (!r->task)
            return done(e);
        ++m_trigger_depth;
        std::weak_ptr<bool> alive = m_alive;
        return lua_drive(r, nullptr, [this, alive, done](db_error e) {
            if (alive.expired())
                return;
            --m_trigger_depth;
            done(std::move(e));
        });
    }
    auto& cached = m_pl_cache[f->id];
    if (!cached.second || cached.first != f->body)
    {
        auto b = std::make_shared<pl_block>();
        db_error err;
        if (!parse_plpgsql(f->body, *b, err))
            return done(err);
        cached = {f->body, std::move(b)};
    }
    auto r = std::make_shared<pl_run>();
    r->block = cached.second;
    r->label = f->name + "()";
    r->frame = std::make_shared<pl_frame>(trigger_frame(*rel, row_type_of(*rel), true, true, true));
    r->vars_first = r->frame->slots.size();
    bind_error be;
    if (!declare_vars(*r->block, binding(*cat), *r->frame, be))
        return done(failed(be));
    pl_loop_slots(r->frame, r->int_slot, *r->block);
    r->values.assign(r->frame->slots.size(), std::nullopt);
    const size_t n = rel->columns.size();
    for (size_t c = 0; c < n; ++c)
    {
        if (c < ev.new_row.size())
            r->values[c] = ev.new_row[c];
        if (c < ev.old_row.size())
            r->values[n + c] = ev.old_row[c];
    }
    const size_t g = 2 * n;
    const schema_desc* sc = cat->schema(rel->schema);
    r->values[g + tg_op] = ev.op == 'I' ? "INSERT" : ev.op == 'U' ? "UPDATE" : ev.op == 'D' ? "DELETE" : "TRUNCATE";
    r->values[g + tg_name] = ev.name;
    r->values[g + tg_when] = ev.type & trigger_before ? "BEFORE" : "AFTER";
    r->values[g + tg_level] = ev.type & trigger_row ? "ROW" : "STATEMENT";
    r->values[g + tg_table_name] = rel->name;
    r->values[g + tg_table_schema] = sc ? sc->name : std::string();
    r->values[g + tg_relid] = std::to_string(rel->id);
    r->values[g + tg_relname] = rel->name;
    r->values[g + tg_nargs] = std::to_string(ev.args.size());
    r->values[g + tg_argv] = trigger_argv(ev.args);
    r->values[g + tg_found] = "f";
    ++m_trigger_depth;
    std::weak_ptr<bool> alive = m_alive;
    auto end = [this, alive, done](db_error e, bool) {
        if (alive.expired())
            return;
        --m_trigger_depth;
        done(std::move(e));
    };
    pl_init(r, 0, [this, alive, r, end](db_error e) {
        if (alive.expired())
            return;
        if (!e.sqlstate.empty())
            return end(e, false);
        pl_steps(r, &r->block->body, 0, [this, alive, r, end](db_error e, bool returned) {
            // Never inside a step's own call: the body's end on a turn of its own then.
            if (!r->nest)
                return end(e, returned);
            m_engine.later([alive, end, e = std::move(e), returned] {
                if (!alive.expired())
                    end(e, returned);
            });
        });
    });
}

void db_session::run_declare(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& s = static_cast<const ast::declare_cursor_statement&>(st);
    if (!s.hold && !m_explicit)
        return done(db_error{"25P01", "DECLARE CURSOR can only be used in transaction blocks"}, {});
    if (m_cursors.count(s.name))
        return done(db_error{"42P03", "cursor \"" + s.name + "\" already exists"}, {});
    if (s.binary)
    {
        db_error e{"0A000", "DECLARE BINARY is not supported"};
        e.hint = "Ask for binary results in the Bind of the FETCH instead.";
        return done(e, {});
    }
    // The query planned as Parse plans one; from a portal, with its parameters' types and the Bind's values.
    std::shared_ptr<portal_state> from = std::move(m_stmt_portal);
    auto p = std::make_shared<prepared>();
    p->sql = declare_query_text(m_query_text, st);
    if (from)
        p->client_types.assign(from->st->shape.param_types.begin(), from->st->shape.param_types.end());
    pg::sql_error perr;
    if (!parse_one(p->sql, p->ast, perr) || p->ast.size() != 1)
        return done(db_error{perr.sqlstate.empty() ? "42601" : perr.sqlstate, perr.message}, {});
    p->runs_plan = true;
    if (!plan_prepared(*p, perr))
    {
        db_error e{perr.sqlstate, perr.message, perr.detail};
        e.hint = perr.hint;
        return done(e, {});
    }
    auto sink = std::make_shared<cursor_sink>();
    sink->room = cursor_bytes_max - std::min(cursor_bytes_max, m_cursor_bytes);
    sink->stop = [this] { cancel(); };
    cursor c;
    c.statement = m_query_text;   // the query string as sent, as pg_cursors shows it
    c.hold = s.hold;
    c.scroll = !s.no_scroll;
    c.created = pg_now_us();
    const std::string name = s.name;
    std::weak_ptr<bool> alive = m_alive;
    auto params = from ? from->params : std::vector<std::pair<datum, bool>>{};
    run_query(p, std::move(params), *sink, true, 0,
              [this, alive, p, sink, name, from, c = std::move(c), done = std::move(done)](db_error e, std::string) mutable {
                  if (alive.expired())
                      return;
                  if (sink->over)
                  {
                      db_error big{"54000", "a cursor's rows passed the " + std::to_string(cursor_bytes_max >> 20) +
                                                " MB a session's cursors may hold"};
                      big.hint = "The sql runtime keeps a cursor's rows in memory; narrow the query.";
                      return done(big, {});
                  }
                  if (!e.sqlstate.empty())
                      return done(e, {});
                  c.cols = std::move(p->shape.columns);
                  if (!sink->cols.empty())
                      c.cols = std::move(sink->cols);
                  c.cells = std::move(sink->cells);
                  c.nulls = std::move(sink->nulls);
                  c.rows = sink->rows;
                  c.bytes = sink->bytes;
                  m_cursor_bytes += c.bytes;
                  m_cursors[name] = std::move(c);
                  done({}, "DECLARE CURSOR");
              });
}

void db_session::run_fetch(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& f = static_cast<const ast::fetch_statement&>(st);
    const auto it = m_cursors.find(f.name);
    if (it == m_cursors.end())
        return done(db_error{"34000", "cursor \"" + f.name + "\" does not exist"}, {});
    cursor& c = it->second;
    using D = ast::fetch_statement::dir;
    const int64_t n = static_cast<int64_t>(c.rows);
    int64_t pos = static_cast<int64_t>(c.pos);
    // The rows in the order they go out, as PortalRunSelect and DoPortalRunFetch walk them.
    std::vector<int64_t> out;
    // NO SCROLL refuses what reads a row again or from the end: backward, LAST, RELATIVE 0 or less, an earlier row.
    const bool backward = f.d == D::backward || (f.d == D::absolute && (f.count < 0 || (f.count > 0 && f.count <= pos))) ||
                          (f.d == D::relative && f.count <= 0);
    if (backward && !c.scroll)
    {
        db_error e{"55000", "cursor can only scan forward"};
        e.hint = "Declare it with SCROLL option to enable backward scan.";
        return done(e, {});
    }
    if (f.d == D::forward || f.d == D::backward)
    {
        const int64_t want = f.all ? INT64_MAX : f.count;
        if (f.d == D::forward)
        {
            for (int64_t k = 0; k < want && pos <= n; ++k)
                if (++pos <= n)
                    out.push_back(pos);
            if (pos > n)
                pos = n + 1;
        }
        else
        {
            for (int64_t k = 0; k < want && pos >= 1; ++k)
                if (--pos >= 1)
                    out.push_back(pos);
            if (pos < 1)
                pos = 0;
        }
    }
    else
    {
        // ABSOLUTE and RELATIVE: one row at most, the position before the first or after the last when out of range.
        int64_t target = f.d == D::absolute ? (f.count >= 0 ? f.count : n + 1 + f.count) : pos + f.count;
        if (f.d == D::relative && f.count == 0)
            target = pos;
        if (target < 1)
            pos = 0;
        else if (target > n)
            pos = n + 1;
        else
        {
            pos = target;
            out.push_back(pos);
        }
    }
    c.pos = static_cast<size_t>(pos);
    if (!f.move)
    {
        m_out->columns(c.cols);
        const size_t w = c.cols.size();
        std::vector<pg::text_value> v(w);
        for (const int64_t r : out)
        {
            const size_t at = static_cast<size_t>(r - 1) * w;
            for (size_t i = 0; i < w; ++i)
                v[i] = {c.nulls[at + i] != 0, c.cells[at + i]};
            m_out->row(v);
        }
    }
    done({}, std::string(f.move ? "MOVE " : "FETCH ") + std::to_string(out.size()));
}

void db_session::run_close(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& s = static_cast<const ast::close_cursor_statement&>(st);
    if (s.name.empty())
    {
        m_cursors.clear();
        m_cursor_bytes = 0;
        return done({}, "CLOSE CURSOR ALL");
    }
    const auto it = m_cursors.find(s.name);
    if (it == m_cursors.end())
        return done(db_error{"34000", "cursor \"" + s.name + "\" does not exist"}, {});
    m_cursor_bytes -= std::min(m_cursor_bytes, it->second.bytes);
    m_cursors.erase(it);
    done({}, "CLOSE CURSOR");
}

void db_session::end_cursors(bool committed)
{
    for (auto it = m_cursors.begin(); it != m_cursors.end();)
        if (!it->second.hold || (!committed && it->second.this_txn))
        {
            m_cursor_bytes -= std::min(m_cursor_bytes, it->second.bytes);
            it = m_cursors.erase(it);
        }
        else
            (it++)->second.this_txn = false;
}


std::shared_ptr<db_session::lua_run> db_session::lua_start()
{
    auto r = std::make_shared<lua_run>(*this);
    r->cx.statement_ts = pg_now_us();
    r->cx.host = this;
    if (uint64_t timeout = 0; duration_ms(guc("statement_timeout"), timeout) && timeout)
    {
        r->cx.deadline_us = mono_us() + timeout * 1000;
        r->cx.now_us = &r->clock;
    }
    return r;
}

void db_session::lua_drive(std::shared_ptr<lua_run> r, std::shared_ptr<routine_answer> answer,
                           std::function<void(db_error)> done)
{
    routine_runner* lua = m_engine.options().routines;
    routine_ask ask;
    db_error e;
    const routine_step st = lua->resume(*r->task, r->cx, answer.get(), ask, e);
    if (st == routine_step::done)
        return done({});
    if (st == routine_step::failed)
        return done(e);
    if (m_cancel)
        return done(cancelled());
    std::weak_ptr<bool> alive = m_alive;
    routine_query(ask, [this, alive, r, done](db_error e, routine_answer a) {
        // The run goes on on a later turn, so it never resumes inside the callback of the statement it asked for.
        m_engine.later([this, alive, r, done, e = std::move(e), a = std::make_shared<routine_answer>(std::move(a))] {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
                return done(e);
            lua_drive(r, a, done);
        });
    });
}

namespace
{

// The rows a statement sql.query asked for gives, all of them as text, up to what a Lua run may hold.
struct routine_rows_sink final : pg::result_sink
{
    routine_answer* out{nullptr};
    size_t bytes{0};
    bool over{false};
    static constexpr size_t most_bytes = size_t{256} << 20;
    void columns(std::span<const pg::column>) override {}
    void row(std::span<const pg::text_value> v) override
    {
        if (over)
            return;
        std::vector<std::optional<std::string>> r;
        r.reserve(v.size());
        for (const pg::text_value& x : v)
        {
            bytes += x.text.size() + 16;
            r.push_back(x.null ? std::nullopt : std::optional<std::string>(std::string(x.text)));
        }
        over = bytes > most_bytes;
        out->rows.push_back(std::move(r));
    }
    void complete(std::string_view) override {}
    void suspended() override {}
    void empty() override {}
    void notice(const pg::sql_error&) override {}
    void error(const pg::sql_error&) override {}
    void copy_in(uint16_t, bool) override {}
    void copy_out(uint16_t, bool) override {}
    void copy_data(std::string_view) override {}
    void finished() override {}
};

}   // namespace

void db_session::routine_query(const routine_ask& ask, std::function<void(db_error, routine_answer)> done)
{
    std::vector<ast::statement_ptr> stmts;
    pg::sql_error perr;
    if (!parse_one(ask.sql, stmts, perr) || stmts.size() != 1)
        return done(db_error{perr.sqlstate.empty() ? "42601" : perr.sqlstate,
                             perr.message.empty() ? "sql.query and sql.exec take one statement" : perr.message}, {});
    const ast::stmt_kind k = stmts[0]->kind;
    // COMMIT and ROLLBACK end the transaction where a procedure's PL/pgSQL may, as PL/Python's plpy.commit() does.
    if (k == ast::stmt_kind::transaction)
    {
        auto p = std::make_shared<prepared>();
        p->ast = std::move(stmts);
        return routine_tx(*p->ast[0], [p, done](db_error e, std::string tag) {
            routine_answer a;
            a.tag = std::move(tag);
            done(std::move(e), std::move(a));
        });
    }
    const bool plans = k == ast::stmt_kind::select || k == ast::stmt_kind::insert || k == ast::stmt_kind::update ||
                       k == ast::stmt_kind::delete_;
    if (!plans)
    {
        if (!ask.params.empty())
            return done(db_error{"08P01", "bind message supplies " + std::to_string(ask.params.size()) +
                                          " parameters, but prepared statement \"\" requires 0"}, {});
        auto p = std::make_shared<prepared>();
        p->sql = ask.sql;
        p->ast = std::move(stmts);
        const std::string text = std::exchange(m_query_text, ask.sql);
        return run_statement(*p->ast[0], [this, p, text, done](db_error e, std::string tag) {
            m_query_text = text;
            routine_answer a;
            a.count = tag_rows(tag);
            a.tag = std::move(tag);
            done(std::move(e), std::move(a));
        });
    }
    if (db_error e = ensure_txn(); !e.sqlstate.empty())
        return done(e, {});
    auto p = std::make_shared<prepared>();
    p->sql = ask.sql;
    p->ast = std::move(stmts);
    p->client_types.assign(ask.params.size(), 0);
    std::copy_n(ask.types.begin(), std::min(ask.types.size(), ask.params.size()), p->client_types.begin());
    p->runs_plan = true;
    pg::sql_error err;
    if (!plan_prepared(*p, err))
        return done(db_error{err.sqlstate, err.message, err.detail}, {});
    if (p->shape.param_types.size() != ask.params.size())
        return done(db_error{"08P01", "bind message supplies " + std::to_string(ask.params.size()) +
                                      " parameters, but prepared statement \"\" requires " +
                                      std::to_string(p->shape.param_types.size())}, {});
    auto args = std::make_shared<arena>();
    std::vector<pg::text_value> text(ask.params.size());
    for (size_t i = 0; i < text.size(); ++i)
        text[i] = {!ask.params[i], ask.params[i] ? std::string_view(*ask.params[i]) : std::string_view()};
    std::vector<std::pair<datum, bool>> params;
    if (!param_values(*p, text, *args, params, err))
        return done(db_error{err.sqlstate, err.message, err.detail}, {});
    auto c = std::make_shared<routine_rows_sink>();
    auto a = std::make_shared<routine_answer>();
    c->out = a.get();
    for (const pg::column& col : p->shape.columns)
        a->columns.emplace_back(col.name, col.type_oid);
    auto saved = std::make_shared<std::unique_ptr<work>>(std::move(m_work));
    run_query(p, std::move(params), *c, false, 0, [this, c, a, saved, args, p, done](db_error e, std::string tag) {
        m_work = std::move(*saved);
        if (e.sqlstate.empty() && c->over)
            e = db_error{"53200", "out of memory", "sql.query's answer may hold 256 MiB; read it in parts with "
                                                   "LIMIT and OFFSET or a cursor"};
        a->count = tag_rows(tag);
        a->tag = std::move(tag);
        done(std::move(e), std::move(*a));
    });
}

bool db_session::runs_as_call(const ast::statement& st)
{
    const ast::select_stmt& q = *static_cast<const ast::select_statement&>(st).select;
    if (q.t != ast::select_stmt::type::simple || q.with || q.into || !q.from.empty() || q.where || !q.group_by.empty() ||
        q.having || !q.windows.empty() || !q.order_by.empty() || q.limit || q.offset || !q.locks.empty() ||
        q.dist != ast::select_stmt::distinct::none || q.targets.size() != 1 || !q.targets[0].value ||
        q.targets[0].value->kind != ast::expr_kind::func || !m_engine.ready())
        return false;
    const auto& f = static_cast<const ast::func_call&>(*q.targets[0].value);
    if (f.agg_star || f.agg_distinct || f.filter || f.over || !f.agg_order.empty() || f.name.parts.empty() ||
        f.name.parts.size() > 2)
        return false;
    auto cat = catalog_for_statement();
    const std::string& name = f.name.parts.back();
    std::vector<std::string> path;
    for (const function_desc& c : cat->functions())
    {
        if (c.name != name || c.procedure || c.language != "sql" || c.returns_set || sql_standard_body(c) ||
            std::any_of(c.args.begin(), c.args.end(), [](const function_desc::arg& a) { return a.mode == 'o' || a.mode == 'b'; }))
            continue;
        const schema_desc* sc = cat->schema(c.schema);
        if (!sc)
            continue;
        if (f.name.parts.size() == 2 && sc->name != f.name.parts[0])
            continue;
        if (f.name.parts.size() == 1)
        {
            if (path.empty())
                path = binding(*cat).search_path;
            if (std::find(path.begin(), path.end(), sc->name) == path.end())
                continue;
        }
        std::vector<ast::statement_ptr> body;
        pg::sql_error perr;
        if (parse_one(c.body, body, perr) && (body.size() != 1 || body[0]->kind != ast::stmt_kind::select))
            return true;
    }
    return false;
}

bool db_session::call_resolve(const ast::statement& st, const std::string& query_text, std::span<const type_oid> types,
                              routine_pick& pick, db_error& err)
{
    auto cat = catalog_for_statement();
    // The call bound as a select of it, which resolves the procedure and its arguments as a function call is; the
    // statement's own text where it has it, so an error points into what the client wrote.
    std::string text;
    size_t shift = 0;
    const std::string own = st.loc + st.len <= query_text.size() ? query_text.substr(st.loc, st.len) : std::string();
    pick.function = st.kind == ast::stmt_kind::select;
    if (pick.function)
        text = own.empty() ? ast::to_sql(st) : own, shift = own.empty() ? 0 : st.loc + 2;
    else if (own.size() > 4 && lower(own.substr(0, 4)) == "call")
        text = "SELECT" + own.substr(4), shift = st.loc;
    else
        text = "SELECT " + ast::to_sql(*static_cast<const ast::call_statement&>(st).call);
    std::vector<ast::statement_ptr> stmts;
    pg::sql_error perr;
    if (!parse_one(text, stmts, perr) || stmts.size() != 1)
    {
        err = db_error{perr.sqlstate.empty() ? "42601" : perr.sqlstate, perr.message};
        return false;
    }
    bind_context cx = binding(*cat, std::vector<type_oid>(types.begin(), types.end()));
    cx.calling = &pick;
    std::unique_ptr<query> q;
    bind_error be;
    if (!db::bind(*stmts[0], cx, q, be))
    {
        err = failed(be);
        err.position = shift && err.position > 2 ? static_cast<uint32_t>(err.position - 2 + shift) : 0;
        return false;
    }
    if (!pick.func)
    {
        err = db_error{"42809", "CALL calls a procedure"};
        return false;
    }
    return true;
}

bool db_session::call_shape(prepared& p, pg::sql_error& err)
{
    routine_pick pick;
    db_error e;
    if (!call_resolve(*p.ast[0], p.sql, p.client_types, pick, e))
    {
        err = pg::sql_error{e.sqlstate, e.message, e.detail, e.hint, e.position};
        return false;
    }
    if (!pick.args_sql.empty())
    {
        prepared inner;
        inner.sql = "SELECT ";
        for (size_t i = 0; i < pick.args_sql.size(); ++i)
            inner.sql += (i ? ", " : "") + pick.args_sql[i];
        if (!parse_one(inner.sql, inner.ast, err))
            return false;
        inner.client_types = p.client_types;
        inner.runs_plan = true;
        if (!plan_prepared(inner, err))
            return false;
        p.shape.param_types = inner.shape.param_types;
    }
    if (pick.function)
    {
        const ast::target& t = static_cast<const ast::select_statement&>(*p.ast[0]).select->targets[0];
        pg::column c;
        c.name = t.alias.empty() ? pick.func->name : t.alias;
        c.type_oid = pick.result.oid;
        c.type_mod = pick.result.typmod;
        p.shape.columns.push_back(std::move(c));
    }
    for (const function_desc::arg& a : pick.func->args)
        if (!pick.function && (a.mode == 'o' || a.mode == 'b'))
        {
            pg::column c;
            c.name = a.name.empty() ? "column" + std::to_string(p.shape.columns.size() + 1) : a.name;
            c.type_oid = a.type.oid;
            c.type_mod = a.type.typmod;
            p.shape.columns.push_back(std::move(c));
        }
    p.shape.rows = !p.shape.columns.empty();
    return true;
}

void db_session::routine_tx(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    const auto& s = static_cast<const ast::transaction_statement&>(st);
    using T = ast::transaction_statement::type;
    if (s.t != T::commit && s.t != T::rollback)
        return done(db_error{"0A000", "unsupported transaction command in PL/pgSQL"}, {});
    if (m_atomic.empty() || m_atomic.back())
        return done(db_error{"2D000", "invalid transaction termination"}, {});
    if (db_error e = ensure_txn(); !e.sqlstate.empty())
        return done(e, {});
    // AND CHAIN: the next one of the same isolation and access.
    txn_options next = m_default_txn;
    next.level = m_txn->level();
    next.read_only = m_txn->read_only();
    const bool chain = s.chain;
    // It ends as a block's COMMIT or ROLLBACK would, SET LOCAL with it.
    m_explicit = true;
    run_transaction(st, [this, chain, next, done](db_error e, std::string tag) {
        m_explicit = false;
        if (chain)
            m_next_txn = next;
        done(std::move(e), std::move(tag));
    });
}

void db_session::run_call(const ast::statement& st, std::function<void(db_error, std::string)> done)
{
    // Through the extended protocol: the portal's parameters, which its arguments' query reads as $n.
    std::shared_ptr<portal_state> from = std::move(m_stmt_portal);
    routine_ask ask;
    if (from)
    {
        ask.types.assign(from->st->shape.param_types.begin(), from->st->shape.param_types.end());
        for (size_t i = 0; i < from->params.size() && i < ask.types.size(); ++i)
        {
            if (from->params[i].second)
            {
                ask.params.emplace_back();
                continue;
            }
            std::string t;
            to_text({ask.types[i], -1}, from->params[i].first, t, &m_zone);
            ask.params.emplace_back(std::move(t));
        }
    }
    routine_pick pick;
    if (db_error e; !call_resolve(st, m_query_text, ask.types, pick, e))
        return done(e, {});
    // The procedure as the process keeps it, so a Lua body is compiled once per version of it.
    const function_desc& f = *routine_info(*pick.func)->routine;
    // A CALL from a body has nowhere to put OUT values: Postgres assigns them to the caller's variables.
    const auto out_param = [](const function_desc::arg& a) { return a.mode == 'o' || a.mode == 'b'; };
    if (!m_atomic.empty() && !pick.function && std::any_of(f.args.begin(), f.args.end(), out_param))
        return done(db_error{"0A000", "a CALL inside a procedure or DO block takes no procedure with OUT or INOUT "
                                      "parameters here"}, {});
    // A function's one column: its alias or its name, its result's type; type 0 for a procedure, whose OUT row it is.
    pg::column value;
    value.type_oid = 0;
    if (pick.function)
    {
        const ast::target& t = static_cast<const ast::select_statement&>(st).select->targets[0];
        value.name = t.alias.empty() ? f.name : t.alias;
        value.type_oid = pick.result.oid;
        value.type_mod = pick.result.typmod;
    }
    m_atomic.push_back(pick.function || !tx_control_allowed(f.language == "sql"));
    done = [this, d = std::move(done)](db_error e, std::string tag) {
        m_atomic.pop_back();
        d(std::move(e), std::move(tag));
    };
    std::string sql = "SELECT ";
    for (size_t i = 0; i < pick.args_sql.size(); ++i)
        sql += (i ? ", " : "") + pick.args_sql[i];
    std::weak_ptr<bool> alive = m_alive;
    auto body = [this, alive, &f, value, done](std::vector<std::optional<std::string>> args) {
        // A STRICT function's NULL argument is its NULL result, the body not run.
        if (value.type_oid && f.strict &&
            std::any_of(args.begin(), args.end(), [](const std::optional<std::string>& a) { return !a; }))
        {
            const pg::text_value v{true, {}};
            m_out->columns(std::span<const pg::column>(&value, 1));
            m_out->row(std::span<const pg::text_value>(&v, 1));
            return done({}, "SELECT 1");
        }
        call_body(f, std::move(args), [this, alive, &f, value, done](db_error e, std::vector<std::optional<std::string>> outs) {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
                return done(e, {});
            if (value.type_oid)
            {
                // void prints as nothing, not as NULL.
                const bool is_void = value.type_oid == types::void_;
                const bool null = !is_void && (outs.empty() || !outs[0]);
                const pg::text_value v{null, null || is_void ? std::string_view() : std::string_view(*outs[0])};
                m_out->columns(std::span<const pg::column>(&value, 1));
                m_out->row(std::span<const pg::text_value>(&v, 1));
                return done({}, "SELECT 1");
            }
            // OUT and INOUT values are one row, columns named as the parameters.
            std::vector<pg::column> cols;
            for (const function_desc::arg& a : f.args)
                if (a.mode == 'o' || a.mode == 'b')
                {
                    cols.emplace_back();
                    cols.back().name = a.name.empty() ? "column" + std::to_string(cols.size()) : a.name;
                    cols.back().type_oid = a.type.oid;
                    cols.back().type_mod = a.type.typmod;
                }
            if (!cols.empty())
            {
                std::vector<pg::text_value> row(cols.size());
                for (size_t i = 0; i < row.size(); ++i)
                    row[i] = {i >= outs.size() || !outs[i], i < outs.size() && outs[i] ? std::string_view(*outs[i])
                                                                                       : std::string_view()};
                m_out->columns(cols);
                m_out->row(row);
            }
            done({}, "CALL");
        });
    };
    if (pick.args_sql.empty())
    {
        if (!ask.params.empty())
            return done(db_error{"08P01", "bind message supplies " + std::to_string(ask.params.size()) +
                                          " parameters, but prepared statement \"\" requires 0"}, {});
        return body({});
    }
    // Its arguments, evaluated once, as their parameters' types.
    ask.sql = std::move(sql);
    routine_query(ask, [this, alive, body, done](db_error e, routine_answer a) {
        if (alive.expired())
            return;
        if (!e.sqlstate.empty())
            return done(e, {});
        body(a.rows.empty() ? std::vector<std::optional<std::string>>() : std::move(a.rows[0]));
    });
}

void db_session::call_body(const function_desc& f, std::vector<std::optional<std::string>> args,
                           std::function<void(db_error, std::vector<std::optional<std::string>>)> done)
{
    auto cat = catalog_for_statement();
    std::weak_ptr<bool> alive = m_alive;
    // The OUT and INOUT values out of what the body left in the slots of its parameters.
    const auto outs_of = [&f](const std::vector<std::optional<std::string>>& values) {
        std::vector<std::optional<std::string>> outs;
        for (size_t j = 0; j < f.args.size(); ++j)
            if (f.args[j].mode == 'o' || f.args[j].mode == 'b')
                outs.push_back(j < values.size() ? values[j] : std::nullopt);
        return outs;
    };
    if (f.lua())
    {
        routine_runner* lua = m_engine.options().routines;
        if (!lua)
            return done(db_error{"42704", "language \"lua\" does not exist"}, {});
        auto r = lua_start();
        std::vector<datum> in;
        std::vector<bool> nulls;
        for (size_t j = 0; j < f.args.size(); ++j)
        {
            const function_desc::arg& a = f.args[j];
            if (a.mode == 'o')
                continue;
            in.emplace_back();
            nulls.push_back(j >= args.size() || !args[j]);
            r->types.push_back(a.type.oid);
            db_error e;
            if (!nulls.back() && !from_text(a.type, *args[j], r->a, in.back(), e, &m_zone))
                return done(e, {});
        }
        r->cx.types = r->types;
        db_error e;
        auto flags = std::make_unique<bool[]>(nulls.size() + 1);
        std::copy(nulls.begin(), nulls.end(), flags.get());
        r->task = lua->start_call(f, r->cx, in, std::span<const bool>(flags.get(), nulls.size()), e);
        if (!r->task)
            return done(e, {});
        return lua_drive(r, nullptr, [this, alive, r, &f, lua, done](db_error e) {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
                return done(e, {});
            std::vector<std::string> names;
            std::vector<type_ref> cols;
            for (const function_desc::arg& a : f.args)
                if (a.mode == 'o' || a.mode == 'b')
                    names.push_back(a.name), cols.push_back(a.type);
            std::vector<datum> values;
            std::vector<bool> nulls;
            if (!cols.empty() && !lua->results(*r->task, r->cx, names, cols, values, nulls, e))
                return done(e, {});
            std::vector<std::optional<std::string>> outs;
            for (size_t i = 0; i < cols.size(); ++i)
            {
                outs.emplace_back();
                if (!nulls[i])
                    to_text(cols[i], values[i], outs.back().emplace(), &m_zone);
            }
            done({}, std::move(outs));
        });
    }
    // PL/pgSQL and SQL read the parameters as variables of the body's frame, by name or as $n.
    auto r = std::make_shared<pl_run>();
    r->label = f.name + "(";
    for (const function_desc::arg& a : f.args)
        if (a.mode != 'o' && a.mode != 't')
            r->label += (r->label.back() == '(' ? "" : ",") +
                        format_type(*cat, a.type.oid, -1, binding(*cat).search_path);
    r->label += ")";
    r->frame = std::make_shared<pl_frame>();
    for (size_t j = 0; j < f.args.size(); ++j)
        r->frame->slots.push_back({"", f.args[j].name.empty() ? "$" + std::to_string(j + 1) : f.args[j].name,
                                   f.args[j].type});
    r->frame->slots.push_back({"", "found", {types::bool_, -1}});
    r->vars_first = r->frame->slots.size();
    if (f.language == "plpgsql")
    {
        auto& cached = m_pl_cache[f.id];
        if (!cached.second || cached.first != f.body)
        {
            auto b = std::make_shared<pl_block>();
            db_error err;
            if (!parse_plpgsql(f.body, *b, err))
                return done(err, {});
            cached = {f.body, std::move(b)};
        }
        r->block = cached.second;
        bind_error be;
        if (!declare_vars(*r->block, binding(*cat), *r->frame, be))
            return done(failed(be), {});
    }
    else
        r->block = std::make_shared<pl_block>();
    pl_loop_slots(r->frame, r->int_slot, *r->block);
    r->values.assign(r->frame->slots.size(), std::nullopt);
    for (size_t j = 0; j < f.args.size() && j < args.size(); ++j)
        if (f.args[j].mode != 'o')
            r->values[j] = args[j];
    r->values[f.args.size()] = "f";
    if (f.language == "plpgsql")
    {
        auto finish = [this, alive, r, outs_of, text = m_query_text, done](db_error e, bool) {
            if (alive.expired())
                return;
            m_query_text = text;
            done(e, e.sqlstate.empty() ? outs_of(r->values) : std::vector<std::optional<std::string>>());
        };
        return pl_init(r, 0, [this, alive, r, finish](db_error e) {
            if (alive.expired())
                return;
            if (!e.sqlstate.empty())
                return finish(e, false);
            pl_steps(r, &r->block->body, 0, [this, alive, r, finish](db_error e, bool returned) {
            // Never inside a step's own call: the body's end on a turn of its own then.
            if (!r->nest)
                return finish(e, returned);
            m_engine.later([alive, finish, e = std::move(e), returned] {
                if (!alive.expired())
                    finish(e, returned);
            });
        });
        });
    }
    if (f.language != "sql")
        return done(db_error{"0A000", "a procedure in language " + f.language + " is not supported"}, {});
    // SQL: the body's statements one after the other; the last one's first row gives the OUT values.
    auto texts = std::make_shared<std::vector<std::string>>();
    {
        std::vector<ast::statement_ptr> stmts;
        pg::sql_error perr;
        if (!parse_one(f.body, stmts, perr))
            return done(db_error{perr.sqlstate.empty() ? "42601" : perr.sqlstate, perr.message}, {});
        for (const auto& x : stmts)
        {
            if (x->kind == ast::stmt_kind::transaction)
            {
                using T = ast::transaction_statement::type;
                const T t = static_cast<const ast::transaction_statement&>(*x).t;
                const char* what = t == T::rollback ? "ROLLBACK" : t == T::commit ? "COMMIT" : "a transaction command";
                return done(db_error{"0A000", std::string(what) + " is not allowed in an SQL function"}, {});
            }
            texts->push_back(f.body.substr(x->loc, x->len));
        }
    }
    auto step = std::make_shared<std::function<void(size_t, std::vector<std::optional<std::string>>)>>();
    *step = [this, alive, r, texts, step, outs_of, procedure = f.procedure, done](size_t i,
                                                                                std::vector<std::optional<std::string>> last) mutable {
        if (i == texts->size())
        {
            // The final statement's row in the OUT parameters' order; a function's value is its first column.
            std::vector<std::optional<std::string>> outs = outs_of(r->values);
            for (size_t k = 0; k < outs.size(); ++k)
                outs[k] = k < last.size() ? last[k] : std::nullopt;
            if (!procedure && outs.empty())
                outs.push_back(last.empty() ? std::nullopt : std::move(last[0]));
            // The closure ends itself here, so what it still needs is taken out of it first.
            auto finish = std::move(done);
            *step = nullptr;
            return finish({}, std::move(outs));
        }
        pl_query(r, (*texts)[i], false,
                 [this, alive, step, i, done](db_error e, std::string, uint64_t, std::vector<std::optional<std::string>> first) {
                     m_engine.later([alive, step, i, done, e = std::move(e), first = std::move(first)]() mutable {
                         if (alive.expired() || !*step)
                         {
                             *step = nullptr;
                             return;
                         }
                         if (!e.sqlstate.empty())
                         {
                             *step = nullptr;
                             return done(e, {});
                         }
                         (*step)(i + 1, std::move(first));
                     });
                 });
    };
    (*step)(0, {});
}

}   // namespace socketley::sql::db
