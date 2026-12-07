// The MySQL front's side of a session (plan sqldb_P61 P2): MySQL's text translated (shared/sql/my_dialect) and run
// as a chain of Postgres statements, with what MySQL keeps beside them -- autocommit, a statement that fails inside a
// transaction rolling back alone, DDL committing first, its variables, SHOW and DESCRIBE answered from the catalog.
#include "sql_session.h"

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <deque>

#include "db_catalog.h"
#include "db_exec.h"
#include "db_plan.h"
#include "db_stats.h"
#include "db_pgcatalog.h"
#include "sql_run.h"
#include "../../shared/sql/my_wire.h"
#include "../../shared/sql/my_types.h"
#include "../../shared/util/byte_codec.h"

namespace socketley::sql
{

namespace
{

pg::sql_error my_err(std::string state, std::string message)
{
    pg::sql_error e;
    e.sqlstate = std::move(state);
    e.message = std::move(message);
    return e;
}

// An error MySQL has a number for that no SQLSTATE of Postgres' says: my::error_of reads "MY<code>", detail the state.
pg::sql_error my_code(uint16_t code, std::string_view state, std::string message)
{
    pg::sql_error e = my_err("MY" + std::to_string(code), std::move(message));
    e.detail.assign(state);
    return e;
}

std::string lower(std::string_view s)
{
    std::string r(s);
    for (char& c : r)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return r;
}

std::string upper(std::string_view s)
{
    std::string r(s);
    for (char& c : r)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return r;
}

std::string literal(std::string_view s)
{
    std::string r = "'";
    for (const char c : s)
    {
        if (c == '\'')
            r += '\'';
        r += c;
    }
    r += '\'';
    return r;
}

std::string ident(std::string_view s)
{
    std::string r = "\"";
    for (const char c : s)
    {
        if (c == '"')
            r += '"';
        r += c;
    }
    r += '"';
    return r;
}

std::string backtick(std::string_view s)
{
    std::string r = "`";
    for (const char c : s)
    {
        if (c == '`')
            r += '`';
        r += c;
    }
    r += '`';
    return r;
}

// A foreign key as SHOW CREATE TABLE and MySQL's 1451 and 1452 write it: CONSTRAINT `k` FOREIGN KEY (...) ....
std::string foreign_key_text(const db::catalog_view& cat, const db::relation_desc& child, const db::constraint_desc& k)
{
    const db::relation_desc* ref = cat.relation(k.ref_relation);
    const auto cols = [](const db::relation_desc& r, const std::vector<int16_t>& at) {
        std::string s;
        for (const int16_t a : at)
            for (const auto& c : r.columns)
                if (c.attnum == a)
                    s += (s.empty() ? "" : ", ") + backtick(c.name);
        return s;
    };
    const auto act = [](db::fk_action a) {
        return a == db::fk_action::cascade       ? "CASCADE"
               : a == db::fk_action::set_null    ? "SET NULL"
               : a == db::fk_action::restrict    ? "RESTRICT"
               : a == db::fk_action::set_default ? "SET DEFAULT"
                                                 : "";
    };
    std::string d = "CONSTRAINT " + backtick(k.name) + " FOREIGN KEY (" + cols(child, k.columns) + ") REFERENCES " +
                    (ref ? backtick(ref->name) + " (" + cols(*ref, k.ref_columns) + ")" : std::string("?"));
    if (k.on_delete != db::fk_action::no_action)
        d += std::string(" ON DELETE ") + act(k.on_delete);
    if (k.on_update != db::fk_action::no_action)
        d += std::string(" ON UPDATE ") + act(k.on_update);
    return d;
}

// MySQL's LIKE over a name: % and _ with \ escaping them, by bytes; `fold` compares without case.
bool like(std::string_view p, std::string_view s, bool fold)
{
    const auto eq = [fold](char a, char b) {
        return fold ? std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b))
                    : a == b;
    };
    size_t pi = 0, si = 0, star = std::string_view::npos, mark = 0;
    while (si < s.size())
    {
        if (pi < p.size() && p[pi] == '%')
        {
            star = pi++;
            mark = si;
            continue;
        }
        if (pi < p.size())
        {
            char c = p[pi];
            size_t w = 1;
            if (c == '\\' && pi + 1 < p.size())
            {
                c = p[pi + 1];
                w = 2;
            }
            if ((w == 1 && c == '_') || eq(c, s[si]))
            {
                pi += w;
                ++si;
                continue;
            }
        }
        if (star == std::string_view::npos)
            return false;
        pi = star + 1;
        si = ++mark;
    }
    while (pi < p.size() && p[pi] == '%')
        ++pi;
    return pi == p.size();
}

// The first statement word of Postgres' text, lower case.
std::string first_word(std::string_view sql)
{
    size_t i = 0;
    while (i < sql.size() && (std::isspace(static_cast<unsigned char>(sql[i])) || sql[i] == '('))
        ++i;
    size_t j = i;
    while (j < sql.size() && std::isalpha(static_cast<unsigned char>(sql[j])))
        ++j;
    return lower(sql.substr(i, j - i));
}

// A statement that begins, ends or marks a transaction, or sets the session, opens no transaction of autocommit=0.
bool transaction_control(std::string_view sql)
{
    const std::string w = first_word(sql);
    return w == "begin" || w == "start" || w == "commit" || w == "rollback" || w == "savepoint" || w == "release" ||
           w == "set" || w == "end" || w == "abort" || w == "prepare" || w == "deallocate" || w == "lock" ||
           w == "show" || w == "discard" || w == "reset";
}

// A value of SET written as a literal: its text without a statement; false for an expression to evaluate.
bool literal_value(std::string_view e, my::var_value& v)
{
    v = my::var_value{};
    v.known = true;
    if (e.empty())
        return false;
    if (e == "NULL" || e == "null")
        return true;
    if (e.size() >= 2 && e.front() == '\'' && e.back() == '\'')
    {
        std::string t;
        for (size_t i = 1; i + 1 < e.size(); ++i)
        {
            if (e[i] == '\'')
            {
                if (i + 2 < e.size() && e[i + 1] == '\'')
                    ++i;
                else
                    return false;
            }
            t += e[i];
        }
        v.null = false;
        v.text = std::move(t);
        return true;
    }
    size_t i = e[0] == '-' ? 1 : 0;
    if (i == e.size())
        return false;
    bool dot = false;
    for (; i < e.size(); ++i)
    {
        if (e[i] == '.' && !dot)
            dot = true;
        else if (!std::isdigit(static_cast<unsigned char>(e[i])))
            return false;
    }
    v.null = false;
    v.number = true;
    v.text.assign(e);
    return true;
}

bool truthy(const my::var_value& v)
{
    const std::string t = lower(v.text);
    return !v.null && (t == "1" || t == "on" || t == "true" || t == "yes");
}

struct sys_default
{
    std::string_view name, value;
    bool number;
};

// The variables a client reads at sign-in and after, as MySQL 8.4 answers them here.
constexpr sys_default sys_defaults[] = {
    {"auto_increment_increment", "1", true},
    {"auto_increment_offset", "1", true},
    {"autocommit", "1", true},
    {"character_set_client", "utf8mb4", false},
    {"character_set_connection", "utf8mb4", false},
    {"character_set_database", "utf8mb4", false},
    {"character_set_filesystem", "binary", false},
    {"character_set_results", "utf8mb4", false},
    {"character_set_server", "utf8mb4", false},
    {"character_set_system", "utf8mb3", false},
    {"collation_connection", "utf8mb4_0900_ai_ci", false},
    {"collation_database", "utf8mb4_0900_ai_ci", false},
    {"collation_server", "utf8mb4_0900_ai_ci", false},
    {"default_storage_engine", "InnoDB", false},
    {"div_precision_increment", "4", true},
    {"error_count", "0", true},
    {"explicit_defaults_for_timestamp", "1", true},
    {"foreign_key_checks", "1", true},
    {"group_concat_max_len", "1024", true},
    {"have_ssl", "YES", false},
    {"init_connect", "", false},
    {"interactive_timeout", "28800", true},
    {"license", "GPL", false},
    {"lower_case_table_names", "0", true},
    {"max_allowed_packet", "67108864", true},
    {"max_execution_time", "0", true},
    {"net_buffer_length", "16384", true},
    {"net_read_timeout", "30", true},
    {"net_write_timeout", "60", true},
    {"performance_schema", "0", true},
    {"protocol_version", "10", true},
    {"query_cache_size", "0", true},
    {"query_cache_type", "OFF", false},
    {"sql_auto_is_null", "0", true},
    {"sql_mode", "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,"
                 "NO_ENGINE_SUBSTITUTION", false},
    {"sql_require_primary_key", "0", true},
    {"sql_safe_updates", "0", true},
    {"sql_select_limit", "18446744073709551615", true},
    {"storage_engine", "InnoDB", false},
    {"system_time_zone", "UTC", false},
    {"time_zone", "SYSTEM", false},
    {"transaction_isolation", "READ-COMMITTED", false},
    {"transaction_read_only", "0", true},
    {"tx_isolation", "READ-COMMITTED", false},
    {"tx_read_only", "0", true},
    {"unique_checks", "1", true},
    {"version", "8.4.0-socketley", false},
    {"version_comment", "socketley", false},
    {"version_compile_machine", "x86_64", false},
    {"version_compile_os", "Linux", false},
    {"wait_timeout", "28800", true},
    {"warning_count", "0", true},
};

const sys_default* sys_default_of(std::string_view name)
{
    for (const auto& d : sys_defaults)
        if (d.name == name)
            return &d;
    return nullptr;
}

// A column's type in MySQL's words, from Postgres' type and modifier.
std::string mysql_type_text(const db::type_ref& t)
{
    const int32_t m = t.typmod;
    switch (t.oid)
    {
    case 16: return "tinyint(1)";
    case 21: return "smallint";
    case 23: return "int";
    case 20: return "bigint";
    case 700: return "float";
    case 701: return "double";
    case 1700:
        if (m >= 4)
            return "decimal(" + std::to_string(((m - 4) >> 16) & 0xffff) + "," + std::to_string((m - 4) & 0xffff) + ")";
        return "decimal(65,30)";
    case 1043: return m >= 4 ? "varchar(" + std::to_string(m - 4) + ")" : "longtext";
    case 1042: return m >= 4 ? "char(" + std::to_string(m - 4) + ")" : "char(1)";
    case 25: return "longtext";
    case 17: return "longblob";
    case 1082: return "date";
    case 1083: return m > 0 ? "time(" + std::to_string(m) + ")" : "time";
    case 1114: return m > 0 ? "datetime(" + std::to_string(m) + ")" : "datetime";
    case 1184: return m > 0 ? "timestamp(" + std::to_string(m) + ")" : "timestamp";
    case 114:
    case 3802: return "json";
    case 2950: return "char(36)";
    default: return "text";
    }
}

// The type a column of schema mysql's domain was declared with: the domain's name, or for a long enum or set its
// values read back from the CHECK.
std::string domain_type_text(const db::domain_desc& d)
{
    const size_t hash = d.name.find('#');
    if (hash == std::string::npos)
        return d.name.substr(0, d.name.find(" collate "));
    for (const auto& c : d.checks)
    {
        const size_t in = c.sql.find("IN (");
        if (in != std::string::npos)
            return d.name.substr(0, hash) + c.sql.substr(in + 3, c.sql.rfind(')') - in - 2);
    }
    return d.name.substr(0, hash);
}

// A column's type as MySQL declared it.
std::string column_type_text(const db::catalog_view& cat, const db::column_desc& c)
{
    if (c.domain)
        if (const db::domain_desc* d = cat.domain(c.domain))
            if (const db::schema_desc* sc = cat.schema(d->schema); sc && sc->name == "mysql")
                return domain_type_text(*d);
    return mysql_type_text(c.type);
}

// CURRENT_TIMESTAMP[(p)] for the text of the current time at a precision, as MySQL names it; empty for another text.
std::string now_text(std::string_view sql)
{
    const std::string l = lower(sql);
    for (const std::string_view w : {"now", "current_timestamp", "localtimestamp"})
    {
        if (!std::string_view(l).starts_with(w))
            continue;
        std::string_view rest = std::string_view(l).substr(w.size());
        if (rest.empty() || rest == "()" || rest == "(0)")
            return "CURRENT_TIMESTAMP";
        if (rest.size() == 3 && rest[0] == '(' && rest[2] == ')' && rest[1] >= '1' && rest[1] <= '6')
            return "CURRENT_TIMESTAMP(" + std::string(1, rest[1]) + ")";
    }
    return {};
}

// A DEFAULT's text as DESCRIBE shows it: a literal without its quotes and cast, CURRENT_TIMESTAMP by that name.
std::optional<std::string> mysql_default(const db::column_desc& c, bool& generated)
{
    generated = false;
    if (!c.default_sql || c.ident != db::column_desc::identity::none)
        return std::nullopt;
    std::string_view d = *c.default_sql;
    if (const size_t cast = d.rfind("::"); cast != std::string_view::npos && d.substr(0, 1) == "'")
        d = d.substr(0, cast);
    if (d == "NULL")
        return std::nullopt;
    if (d.size() >= 2 && d.front() == '\'' && d.back() == '\'')
    {
        std::string r;
        for (size_t i = 1; i + 1 < d.size(); ++i)
        {
            if (d[i] == '\'' && i + 2 < d.size() && d[i + 1] == '\'')
                ++i;
            r += d[i];
        }
        if (r == "-infinity")
            return std::string(c.type.oid == 1082 ? "0000-00-00" : "0000-00-00 00:00:00");
        return r;
    }
    if (std::string now = now_text(d); !now.empty())
    {
        generated = true;
        return now;
    }
    const std::string l = lower(d);
    if (l == "true")
        return std::string("1");
    if (l == "false")
        return std::string("0");
    if (!d.empty() && (std::isdigit(static_cast<unsigned char>(d[0])) || d[0] == '-'))
        return std::string(d);
    generated = true;
    return "(" + std::string(d) + ")";
}

// An index's name as MySQL's: "t.key" without its table, PRIMARY for the primary key.
std::string mysql_index_name(const db::relation_desc& r, const db::index_desc& ix)
{
    if (ix.primary)
        return "PRIMARY";
    const std::string prefix = r.name + ".";
    return ix.name.starts_with(prefix) ? ix.name.substr(prefix.size()) : ix.name;
}

// The bytes a key part of MySQL type `type` takes in key_len, one more where it may be NULL.
uint32_t mysql_key_bytes(std::string_view type, bool nullable)
{
    const size_t open = type.find('(');
    const std::string_view base = type.substr(0, std::min(open, type.find(' ')));
    uint32_t arg = 0;
    if (open != std::string_view::npos)
        std::from_chars(type.data() + open + 1, type.data() + type.size(), arg);
    uint32_t n = 4;
    if (base == "tinyint" || base == "year")
        n = 1;
    else if (base == "smallint")
        n = 2;
    else if (base == "mediumint" || base == "date")
        n = 3;
    else if (base == "bigint" || base == "double")
        n = 8;
    else if (base == "datetime" || base == "time" || base == "timestamp")
        n = (base == "datetime" ? 5 : base == "time" ? 3 : 4) + (arg + 1) / 2;
    else if (base == "varchar" || base == "varbinary")
        n = arg * (base == "varchar" ? 4 : 1) + 2;
    else if (base == "char" || base == "binary")
        n = arg * (base == "char" ? 4 : 1);
    else if (base == "decimal")
    {
        // Nine digits in four bytes, the rest of each side by its digits.
        uint32_t scale = 0;
        if (const size_t comma = type.find(','); comma != std::string_view::npos)
            std::from_chars(type.data() + comma + 1, type.data() + type.size(), scale);
        static constexpr uint32_t rest[] = {0, 1, 1, 2, 2, 3, 3, 4, 4};
        const uint32_t whole = (arg ? arg : 10) - scale;
        n = whole / 9 * 4 + rest[whole % 9] + scale / 9 * 4 + rest[scale % 9];
    }
    else if (base == "enum")
        n = 1;
    return n + (nullable ? 1 : 0);
}

// MySQL's EXPLAIN table of a plan: a row per table read, its access and key as MySQL's optimizer names them.
void mysql_explain(const db::plan& pl, const db::catalog_view& cat, std::vector<std::string>& names,
                   std::vector<std::vector<std::optional<std::string>>>& rows)
{
    names = {"id", "select_type", "table", "partitions", "type", "possible_keys", "key", "key_len", "ref", "rows",
             "filtered", "Extra"};
    const db::node* root = pl.root.get();
    const char* select_type = "SIMPLE";
    if (root && root->kind == db::node_kind::update)
        select_type = "UPDATE";
    else if (root && root->kind == db::node_kind::delete_)
        select_type = "DELETE";
    else if (root && root->kind == db::node_kind::insert)
        select_type = "INSERT";
    const bool dml = root && (root->kind == db::node_kind::update || root->kind == db::node_kind::delete_);
    bool filesort = false, temporary = false;
    std::vector<std::pair<const db::node*, bool>> reads;   // a table read and whether a Filter node is over it
    std::function<void(const db::node&, bool)> walk = [&](const db::node& n, bool filtered) {
        if (n.kind == db::node_kind::sort || n.kind == db::node_kind::top_n)
            filesort = true;
        if (n.kind == db::node_kind::hash_agg && !n.details.empty() &&
            std::any_of(n.details.begin(), n.details.end(), [](const std::string& d) { return d.starts_with("Group Key"); }))
            temporary = true;
        if (n.kind == db::node_kind::scan || n.kind == db::node_kind::index_scan || n.kind == db::node_kind::gin_scan)
        {
            reads.emplace_back(&n, filtered);
            return;
        }
        for (const auto& c : n.children)
            if (c)
                walk(*c, n.kind == db::node_kind::filter && n.children.size() == 1);
    };
    if (root)
        walk(*root, false);
    const auto fixed = [](double v) {
        char b[32];
        std::snprintf(b, sizeof b, "%.2f", v);
        return std::string(b);
    };
    if (reads.empty())
    {
        rows.push_back({std::string("1"), std::string(select_type), std::nullopt, std::nullopt, std::nullopt,
                        std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt,
                        std::string("No tables used")});
        return;
    }
    bool first = true;
    for (const auto& [n, over] : reads)
    {
        db::tree_id tree = 0, index_tree = 0;
        const db::key_range* range = nullptr;
        const std::vector<uint16_t>* given = nullptr;
        const std::vector<bool>* unread = nullptr;
        bool point = false, index_only = false, filter = over;
        if (n->kind == db::node_kind::scan)
        {
            const auto& s = static_cast<const db::scan_node&>(*n);
            tree = s.tree, range = &s.range, point = s.point, filter = filter || s.filter.has_value();
        }
        else if (n->kind == db::node_kind::index_scan)
        {
            const auto& s = static_cast<const db::index_scan_node&>(*n);
            tree = s.table, index_tree = s.index, range = &s.range, index_only = s.index_only;
            filter = filter || s.filter.has_value();
            given = &s.columns;
            unread = &s.unread;
        }
        else
            tree = static_cast<const db::gin_scan_node&>(*n).table;
        const db::relation_desc* rel = nullptr;
        for (const auto& r : cat.relations())
            if (r->tree == tree && tree)
                rel = r.get();
        const db::index_desc* ix = nullptr;
        for (size_t k = 0; rel && k < rel->indexes.size(); ++k)
            if ((index_tree && rel->indexes[k].tree == index_tree) || (!index_tree && rel->indexes[k].primary))
                ix = &rel->indexes[k];
        // InnoDB's secondary index holds the primary key too: it covers a read of those columns alone.
        if (ix && given && !index_only && rel)
        {
            const db::index_desc* pk = nullptr;
            for (const auto& i : rel->indexes)
                if (i.primary)
                    pk = &i;
            size_t k = 0;
            index_only = std::all_of(given->begin(), given->end(), [&](uint16_t c) {
                if (unread && k < unread->size() && (*unread)[k++])
                    return true;
                if (c >= rel->columns.size())
                    return false;
                const int16_t a = rel->columns[c].attnum;
                return std::find(ix->columns.begin(), ix->columns.end(), a) != ix->columns.end() ||
                       (pk && std::find(pk->columns.begin(), pk->columns.end(), a) != pk->columns.end());
            });
        }
        // The table as the query names it: the label's last word.
        std::string table = n->label;
        while (!table.empty() && table.back() == ' ')
            table.pop_back();
        table = table.substr(table.rfind(' ') + 1);
        const bool ranged = range && (range->lower || range->upper || !range->lists.empty());
        // Whether the index condition is equalities alone, as a ref is.
        bool equal = ranged && range->lists.empty() && range->lower && range->upper &&
                     range->lower->columns.size() == range->upper->columns.size();
        for (const std::string& d : n->details)
            if (d.starts_with("Index Cond") &&
                (d.find(" > ") != std::string::npos || d.find(" < ") != std::string::npos ||
                 d.find(" >= ") != std::string::npos || d.find(" <= ") != std::string::npos ||
                 d.find(" ~~ ") != std::string::npos || d.find(" ANY ") != std::string::npos))
                equal = false;
        uint16_t parts = 0;
        if (ranged)
            parts = static_cast<uint16_t>(std::max(range->lower ? range->lower->columns.size() : 0,
                                                   range->upper ? range->upper->columns.size() : 0));
        if (range && !range->lists.empty())
            parts = std::max<uint16_t>(parts, range->prefix ? range->prefix : 1);
        if (point && ix)
            parts = static_cast<uint16_t>(ix->columns.size());
        std::string type;
        const bool unique_hit = ix && (ix->unique || ix->primary) && equal && parts == ix->columns.size();
        if (!ranged && index_tree)
            type = "index", parts = ix ? static_cast<uint16_t>(ix->columns.size()) : 0;
        else if (!ranged)
            type = "ALL";
        else if (dml || !equal)
            type = "range";
        else if (point || unique_hit)
            type = reads.size() > 1 && !first ? "eq_ref" : "const";
        else
            type = "ref";
        std::optional<std::string> key, possible, key_len, ref;
        if (type != "ALL" && ix && rel)
        {
            key = mysql_index_name(*rel, *ix);
            if (type != "index")
                possible = key;
            uint32_t bytes = 0;
            for (size_t i = 0; i < parts && i < ix->columns.size(); ++i)
                for (const auto& c : rel->columns)
                    if (c.attnum == ix->columns[i])
                        bytes += mysql_key_bytes(column_type_text(cat, c), !c.not_null);
            key_len = std::to_string(bytes);
            if (type == "const" || type == "ref" || (dml && equal))
            {
                ref = "const";
                for (size_t i = 1; i < parts; ++i)
                    *ref += ",const";
            }
        }
        // Rows: those the access reads; filtered: the share of them the rest of WHERE keeps.
        const double table_rows = rel && rel->rows >= 0 ? rel->rows : n->rows;
        double read = type == "ALL" || type == "index" ? table_rows : n->rows;
        if (type == "const" || type == "eq_ref")
            read = 1;
        read = std::max(1.0, std::round(read));
        // The rest of WHERE kept by MySQL's own guesses without a histogram: 10 % an equality, a third an inequality,
        // 90 % a <>, never below one row.
        double share = 100.0;
        if (filter)
        {
            double sel = 1;
            for (const std::string& d : n->details)
                if (d.starts_with("Filter: "))
                    for (size_t at = 0; (at = d.find(' ', at)) != std::string::npos; ++at)
                    {
                        const std::string_view op = std::string_view(d).substr(at + 1, d.find(' ', at + 1) - at - 1);
                        sel *= op == "=" ? 0.1 : op == "<>" ? 0.9 : op == "<" || op == ">" || op == "<=" || op == ">=" ? 1.0 / 3 : 1;
                    }
            share = std::max(sel, 1.0 / read) * 100.0;
        }
        std::string extra;
        const auto add = [&extra](const char* x) { extra += (extra.empty() ? "" : "; ") + std::string(x); };
        // A range over a secondary index that reads the table checks its condition in the index (ICP).
        if (index_tree && !index_only && type == "range")
            add("Using index condition");
        if (filter || (type == "range" && (!index_tree || index_only)))
            add("Using where");
        if (index_only)
            add("Using index");
        if (first && temporary)
            add("Using temporary");
        if (first && filesort)
            add("Using filesort");
        rows.push_back({std::string("1"), std::string(first ? select_type : "SIMPLE"), table, std::nullopt, type,
                        possible, key, key_len, ref, std::to_string(static_cast<uint64_t>(read)), fixed(share),
                        extra.empty() ? std::nullopt : std::optional<std::string>(extra)});
        first = false;
    }
}

}   // namespace

// The statements one MySQL statement became, run one after another on the session's database.
struct sql_session::my_chain final : pg::result_sink
{
    enum class role : uint8_t
    {
        helper,    // its result is the session's own (BEGIN, SAVEPOINT): only an error reaches the client
        main,      // the client's statement
        capture,   // its first row is read by `then`
        call,      // no statement: `then` alone
        wait,      // no statement: `ask` answers on a later turn, and `answered` takes it
    };
    struct step
    {
        role r{role::main};
        std::string sql;               // the statement, or the portal of an execution
        bool portal{false};
        bool report{true};             // main: its result goes to the client
        bool exists_ok{false};         // helper: "already exists" is no error (another session made it first)
        bool pending_ok{false};        // a foreign key of pending_fks: any error is none, a missing table keeps it
        const my::translated* piece{nullptr};   // main: where its error positions map back to
        std::function<void()> then;    // after it succeeded
        bool aside{false};             // call: no statement of its own, so the last one's insert id stays
        std::function<void(std::function<void(bool)>)> ask;
        std::function<void(bool)> answered;
    };

    explicit my_chain(sql_session& s) : s(s) {}

    sql_session& s;
    pg::result_sink* to{nullptr};
    std::string text;                        // the MySQL text, which error positions count in
    std::vector<my::translated> pieces;
    size_t next_piece{0};
    // The translation's error at a later statement, answered once those before it ran; and where the text is
    // translated again because a SET or USE before it changed what its translation reads.
    std::optional<pg::sql_error> pending;
    size_t again_from{SIZE_MAX};
    std::deque<step> steps;
    step now;
    bool savepoint{false};                   // the piece running set a savepoint to roll back to
    std::shared_ptr<char> waiting;           // a wait step's answer finds the chain by it while the chain lives
    bool failed{false};
    bool inside{false};                      // drive() is running a step
    bool step_done{false};
    bool reported_any{false};
    uint64_t rows{0};
    std::vector<std::optional<std::string>> captured;
    uint64_t captured_rows{0};

    // A portal's execution describes no columns, which MySQL's binary result sends before its first row.
    pg::statement_shape portal_shape;
    bool shape_owed{false};

    void owe_columns()
    {
        if (shape_owed && now.r == role::main && now.report)
            to->columns(portal_shape.columns);
        shape_owed = false;
    }
    void columns(std::span<const pg::column> cols) override
    {
        shape_owed = false;
        if (now.r == role::main && now.report)
            to->columns(cols);
    }
    void row(std::span<const pg::text_value> values) override
    {
        if (now.r == role::main)
        {
            ++rows;
            owe_columns();
            if (now.report)
                to->row(values);
        }
        else if (now.r == role::capture && captured_rows++ == 0)
        {
            captured.reserve(values.size());
            for (const auto& v : values)
                captured.push_back(v.null ? std::nullopt : std::optional<std::string>(std::string(v.text)));
        }
    }
    void complete(std::string_view tag) override
    {
        if (now.r != role::main)
            return;
        owe_columns();
        const std::string mine = s.my_completed(tag, rows);
        if (now.report)
        {
            reported_any = true;
            to->complete(mine);
        }
    }
    void suspended() override
    {
        if (now.r == role::main && now.report)
            to->suspended();
    }
    void empty() override
    {
        if (now.r == role::main && now.report)
            to->empty();
    }
    void notice(const pg::sql_error& n) override
    {
        if (now.r == role::main && now.report)
            to->notice(n);
    }
    void error(const pg::sql_error& e) override
    {
        if (now.exists_ok && (e.sqlstate == "42710" || e.sqlstate == "42P06"))
            return;
        if (now.pending_ok)
        {
            if (e.sqlstate == "42P01")
                s.m_my.pending_fks.push_back(now.sql);
            return;
        }
        failed = true;
        pg::sql_error m = e;
        s.my_error_text(m);
        if (m.position && now.piece)
            m.position = my::source_position(*now.piece, text, m.position);
        else if (now.r != role::main)
            m.position = 0;
        to->error(m);
        // The statement alone rolls back inside a transaction, as InnoDB's does; the rest of the text does not run.
        steps.clear();
        next_piece = pieces.size();
        if (savepoint)
        {
            savepoint = false;
            step back;
            back.r = role::helper;
            back.sql = "ROLLBACK TO SAVEPOINT socketley_my";
            steps.push_back(std::move(back));
            // ROLLBACK TO keeps the savepoint, which no later statement takes back.
            step gone;
            gone.r = role::helper;
            gone.sql = "RELEASE SAVEPOINT socketley_my";
            steps.push_back(std::move(gone));
        }
    }
    void copy_in(uint16_t columns, bool binary) override { to->copy_in(columns, binary); }
    void copy_out(uint16_t columns, bool binary) override { to->copy_out(columns, binary); }
    void copy_data(std::string_view bytes) override { to->copy_data(bytes); }
    void copy_drained() override { to->copy_drained(); }
    void finished() override
    {
        if (inside)
        {
            step_done = true;
            return;
        }
        // An answer that came later, from inside the database's own callbacks: the next step starts after them.
        std::weak_ptr<bool> alive = s.m_alive;
        sql_session* self = &s;
        s.m_run.loop().after_batch([alive, self] {
            if (!alive.expired() && self->m_chain)
                self->m_chain->after_step();
        });
    }

    void after_step()
    {
        if (!failed && now.then)
            now.then();
        now = step{};
        drive();
    }

    void drive()
    {
        for (;;)
        {
            if (steps.empty() && !failed)
            {
                if (again_from != SIZE_MAX)
                {
                    std::vector<my::translated> fresh;
                    pg::sql_error e;
                    const bool ok = my::translate(text, s.my_context(), fresh, e, again_from);
                    again_from = SIZE_MAX;
                    pieces.resize(next_piece);
                    std::move(fresh.begin(), fresh.end(), std::back_inserter(pieces));
                    pending = ok ? std::nullopt : std::optional<pg::sql_error>(std::move(e));
                }
                if (next_piece < pieces.size())
                {
                    const my::translated& p = pieces[next_piece++];
                    if (p.a == my::action::set || p.a == my::action::use || !p.into.empty())
                        again_from = next_piece < pieces.size() ? pieces[next_piece].from
                                     : pending                  ? p.to
                                                                : SIZE_MAX;
                    s.my_plan(p);
                }
                else if (pending)
                {
                    const pg::sql_error e = std::move(*pending);
                    pending.reset();
                    now = step{};
                    error(e);
                }
            }
            if (steps.empty())
            {
                pg::result_sink* t = to;
                if (!reported_any && !failed)
                    s.my_done(*this, "SET");
                s.m_chain_done = true;
                t->finished();
                return;
            }
            now = std::move(steps.front());
            steps.pop_front();
            captured.clear();
            captured_rows = 0;
            rows = 0;
            if (now.r == role::call)
            {
                if (!now.aside)
                    s.m_db->my_statement();
                if (now.then)
                    now.then();
                now = step{};
                continue;
            }
            if (now.r == role::wait)
            {
                s.m_db->my_statement();
                waiting = std::make_shared<char>();
                std::weak_ptr<char> tok = waiting;
                my_chain* me = this;
                auto ask = std::move(now.ask);
                ask([tok, me](bool v) {
                    if (tok.expired())
                        return;
                    me->s.m_run.loop().after_batch([tok, me, v] {
                        if (tok.expired())
                            return;
                        if (me->now.answered)
                            me->now.answered(v);
                        me->now = step{};
                        me->drive();
                    });
                });
                return;
            }
            if (now.r == role::main)
                s.m_db->my_statement();
            inside = true;
            step_done = false;
            shape_owed = now.portal && s.m_db->portal(now.sql, portal_shape) &&
                         (portal_shape.rows || !portal_shape.columns.empty());
            if (now.portal)
                s.m_db->execute(now.sql, 0, *this);
            else
                s.m_db->run(now.sql, *this);
            inside = false;
            if (!step_done)
                return;
            if (!failed && now.then)
                now.then();
            now = step{};
        }
    }
};

void sql_session::my_chain_free::operator()(my_chain* c) const
{
    delete c;
}

void sql_session::mysql(bool on)
{
    m_my.on = on;
    m_db->set_mysql(on, m_my.sql_mode.find("ONLY_FULL_GROUP_BY") != std::string::npos);
    m_db->set_mysql_explain(on ? db::db_session::my_explain_fn(mysql_explain) : nullptr);
    if (!on)
        return;
    // No database selected: nothing is found or made without a name of a database, as in MySQL.
    if (!m_db->set_guc("search_path", "pg_catalog").sqlstate.empty())
    {
    }
    m_db->keep_as_reset();
}

uint64_t sql_session::insert_id() const
{
    return m_my.statement_insert_id;
}

std::string_view sql_session::info() const
{
    return m_my.info;
}

bool sql_session::use(std::string_view schema, pg::sql_error& err)
{
    m_engine->mirror_refresh();
    const auto cat = m_db->my_catalog();
    if (!cat || !cat->schema(schema) || schema == "public" || schema.starts_with("pg_"))
    {
        err = my_code(1049, "42000", "Unknown database '" + std::string(schema) + "'");
        return false;
    }
    if (const db::db_error e = m_db->set_guc("search_path", ident(schema)); !e.sqlstate.empty())
    {
        err = my_err(e.sqlstate, e.message);
        return false;
    }
    m_my.schema.assign(schema);
    return true;
}

std::string sql_session::move_state() const
{
    socketley::bytes::writer w;
    w.bytes(m_my.schema);
    w.flag(m_my.autocommit);
    w.flag(m_my.client_found_rows);
    w.u64(m_my.last_insert_id);
    w.u64(m_my.statement_insert_id);
    w.u64(m_my.found_rows);
    w.u64(static_cast<uint64_t>(m_my.row_count));
    w.bytes(m_my.info);
    w.bytes(m_my.sql_mode);
    w.flag(m_my.fk_checks);
    w.flag(m_my.ci_literals);
    for (const auto* vars : {&m_my.user_vars, &m_my.sys_vars})
    {
        w.u32(static_cast<uint32_t>(vars->size()));
        for (const auto& [k, v] : *vars)
        {
            w.bytes(k);
            w.u8(static_cast<uint8_t>(v.known | v.null << 1 | v.number << 2));
            w.bytes(v.text);
        }
    }
    w.u32(static_cast<uint32_t>(m_my.pending_fks.size()));
    for (const std::string& f : m_my.pending_fks)
        w.bytes(f);
    m_db->write_moved(w);
    return w.take();
}

bool sql_session::resume(std::string_view state)
{
    socketley::bytes::reader r(state);
    my_state m;
    m.on = true;
    uint32_t n = 0;
    uint64_t row_count = 0;
    if (!r.bytes(m.schema, 4096) || !r.flag(m.autocommit) || !r.flag(m.client_found_rows) || !r.u64(m.last_insert_id) ||
        !r.u64(m.statement_insert_id) || !r.u64(m.found_rows) || !r.u64(row_count) || !r.bytes(m.info, 1u << 16) ||
        !r.bytes(m.sql_mode, 4096) || !r.flag(m.fk_checks) || !r.flag(m.ci_literals))
        return false;
    m.row_count = static_cast<int64_t>(row_count);
    for (auto* vars : {&m.user_vars, &m.sys_vars})
    {
        if (!r.u32(n) || n > 65536)
            return false;
        for (uint32_t i = 0; i < n; ++i)
        {
            std::string k;
            my::var_value v;
            uint8_t bits = 0;
            if (!r.bytes(k, 4096) || !r.u8(bits) || !r.bytes(v.text, 1u << 20))
                return false;
            v.known = bits & 1;
            v.null = bits & 2;
            v.number = bits & 4;
            (*vars)[std::move(k)] = std::move(v);
        }
    }
    if (!r.u32(n) || n > 65536)
        return false;
    m.pending_fks.resize(n);
    for (std::string& f : m.pending_fks)
        if (!r.bytes(f, 1u << 20))
            return false;
    m_my = std::move(m);
    m_db->set_mysql(true, m_my.sql_mode.find("ONLY_FULL_GROUP_BY") != std::string::npos);
    m_db->set_mysql_checks(m_my.fk_checks, m_my.ci_literals);
    return m_db->read_moved(r) && r.left() == 0;
}

void sql_session::reset()
{
    std::string schema = std::move(m_my.schema);
    m_my = my_state{};
    m_my.on = true;
    m_db->set_mysql(true, true);
    m_db->set_mysql_checks(true, true);
    m_db->restore_gucs(m_db->reset_gucs());
    pg::sql_error ignored;
    if (!schema.empty() && !use(schema, ignored))
        m_my.schema.clear();
}

my::var_value sql_session::my_sys_var(std::string_view scope, std::string_view name) const
{
    my::var_value v;
    if (scope != "global")
        if (const auto it = m_my.sys_vars.find(std::string(name)); it != m_my.sys_vars.end())
            return it->second;
    if (name == "autocommit")
    {
        v.known = true;
        v.null = false;
        v.number = true;
        v.text = m_my.autocommit ? "1" : "0";
        return v;
    }
    if (name == "sql_mode")
    {
        v.known = true;
        v.null = false;
        v.text = m_my.sql_mode;
        return v;
    }
    if (name == "pseudo_thread_id")
    {
        v.known = v.number = true;
        v.null = false;
        v.text = std::to_string(m_who.id);
        return v;
    }
    if (name == "last_insert_id" || name == "identity")
    {
        v.known = v.number = true;
        v.null = false;
        v.text = std::to_string(m_my.last_insert_id);
        return v;
    }
    if (const sys_default* d = sys_default_of(name))
    {
        v.known = true;
        v.null = false;
        v.number = d->number;
        v.text.assign(d->value);
    }
    return v;
}

my::dialect_context sql_session::my_context()
{
    my::dialect_context cx;
    cx.schema = m_my.schema;
    cx.user = m_who.user;
    cx.connection_id = m_who.id;
    cx.last_insert_id = m_my.last_insert_id;
    cx.found_rows = m_my.found_rows;
    cx.row_count = m_my.row_count;
    const std::string mode = upper(m_my.sql_mode);
    cx.ansi_quotes = mode.find("ANSI_QUOTES") != std::string::npos || mode.find("ANSI") == 0;
    cx.pipes_as_concat = mode.find("PIPES_AS_CONCAT") != std::string::npos;
    cx.backslash_escapes = mode.find("NO_BACKSLASH_ESCAPES") == std::string::npos;
    cx.fk_checks = m_my.fk_checks;
    cx.ci = m_my.ci_literals;
    cx.sys_var = [this](std::string_view scope, std::string_view name) { return my_sys_var(scope, name); };
    cx.user_var = [this](std::string_view name) {
        const auto it = m_my.user_vars.find(std::string(name));
        if (it != m_my.user_vars.end())
            return it->second;
        my::var_value v;
        v.known = true;   // an unset user variable is NULL
        return v;
    };
    cx.columns = [this](std::string_view schema, std::string_view table, std::vector<std::string>& out) {
        const auto cat = m_db->my_catalog();
        const db::schema_desc* sc = cat ? cat->schema(schema.empty() ? std::string_view(m_my.schema) : schema)
                                        : nullptr;
        const db::relation_desc* r = sc ? cat->relation(sc->id, table) : nullptr;
        if (!r)
            return false;
        for (const auto& c : r->columns)
            if (!c.dropped)
                out.push_back(c.name);
        return true;
    };
    cx.primary_key = [this](std::string_view schema, std::string_view table, std::vector<std::string>& out) {
        const auto cat = m_db->my_catalog();
        const db::schema_desc* sc = cat ? cat->schema(schema) : nullptr;
        const db::relation_desc* r = sc ? cat->relation(sc->id, table) : nullptr;
        const db::index_desc* pk = r ? r->primary() : nullptr;
        if (!pk)
            return;
        for (const int16_t a : pk->columns)
            for (const auto& c : r->columns)
                if (c.attnum == a)
                    out.push_back(c.name);
    };
    return cx;
}

// What one statement left for the next: ROW_COUNT(), FOUND_ROWS(), LAST_INSERT_ID() and the OK packet's insert id.
std::string sql_session::my_completed(std::string_view tag, uint64_t rows)
{
    const int64_t id = m_db->my_insert_id();
    m_my.statement_insert_id = static_cast<uint64_t>(id > 0 ? id : 0);
    if (id > 0)
        m_my.last_insert_id = static_cast<uint64_t>(id);
    m_my.info.clear();
    const size_t sp = tag.rfind(' ');
    uint64_t n = 0;
    const bool counted = sp != std::string_view::npos &&
                         std::from_chars(tag.data() + sp + 1, tag.data() + tag.size(), n).ec == std::errc{};
    if (tag.starts_with("SELECT") || tag.starts_with("SHOW") || tag.starts_with("FETCH"))
    {
        m_my.row_count = -1;
        m_my.found_rows = rows;
    }
    else if (counted && (tag.starts_with("INSERT") || tag.starts_with("UPDATE") || tag.starts_with("DELETE") ||
                         tag.starts_with("MERGE")))
    {
        // The tag counts the rows matched; MySQL's affected rows are the ones changed, unless the client asked for
        // the rows an UPDATE found.
        const uint64_t changed = m_db->my_changed();
        const bool update = tag.starts_with("UPDATE");
        const uint64_t affected = update && m_my.client_found_rows ? n : changed;
        m_my.row_count = static_cast<int64_t>(affected);
        if (update)
            m_my.info = "Rows matched: " + std::to_string(n) + "  Changed: " + std::to_string(changed) + "  Warnings: 0";
        return std::string(tag.substr(0, sp + 1)) + std::to_string(affected);
    }
    else
        m_my.row_count = 0;
    return std::string(tag);
}

// A system variable's new value, as SET gives it; false with `err` for one refused.
bool sql_session::my_set_sys(const std::string& name, const my::var_value& v, pg::sql_error& err)
{
    // The connection's collation: what string constants compare by, a _ci one without case or accents.
    const auto collation = [this](std::string c) {
        m_my.ci_literals = !c.ends_with("_bin") && c != "binary" && !c.ends_with("_cs") && !c.ends_with("_as_cs");
        m_db->set_mysql_checks(m_my.fk_checks, m_my.ci_literals);
        my::var_value cv;
        cv.known = true;
        cv.null = false;
        cv.text = std::move(c);
        m_my.sys_vars["collation_connection"] = std::move(cv);
    };
    if (name == "names")
    {
        // SET NAMES cs [COLLATE c]: the character set's default collation, unless one is named.
        std::string cs = lower(v.text), coll;
        if (const size_t sp = cs.find(" collate "); sp != std::string::npos)
        {
            coll = cs.substr(sp + 9);
            cs.resize(sp);
        }
        my::var_value csv = v;
        csv.text = cs;
        for (const char* n : {"character_set_client", "character_set_connection", "character_set_results"})
            m_my.sys_vars[n] = csv;
        if (coll.empty())
            coll = cs == "utf8mb4" ? "utf8mb4_0900_ai_ci"
                   : cs == "utf8" || cs == "utf8mb3" ? "utf8mb3_general_ci"
                   : cs == "latin1" ? "latin1_swedish_ci"
                   : cs == "binary" ? "binary"
                   : cs == "ascii" ? "ascii_general_ci"
                                   : cs + "_general_ci";
        collation(std::move(coll));
        return true;
    }
    if (name == "collation_connection")
    {
        collation(lower(v.text));
        return true;
    }
    if (name == "foreign_key_checks")
    {
        m_my.fk_checks = truthy(v);
        m_db->set_mysql_checks(m_my.fk_checks, m_my.ci_literals);
        m_my.sys_vars[name] = v;
        if (m_my.fk_checks)
            my_retry_fks();
        return true;
    }
    if (name == "autocommit")
    {
        const bool on = truthy(v);
        // Turning autocommit on commits the transaction open, as MySQL does.
        if (on && !m_my.autocommit && m_db->tx_status() != 'I')
        {
            my_chain::step c;
            c.r = my_chain::role::helper;
            c.sql = "COMMIT";
            m_chain->steps.push_front(std::move(c));
        }
        m_my.autocommit = on;
        return true;
    }
    if (name == "sql_mode")
    {
        m_my.sql_mode = v.null ? std::string() : upper(v.text);
        m_db->set_mysql(true, m_my.sql_mode.find("ONLY_FULL_GROUP_BY") != std::string::npos);
        return true;
    }
    if (name == "time_zone")
    {
        std::string z = v.text;
        if (upper(z) == "SYSTEM")
            z = "UTC";
        else if (z.size() == 6 && (z[0] == '+' || z[0] == '-') && z[3] == ':')
        {
            // An offset is hours east of UTC, as Postgres' SET TIME ZONE 5.5 reads a number.
            const int h = std::atoi(z.substr(1, 2).c_str()), mi = std::atoi(z.substr(4, 2).c_str());
            z = (z[0] == '-' ? "-" : "") + std::to_string(h) + "." + std::to_string(mi * 100 / 60 / 10) +
                std::to_string(mi * 100 / 60 % 10);
        }
        if (const db::db_error e = m_db->set_guc("timezone", z); !e.sqlstate.empty())
        {
            err = my_code(1298, "HY000", "Unknown or incorrect time zone: '" + v.text + "'");
            return false;
        }
    }
    else if (name == "transaction_isolation" || name == "tx_isolation")
    {
        std::string l = lower(v.text);
        std::replace(l.begin(), l.end(), '-', ' ');
        if (const db::db_error e = m_db->set_guc("default_transaction_isolation", l); !e.sqlstate.empty())
        {
            err = my_code(1231, "42000", "Variable '" + name + "' can't be set to the value of '" + v.text + "'");
            return false;
        }
    }
    else if (name == "max_execution_time")
    {
        if (const db::db_error e = m_db->set_guc("statement_timeout", v.text); !e.sqlstate.empty())
        {
            err = my_code(1231, "42000", "Variable '" + name + "' can't be set to the value of '" + v.text + "'");
            return false;
        }
    }
    else if (name == "socketley_debug_move")
    {
        // Postgres' socketley.debug_move, under a name MySQL's SET can say.
        if (const db::db_error e = m_db->set_guc("socketley.debug_move", v.text); !e.sqlstate.empty())
        {
            err = my_code(1231, "42000", "Variable '" + name + "' can't be set to the value of '" + v.text + "'");
            return false;
        }
    }
    else if (!sys_default_of(name) && name != "pseudo_thread_id")
    {
        err = my_code(1193, "HY000", "Unknown system variable '" + name + "'");
        return false;
    }
    m_my.sys_vars[name] = v;
    return true;
}

// The kept foreign keys, each tried again after what runs now; one whose table is still missing is kept again.
void sql_session::my_retry_fks()
{
    if (m_my.pending_fks.empty() || !m_chain)
        return;
    std::vector<std::string> fks = std::move(m_my.pending_fks);
    m_my.pending_fks.clear();
    auto at = m_chain->steps.begin();
    for (std::string& f : fks)
    {
        my_chain::step s;
        s.r = my_chain::role::helper;
        s.sql = std::move(f);
        s.pending_ok = true;
        at = std::next(m_chain->steps.insert(at, std::move(s)));
    }
}

// The foreign keys of other tables that reference `tables`, kept as their ALTER TABLE to be made again.
void sql_session::my_foreign_key(const my::translated& t, std::string& sql, std::string& index_sql)
{
    const auto cat = m_db->my_catalog();
    const std::string& schema = t.table_schema.empty() ? m_my.schema : t.table_schema;
    const db::schema_desc* sc = cat ? cat->schema(schema) : nullptr;
    const db::relation_desc* r = sc ? cat->relation(sc->id, t.table) : nullptr;
    const auto fold = [](std::string_view a, std::string_view b) {
        return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
                   return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
               });
    };
    if (t.fk_unnamed)
    {
        // The next of InnoDB's <table>_ibfk_<n>, past the highest the table has.
        uint64_t n = 0;
        const std::string prefix = t.table + "_ibfk_";
        for (const db::constraint_desc& k : r ? r->constraints : std::vector<db::constraint_desc>{})
            if (k.name.size() > prefix.size() && fold(std::string_view(k.name).substr(0, prefix.size()), prefix) &&
                k.name.find_first_not_of("0123456789", prefix.size()) == std::string::npos)
                n = std::max<uint64_t>(n, std::strtoull(k.name.c_str() + prefix.size(), nullptr, 10));
        if (const size_t at = sql.find('\x03'); at != std::string::npos)
            sql.replace(at, 1, ident(prefix + std::to_string(n + 1)));
    }
    if (!r || t.fk_index.empty())
        return;
    // InnoDB indexes a foreign key's columns where no key starts with them.
    std::vector<const db::column_desc*> cols;
    for (const std::string& c : t.fk_columns)
    {
        const db::column_desc* d = nullptr;
        for (const auto& col : r->columns)
            if (!col.dropped && fold(col.name, c))
                d = &col;
        if (!d)
            return;
        cols.push_back(d);
    }
    for (const db::index_desc& ix : r->indexes)
    {
        bool starts = ix.columns.size() >= cols.size();
        for (size_t i = 0; starts && i < cols.size(); ++i)
            starts = ix.columns[i] == cols[i]->attnum;
        if (!starts)
            continue;
        // The index an unnamed foreign key made for these columns takes the name of a named one over them.
        const bool made = !t.fk_unnamed && ix.columns.size() == cols.size() && !ix.unique && !ix.primary &&
                          mysql_index_name(*r, ix) == cols[0]->name &&
                          std::any_of(r->constraints.begin(), r->constraints.end(), [&ix](const db::constraint_desc& k) {
                              return k.k == db::constraint_desc::kind::foreign && k.columns == ix.columns;
                          });
        if (made)
            index_sql = "ALTER INDEX " + ident(schema) + "." + ident(ix.name) + " RENAME TO " +
                        ident(t.table + "." + t.fk_index);
        return;
    }
    std::string list;
    for (const db::column_desc* c : cols)
        list += (list.empty() ? "" : ", ") + ident(c->name);
    index_sql = "CREATE INDEX " + ident(t.table + "." + t.fk_index) + " ON " + ident(schema) + "." + ident(t.table) +
                " (" + list + ")";
}

void sql_session::my_keep_fks(const std::vector<std::pair<std::string, std::string>>& tables)
{
    const auto cat = m_db->my_catalog();
    if (!cat)
        return;
    for (const auto& [schema, table] : tables)
    {
        const db::schema_desc* sc = cat->schema(schema.empty() ? std::string_view(m_my.schema) : schema);
        const db::relation_desc* r = sc ? cat->relation(sc->id, table) : nullptr;
        if (!r)
            continue;
        for (const db::relation_desc* child : cat->referencing(r->id))
        {
            const db::schema_desc* cs = cat->schema(child->schema);
            if (child->id == r->id || !cs)
                continue;
            for (const db::constraint_desc& k : child->constraints)
                if (k.k == db::constraint_desc::kind::foreign && k.ref_relation == r->id)
                    m_my.pending_fks.push_back("ALTER TABLE " + ident(cs->name) + "." + ident(child->name) +
                                               " ADD CONSTRAINT " + ident(k.name) + " " +
                                               db::constraint_definition(*cat, *child, k) + " NOT VALID");
        }
    }
}

// A refusal as MySQL words it where that needs the catalog: a foreign key's (1451, 1452) and DROP TABLE's (3730).
void sql_session::my_error_text(pg::sql_error& e)
{
    const auto quoted = [](const std::string& m, size_t from) {
        const size_t a = m.find('"', from), b = a == std::string::npos ? a : m.find('"', a + 1);
        return b == std::string::npos ? std::string() : m.substr(a + 1, b - a - 1);
    };
    const auto cat = m_db->my_catalog();
    const db::schema_desc* sc = cat ? cat->schema(m_my.schema) : nullptr;
    if (!sc)
        return;
    if (e.sqlstate == "23503")
    {
        // `insert or update on table "c" violates foreign key constraint "k"`, or `update or delete on table "p"
        // violates foreign key constraint "k" on table "c"`.
        const bool parent = e.message.starts_with("update or delete");
        const std::string first = quoted(e.message, 0);
        const size_t kat = e.message.find("constraint \"");
        const std::string key = kat == std::string::npos ? std::string() : quoted(e.message, kat);
        const size_t on = e.message.find("\" on table \"", kat == std::string::npos ? 0 : kat);
        const std::string child_name = parent ? (on == std::string::npos ? std::string() : quoted(e.message, on + 1))
                                              : first;
        const db::relation_desc* child = cat->relation(sc->id, child_name);
        if (!child)
            return;
        for (const db::constraint_desc& k : child->constraints)
        {
            if (k.k != db::constraint_desc::kind::foreign || k.name != key)
                continue;
            const std::string d = "(" + backtick(m_my.schema) + "." + backtick(child->name) + ", " +
                                  foreign_key_text(*cat, *child, k);
            e = my_code(parent ? 1451 : 1452, "23000",
                        std::string(parent ? "Cannot delete or update a parent row" : "Cannot add or update a child row") +
                            ": a foreign key constraint fails " + d + ")");
            return;
        }
    }
    else if (e.sqlstate == "2BP01" && e.message.starts_with("cannot drop table "))
    {
        // DETAIL: constraint k on table c depends on table p
        const std::string& d = e.detail;
        const size_t on = d.find(" on table "), dep = d.find(" depends on table ");
        if (!d.starts_with("constraint ") || on == std::string::npos || dep == std::string::npos || dep < on)
            return;
        const std::string key = d.substr(11, on - 11), child = d.substr(on + 10, dep - on - 10);
        const std::string parent = d.substr(dep + 18, d.find('\n', dep) - dep - 18);
        e = my_code(3730, "HY000", "Cannot drop table '" + parent + "' referenced by a foreign key constraint '" + key +
                                       "' on table '" + child + "'.");
    }
}

// A statement answered without one of the database's: its OK, as MySQL's SET and USE give.
void sql_session::my_done(my_chain& c, std::string_view tag)
{
    my_completed(tag, 0);
    c.reported_any = true;
    c.to->complete(tag);
}

void sql_session::my_plan(const my::translated& t)
{
    using role = my_chain::role;
    my_chain& c = *m_chain;
    const auto fail = [&c](pg::sql_error e) {
        my_chain::step f;
        f.r = role::call;
        f.then = [&c, e = std::move(e)] { c.error(e); };
        c.steps.push_back(std::move(f));
    };
    switch (t.a)
    {
    case my::action::use:
    {
        pg::sql_error e;
        if (!use(t.name, e))
            return fail(e);
        my_chain::step d;
        d.r = role::call;
        d.then = [this, &c] {
            my_done(c, "USE");
        };
        c.steps.push_back(std::move(d));
        return;
    }
    case my::action::set:
    {
        for (const my::set_item& it : t.sets)
        {
            my::var_value v;
            const bool lit = it.expr.empty() || literal_value(it.expr, v);
            const auto apply = [this, &c, it](my::var_value v) {
                if (it.s == my::set_item::scope::user)
                {
                    m_my.user_vars[it.name] = std::move(v);
                    return;
                }
                if (it.expr.empty())
                {
                    m_my.sys_vars.erase(it.name);
                    if (it.name == "autocommit")
                        m_my.autocommit = true;
                    else if (it.name == "sql_mode")
                    {
                        m_my.sql_mode = my_state{}.sql_mode;
                        m_db->set_mysql(true, true);
                    }
                    return;
                }
                pg::sql_error e;
                if (!my_set_sys(it.name, v, e))
                    c.error(e);
            };
            my_chain::step s;
            if (lit)
            {
                s.r = role::call;
                s.then = [apply, v] { apply(v); };
            }
            else
            {
                s.r = role::capture;
                s.sql = "SELECT " + it.expr;
                s.then = [apply, &c] {
                    my::var_value v;
                    v.known = true;
                    if (!c.captured.empty() && c.captured[0])
                    {
                        v.null = false;
                        v.text = *c.captured[0];
                    }
                    apply(std::move(v));
                };
            }
            c.steps.push_back(std::move(s));
        }
        my_chain::step d;
        d.r = role::call;
        d.then = [this, &c] { my_done(c, "SET"); };
        c.steps.push_back(std::move(d));
        return;
    }
    case my::action::kill:
    {
        my_chain::step k;
        k.r = role::wait;
        k.ask = [this, id = t.id, q = t.query_only](std::function<void(bool)> answer) {
            m_run.kill_anywhere(static_cast<uint32_t>(id), m_who.user, q, std::move(answer));
        };
        k.answered = [this, &c, id = t.id](bool found) {
            if (!found)
                return c.error(my_code(1094, "HY000", "Unknown thread id: " + std::to_string(id)));
            my_done(c, "KILL");
        };
        c.steps.push_back(std::move(k));
        return;
    }
    case my::action::show:
    {
        std::string sql;
        pg::sql_error e;
        if (!my_show_sql(t.show, sql, e))
            return fail(e);
        my_chain::step s;
        s.sql = std::move(sql);
        c.steps.push_back(std::move(s));
        return;
    }
    case my::action::sql:
        break;
    }
    const char tx = m_db->tx_status();
    const bool control = transaction_control(t.sql);
    bool in_tx = tx != 'I';
    if (t.ddl && in_tx)
    {
        // DDL commits the transaction around it first, as MySQL's does.
        my_chain::step cm;
        cm.r = role::helper;
        cm.sql = "COMMIT";
        c.steps.push_back(std::move(cm));
        in_tx = false;
    }
    else if (!t.ddl && !control && !m_my.autocommit && !in_tx)
    {
        my_chain::step b;
        b.r = role::helper;
        b.sql = "BEGIN";
        c.steps.push_back(std::move(b));
        in_tx = true;
    }
    if (!t.domains.empty())
    {
        // The types Postgres has no name for, made the first time a table declares them.
        const auto cat = m_db->my_catalog();
        const db::schema_desc* sc = cat ? cat->schema("mysql") : nullptr;
        if (!sc)
        {
            my_chain::step s;
            s.r = role::helper;
            s.exists_ok = true;
            s.sql = "CREATE SCHEMA mysql";
            c.steps.push_back(std::move(s));
        }
        std::vector<std::string_view> made;
        for (const my::type_domain& d : t.domains)
        {
            if ((sc && cat->domain(sc->id, d.name)) || std::find(made.begin(), made.end(), d.name) != made.end())
                continue;
            made.push_back(d.name);
            my_chain::step s;
            s.r = role::helper;
            s.exists_ok = true;
            s.sql = "CREATE DOMAIN mysql." + ident(d.name) + " AS " + d.base +
                    (d.check.empty() ? std::string() : " CHECK (" + d.check + ")");
            c.steps.push_back(std::move(s));
        }
    }
    const bool guard = in_tx && !t.ddl && !control;
    if (guard)
    {
        // Taken and released as calls: as statements they cost two of them more per statement (W5).
        my_chain::step sp;
        sp.r = role::call;
        sp.aside = true;
        sp.then = [this, &c] { c.savepoint = m_db->savepoint("socketley_my").sqlstate.empty(); };
        c.steps.push_back(std::move(sp));
    }
    if (t.late)
    {
        my_chain::step v;
        v.r = role::call;
        v.then = [this] {
            if (!m_db->set_guc("socketley_my.last_insert_id", std::to_string(m_my.last_insert_id)).sqlstate.empty() ||
                !m_db->set_guc("socketley_my.found_rows", std::to_string(m_my.found_rows)).sqlstate.empty() ||
                !m_db->set_guc("socketley_my.row_count", std::to_string(m_my.row_count)).sqlstate.empty())
            {
            }
        };
        c.steps.push_back(std::move(v));
    }
    if (!t.drops.empty())
    {
        // The foreign keys that reference a table DROP TABLE takes with foreign_key_checks off, to be made again.
        my_chain::step k;
        k.r = role::call;
        k.then = [this, &t] { my_keep_fks(t.drops); };
        c.steps.push_back(std::move(k));
    }
    my_chain::step m;
    m.sql = t.sql;
    std::string fk_index;
    if (!t.fk_columns.empty())
        my_foreign_key(t, m.sql, fk_index);
    m.report = t.report;
    m.piece = &t;
    m.pending_ok = t.fk_pending;
    const bool kept = t.discard || !t.into.empty();
    if (kept)
    {
        // DO's values are dropped; SELECT ... INTO's one row goes to its variables, none leaving them as they were.
        m.r = role::capture;
        m.then = [this, &c, &t] {
            if (!t.into.empty())
            {
                if (c.captured_rows && c.captured.size() != t.into.size())
                    return c.error(my_code(1222, "21000", "The used SELECT statements have a different number of columns"));
                // The first row is assigned even when more follow, as MySQL's is before its refusal.
                for (size_t i = 0; c.captured_rows && i < t.into.size(); ++i)
                {
                    my::var_value v;
                    v.known = true;
                    if (c.captured[i])
                    {
                        v.null = false;
                        v.text = *c.captured[i];
                    }
                    m_my.user_vars[t.into[i]] = std::move(v);
                }
                if (c.captured_rows > 1)
                    return c.error(my_code(1172, "42000", "Result consisted of more than one row"));
            }
            my_done(c, t.discard ? "DO" : "SELECT 1");
        };
    }
    c.steps.push_back(std::move(m));
    if (!fk_index.empty())
    {
        my_chain::step ix;
        ix.r = role::helper;
        ix.sql = std::move(fk_index);
        c.steps.push_back(std::move(ix));
    }
    if (guard)
    {
        my_chain::step rl;
        rl.r = role::call;
        rl.aside = true;
        rl.then = [this, &c] {
            if (c.savepoint && !m_db->release("socketley_my").sqlstate.empty())
            {
            }
            c.savepoint = false;
        };
        c.steps.push_back(std::move(rl));
    }
    if (t.ddl && (t.sql.starts_with("CREATE TABLE") || t.sql.starts_with("CREATE TEMPORARY TABLE")))
    {
        // A table made may be the one a kept foreign key waits for.
        my_chain::step r;
        r.r = role::call;
        r.then = [this] { my_retry_fks(); };
        c.steps.push_back(std::move(r));
    }
    if (t.found_rows && !t.count_sql.empty())
    {
        my_chain::step n;
        n.r = role::capture;
        n.sql = t.count_sql;
        n.then = [this, &c] {
            uint64_t v = 0;
            if (!c.captured.empty() && c.captured[0])
                std::from_chars(c.captured[0]->data(), c.captured[0]->data() + c.captured[0]->size(), v);
            m_my.found_rows = v;
        };
        c.steps.push_back(std::move(n));
    }
}

void sql_session::my_start(pg::result_sink& sink, std::string text, std::vector<my::translated> pieces,
                           std::optional<pg::sql_error> pending)
{
    m_chain.reset(new my_chain(*this));
    m_chain_done = false;
    m_chain->to = &sink;
    m_chain->text = std::move(text);
    m_chain->pieces = std::move(pieces);
    m_chain->pending = std::move(pending);
    m_chain->drive();
}

void sql_session::my_run(std::string_view sql, pg::result_sink& sink)
{
    pg::sql_error why;
    if (!judged(sql, why))
    {
        sink.error(why);
        sink.finished();
        return;
    }
    // The translation reads the catalog: on a mirror it is the owner's as of now.
    m_engine->mirror_refresh();
    std::vector<my::translated> pieces;
    const bool translated = my::translate(sql, my_context(), pieces, why);
    if (!translated && pieces.empty())
    {
        pg::result_sink& out = begin(sql, sink);
        out.error(why);
        out.finished();
        return;
    }
    if (pieces.empty())
    {
        pg::result_sink& out = begin(sql, sink);
        out.empty();
        out.finished();
        return;
    }
    my_start(begin(sql, sink), std::string(sql), std::move(pieces),
             translated ? std::nullopt : std::optional<pg::sql_error>(std::move(why)));
}

bool sql_session::my_prepare(std::string_view name, std::string_view sql, std::span<const uint32_t> types,
                             pg::statement_shape& out, pg::sql_error& err)
{
    std::vector<my::translated> pieces;
    if (!my::translate(sql, my_context(), pieces, err))
        return false;
    if (pieces.size() != 1 || pieces[0].a != my::action::sql || !pieces[0].report)
    {
        err = my_code(1295, "HY000", "This command is not supported in the prepared statement protocol yet");
        return false;
    }
    if (!m_db->prepare(name, pieces[0].sql, types, out, err))
    {
        if (err.position)
            err.position = my::source_position(pieces[0], sql, err.position);
        return false;
    }
    auto& p = m_my.prepared[std::string(name)];
    p.piece = std::move(pieces[0]);
    p.text.assign(sql);
    return true;
}

void sql_session::my_execute(std::string_view portal, pg::result_sink& sink)
{
    const auto pit = m_my.portals.find(std::string(portal));
    const my_state::prepared_of* p = nullptr;
    if (pit != m_my.portals.end())
        if (const auto it = m_my.prepared.find(pit->second); it != m_my.prepared.end())
            p = &it->second;
    // The execution runs as its statement's text would, with the portal in the statement's place.
    std::vector<my::translated> pieces(1);
    if (p)
        pieces[0] = p->piece;
    pieces[0].a = my::action::sql;
    pieces[0].report = true;
    m_chain.reset(new my_chain(*this));
    m_chain_done = false;
    m_chain->to = &begin({}, sink);
    m_chain->text = p ? p->text : std::string();
    m_chain->pieces = std::move(pieces);
    // my_plan makes the statement's steps; its main step becomes the portal's execution.
    my_plan(m_chain->pieces[0]);
    m_chain->next_piece = 1;
    for (auto& s : m_chain->steps)
        if (s.r == my_chain::role::main)
        {
            s.sql.assign(portal);
            s.portal = true;
        }
    m_chain->drive();
}

// A SHOW as a query over a table of its answer, so its WHERE and its LIKE run as any other condition does.
bool sql_session::my_show_sql(const my::show_what& w, std::string& sql, pg::sql_error& err)
{
    using K = my::show_what::kind;
    std::vector<std::string> names;
    std::vector<std::vector<std::optional<std::string>>> rows;
    const auto cat = m_db->my_catalog();
    const std::string schema = w.schema.empty() ? m_my.schema : w.schema;
    std::string auto_seq;   // SHOW CREATE TABLE's AUTO_INCREMENT: the sequence its value comes from
    const auto need_schema = [&]() -> const db::schema_desc* {
        if (schema.empty())
        {
            err = my_code(1046, "3D000", "No database selected");
            return nullptr;
        }
        const db::schema_desc* sc = cat ? cat->schema(schema) : nullptr;
        if (!sc || schema == "public")
            err = my_code(1049, "42000", "Unknown database '" + schema + "'");
        return sc && schema != "public" ? sc : nullptr;
    };
    const auto need_table = [&]() -> const db::relation_desc* {
        const db::schema_desc* sc = need_schema();
        if (!sc)
            return nullptr;
        const db::relation_desc* r = cat->relation(sc->id, w.table);
        if (!r || (r->k != db::relation_desc::kind::table && r->k != db::relation_desc::kind::view))
        {
            err = my_code(1146, "42S02", "Table '" + schema + "." + w.table + "' doesn't exist");
            return nullptr;
        }
        return r;
    };
    const auto like_ok = [&](std::string_view s, bool fold) { return !w.has_like || like(w.like, s, fold); };
    const auto user_schema = [](std::string_view n) {
        return n != "public" && !n.starts_with("pg_") && n != "information_schema";
    };
    switch (w.k)
    {
    case K::databases:
        names = {w.has_like ? "Database (" + w.like + ")" : std::string("Database")};
        if (like_ok("information_schema", true))
            rows.push_back({std::string("information_schema")});
        if (cat)
            for (const auto& sc : cat->schemas())
                if (user_schema(sc.name) && like_ok(sc.name, false))
                    rows.push_back({sc.name});
        std::sort(rows.begin(), rows.end());
        break;
    case K::tables:
    {
        const db::schema_desc* sc = need_schema();
        if (!sc)
            return false;
        names = {"Tables_in_" + schema + (w.has_like ? " (" + w.like + ")" : std::string())};
        if (w.full)
            names.push_back("Table_type");
        for (const auto& r : cat->relations())
            if (r->schema == sc->id && !r->temporary &&
                (r->k == db::relation_desc::kind::table || r->k == db::relation_desc::kind::view) &&
                like_ok(r->name, false))
            {
                rows.push_back({r->name});
                if (w.full)
                    rows.back().push_back(std::string(r->k == db::relation_desc::kind::view ? "VIEW" : "BASE TABLE"));
            }
        std::sort(rows.begin(), rows.end());
        break;
    }
    case K::columns:
    {
        const db::relation_desc* r = need_table();
        if (!r)
            return false;
        names = w.full ? std::vector<std::string>{"Field", "Type", "Collation", "Null", "Key", "Default", "Extra",
                                                  "Privileges", "Comment"}
                       : std::vector<std::string>{"Field", "Type", "Null", "Key", "Default", "Extra"};
        for (const auto& col : r->columns)
        {
            if (col.dropped || !like_ok(col.name, true) || (!w.column.empty() && lower(col.name) != lower(w.column)))
                continue;
            std::string key;
            for (const auto& ix : r->indexes)
            {
                if (ix.columns.empty() || ix.columns[0] != col.attnum)
                    continue;
                const std::string k = ix.primary ? "PRI" : ix.unique && ix.columns.size() == 1 ? "UNI" : "MUL";
                if (key.empty() || k == "PRI" || (k == "UNI" && key == "MUL"))
                    key = k;
            }
            bool generated = false;
            const auto def = mysql_default(col, generated);
            std::string extra = col.ident != db::column_desc::identity::none ? "auto_increment"
                                : generated                                 ? "DEFAULT_GENERATED"
                                                                            : "";
            if (col.on_update_sql)
                extra += (extra.empty() ? "on update " : " on update ") + now_text(*col.on_update_sql);
            const bool bin_text = col.type.oid == 25 || col.type.oid == 1043 || col.type.oid == 1042;
            std::vector<std::optional<std::string>> row{col.name, column_type_text(*cat, col)};
            if (w.full)
                row.push_back(col.type.oid == db::types::text_ai_ci ? std::optional<std::string>("utf8mb4_0900_ai_ci")
                              : bin_text                            ? std::optional<std::string>("utf8mb4_bin")
                                                                    : std::nullopt);
            row.push_back(std::string(col.not_null ? "NO" : "YES"));
            row.push_back(key);
            row.push_back(def);
            row.push_back(extra);
            if (w.full)
            {
                row.push_back(std::string("select,insert,update,references"));
                row.push_back(std::string());
            }
            rows.push_back(std::move(row));
        }
        break;
    }
    case K::index:
    {
        const db::relation_desc* r = need_table();
        if (!r)
            return false;
        names = {"Table", "Non_unique", "Key_name", "Seq_in_index", "Column_name", "Collation", "Cardinality",
                 "Sub_part", "Packed", "Null", "Index_type", "Comment", "Index_comment", "Visible", "Expression"};
        // Cardinality: the distinct values of each leading part, from ANALYZE's figures; 0 before any.
        const db::table_stats* st = cat->statistics(r->id);
        const double table_rows = st && st->rows >= 0 ? st->rows : 0;
        for (const auto& ix : r->indexes)
        {
            double prefix = 1;
            for (size_t i = 0; i < ix.columns.size(); ++i)
            {
                const db::column_desc* col = nullptr;
                for (const auto& cd : r->columns)
                    if (cd.attnum == ix.columns[i])
                        col = &cd;
                prefix = std::min(table_rows, prefix * (st && col ? db::distinct_values(*st, static_cast<uint16_t>(col->attnum - 1)) : table_rows));
                const double card = (ix.unique || ix.primary) && i + 1 == ix.columns.size() ? table_rows : prefix;
                rows.push_back({r->name, std::string(ix.unique || ix.primary ? "0" : "1"), mysql_index_name(*r, ix),
                                std::to_string(i + 1),
                                col ? std::optional<std::string>(col->name) : std::nullopt,
                                std::string(i < ix.desc.size() && ix.desc[i] ? "D" : "A"),
                                std::to_string(static_cast<int64_t>(std::llround(card))),
                                std::nullopt, std::nullopt,
                                std::string(col && !col->not_null ? "YES" : ""), std::string("BTREE"), std::string(),
                                std::string(), std::string("YES"),
                                col || i >= ix.exprs.size() ? std::nullopt : std::optional<std::string>(ix.exprs[i])});
            }
        }
        break;
    }
    case K::create_table:
    case K::create_view:
    {
        const db::relation_desc* r = need_table();
        if (!r)
            return false;
        if (r->k == db::relation_desc::kind::view)
        {
            names = {"View", "Create View", "character_set_client", "collation_connection"};
            rows.push_back({r->name, "CREATE ALGORITHM=UNDEFINED DEFINER=" + backtick(r->owner) +
                                         "@`%` SQL SECURITY DEFINER VIEW " + backtick(r->name) + " AS " + r->view_sql,
                            std::string("utf8mb4"), std::string("utf8mb4_0900_ai_ci")});
            break;
        }
        std::string d = "CREATE TABLE " + backtick(r->name) + " (\n";
        bool first = true;
        for (const auto& col : r->columns)
        {
            if (col.dropped)
                continue;
            if (!first)
                d += ",\n";
            first = false;
            d += "  " + backtick(col.name) + " " + column_type_text(*cat, col);
            if (col.not_null)
                d += " NOT NULL";
            else if (col.type.oid == 1184)
                d += " NULL";   // a TIMESTAMP says it may be NULL, as MySQL's own were NOT NULL by default once
            bool generated = false;
            if (const auto def = mysql_default(col, generated))
                d += " DEFAULT " + (generated ? *def : literal(*def));
            else if (!col.not_null && col.ident == db::column_desc::identity::none)
                d += " DEFAULT NULL";
            if (col.on_update_sql)
                d += " ON UPDATE " + now_text(*col.on_update_sql);
            if (col.ident != db::column_desc::identity::none)
                d += " AUTO_INCREMENT";
        }
        // The primary key first, then the unique ones, as MySQL lists them.
        std::vector<const db::index_desc*> keys;
        for (const auto& ix : r->indexes)
            keys.push_back(&ix);
        std::stable_sort(keys.begin(), keys.end(), [](const auto* x, const auto* y) {
            return (x->primary ? 0 : x->unique ? 1 : 2) < (y->primary ? 0 : y->unique ? 1 : 2);
        });
        for (const db::index_desc* k : keys)
        {
            const db::index_desc& ix = *k;
            d += ",\n  ";
            d += ix.primary ? "PRIMARY KEY" : ix.unique ? "UNIQUE KEY " + backtick(mysql_index_name(*r, ix))
                                                        : "KEY " + backtick(mysql_index_name(*r, ix));
            d += " (";
            for (size_t i = 0; i < ix.columns.size(); ++i)
            {
                if (i)
                    d += ',';
                for (const auto& cd : r->columns)
                    if (cd.attnum == ix.columns[i])
                        d += backtick(cd.name);
            }
            d += ")";
        }
        std::vector<std::string> fks;
        for (const db::constraint_desc& k : r->constraints)
            if (k.k == db::constraint_desc::kind::foreign)
                fks.push_back(foreign_key_text(*cat, *r, k));
        std::sort(fks.begin(), fks.end());
        for (const std::string& k : fks)
            d += ",\n  " + k;
        d += "\n) ENGINE=InnoDB";
        // AUTO_INCREMENT=<next> where the counter is past 1: read from its sequence by the query, marked 0x04 here.
        for (const auto& col : r->columns)
            if (col.ident != db::column_desc::identity::none && !col.dropped && col.default_sql)
                if (const size_t a = col.default_sql->find('\''), b = col.default_sql->rfind('\'');
                    a != std::string::npos && b > a)
                {
                    auto_seq = col.default_sql->substr(a + 1, b - a - 1);
                    d += '\x04';
                }
        d += " DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci";
        names = {"Table", "Create Table"};
        rows.push_back({r->name, d});
        break;
    }
    case K::create_database:
    {
        const db::schema_desc* sc = need_schema();
        if (!sc)
            return false;
        names = {"Database", "Create Database"};
        rows.push_back({schema, "CREATE DATABASE " + backtick(schema) +
                                    " /*!40100 DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci */ "
                                    "/*!80016 DEFAULT ENCRYPTION='N' */"});
        break;
    }
    case K::variables:
    {
        names = {"Variable_name", "Value"};
        for (const auto& d : sys_defaults)
            if (like_ok(d.name, true))
            {
                const my::var_value v = my_sys_var(w.global ? "global" : "session", d.name);
                rows.push_back({std::string(d.name), v.null ? std::nullopt : std::optional<std::string>(v.text)});
            }
        break;
    }
    case K::status:
        names = {"Variable_name", "Value"};
        for (const auto& [k, v] : std::initializer_list<std::pair<const char*, std::string>>{
                 {"Questions", std::to_string(m_run.counts().queries)},
                 {"Threads_connected", std::to_string(m_run.client_count())}})
            if (like_ok(k, true))
                rows.push_back({std::string(k), v});
        break;
    case K::warnings:
    case K::errors:
        names = {"Level", "Code", "Message"};
        break;
    case K::count_warnings:
        names = {"@@session.warning_count"};
        rows.push_back({std::string("0")});
        break;
    case K::count_errors:
        names = {"@@session.error_count"};
        rows.push_back({std::string("0")});
        break;
    case K::table_status:
    {
        const db::schema_desc* sc = need_schema();
        if (!sc)
            return false;
        names = {"Name", "Engine", "Version", "Row_format", "Rows", "Avg_row_length", "Data_length",
                 "Max_data_length", "Index_length", "Data_free", "Auto_increment", "Create_time", "Update_time",
                 "Check_time", "Collation", "Checksum", "Create_options", "Comment"};
        for (const auto& r : cat->relations())
            if (r->schema == sc->id && !r->temporary &&
                (r->k == db::relation_desc::kind::table || r->k == db::relation_desc::kind::view) &&
                like_ok(r->name, false))
            {
                const bool view = r->k == db::relation_desc::kind::view;
                rows.push_back({r->name, view ? std::nullopt : std::optional<std::string>("InnoDB"),
                                view ? std::nullopt : std::optional<std::string>("10"),
                                view ? std::nullopt : std::optional<std::string>("Dynamic"),
                                std::to_string(r->rows < 0 ? 0 : static_cast<uint64_t>(r->rows)), std::string("0"),
                                std::to_string(r->pages * 8192), std::string("0"), std::string("0"), std::string("0"),
                                std::nullopt, std::nullopt, std::nullopt, std::nullopt,
                                view ? std::nullopt : std::optional<std::string>("utf8mb4_0900_ai_ci"), std::nullopt,
                                std::string(), std::string(view ? "VIEW" : "")});
            }
        std::sort(rows.begin(), rows.end());
        break;
    }
    case K::processlist:
        sql = "SELECT pid AS \"Id\", usename AS \"User\", coalesce(client_addr::text, 'localhost') AS \"Host\", "
              "NULL::text AS \"db\", CASE WHEN state = 'active' THEN 'Query' ELSE 'Sleep' END AS \"Command\", "
              "0 AS \"Time\", ''::text AS \"State\", CASE WHEN state = 'active' THEN query END AS \"Info\" "
              "FROM pg_stat_activity ORDER BY pid";
        return true;
    case K::replica_status:
        names = {"Replica_IO_State", "Source_Host", "Source_User", "Source_Port", "Connect_Retry", "Source_Log_File",
                 "Read_Source_Log_Pos", "Relay_Log_File", "Relay_Log_Pos", "Relay_Source_Log_File",
                 "Replica_IO_Running", "Replica_SQL_Running", "Replicate_Do_DB", "Replicate_Ignore_DB",
                 "Replicate_Do_Table", "Replicate_Ignore_Table", "Replicate_Wild_Do_Table",
                 "Replicate_Wild_Ignore_Table", "Last_Errno", "Last_Error", "Skip_Counter", "Exec_Source_Log_Pos",
                 "Relay_Log_Space", "Until_Condition", "Until_Log_File", "Until_Log_Pos", "Source_SSL_Allowed",
                 "Source_SSL_CA_File", "Source_SSL_CA_Path", "Source_SSL_Cert", "Source_SSL_Cipher", "Source_SSL_Key",
                 "Seconds_Behind_Source", "Source_SSL_Verify_Server_Cert", "Last_IO_Errno", "Last_IO_Error",
                 "Last_SQL_Errno", "Last_SQL_Error", "Replicate_Ignore_Server_Ids", "Source_Server_Id", "Source_UUID",
                 "Source_Info_File", "SQL_Delay", "SQL_Remaining_Delay", "Replica_SQL_Running_State",
                 "Source_Retry_Count", "Source_Bind", "Last_IO_Error_Timestamp", "Last_SQL_Error_Timestamp",
                 "Source_SSL_Crl", "Source_SSL_Crlpath", "Retrieved_Gtid_Set", "Executed_Gtid_Set", "Auto_Position",
                 "Replicate_Rewrite_DB", "Channel_Name", "Source_TLS_Version", "Source_public_key_path",
                 "Get_Source_public_key", "Network_Namespace"};
        break;
    case K::engines:
        names = {"Engine", "Support", "Comment", "Transactions", "XA", "Savepoints"};
        rows.push_back({std::string("InnoDB"), std::string("DEFAULT"),
                        std::string("Supports transactions, row-level locking, and foreign keys"), std::string("YES"),
                        std::string("NO"), std::string("YES")});
        break;
    case K::collation:
        names = {"Collation", "Charset", "Id", "Default", "Compiled", "Sortlen", "Pad_attribute"};
        for (const auto& [n, cs, id, def] : std::initializer_list<std::tuple<const char*, const char*, const char*, bool>>{
                 {"binary", "binary", "63", true},
                 {"utf8mb4_0900_ai_ci", "utf8mb4", "255", true},
                 {"utf8mb4_0900_bin", "utf8mb4", "309", false},
                 {"utf8mb4_bin", "utf8mb4", "46", false},
                 {"utf8mb4_general_ci", "utf8mb4", "45", false},
                 {"utf8mb4_unicode_520_ci", "utf8mb4", "246", false},
                 {"utf8mb4_unicode_ci", "utf8mb4", "224", false}})
            if (like_ok(n, true))
                rows.push_back({std::string(n), std::string(cs), std::string(id), std::string(def ? "Yes" : ""),
                                std::string("Yes"), std::string("0"), std::string("NO PAD")});
        break;
    case K::charset:
        names = {"Charset", "Description", "Default collation", "Maxlen"};
        for (const auto& [n, d, c, l] : std::initializer_list<std::tuple<const char*, const char*, const char*, const char*>>{
                 {"ascii", "US ASCII", "ascii_general_ci", "1"},
                 {"binary", "Binary pseudo charset", "binary", "1"},
                 {"latin1", "cp1252 West European", "latin1_swedish_ci", "1"},
                 {"utf8mb3", "UTF-8 Unicode", "utf8mb3_general_ci", "3"},
                 {"utf8mb4", "UTF-8 Unicode", "utf8mb4_0900_ai_ci", "4"}})
            if (like_ok(n, true))
                rows.push_back({std::string(n), std::string(d), std::string(c), std::string(l)});
        break;
    case K::grants:
        names = {"Grants for " + m_who.user + "@%"};
        rows.push_back({"GRANT ALL PRIVILEGES ON *.* TO " + backtick(m_who.user) + "@`%`"});
        break;
    case K::triggers:
        names = {"Trigger", "Event", "Table", "Statement", "Timing", "Created", "sql_mode", "Definer",
                 "character_set_client", "collation_connection", "Database Collation"};
        break;
    }
    sql = "SELECT * FROM (VALUES ";
    if (rows.empty())
    {
        sql += '(';
        for (size_t i = 0; i < names.size(); ++i)
            sql += i ? ", NULL::text" : "NULL::text";
        sql += ')';
    }
    for (size_t r = 0; r < rows.size(); ++r)
    {
        sql += r ? ", (" : "(";
        for (size_t i = 0; i < names.size(); ++i)
        {
            if (i)
                sql += ", ";
            const auto& v = i < rows[r].size() ? rows[r][i] : std::nullopt;
            if (v && !auto_seq.empty() && v->find('\x04') != std::string::npos)
                sql += "replace(" + literal(*v) + ", chr(4), (SELECT CASE WHEN n > 1 THEN ' AUTO_INCREMENT=' || n "
                       "ELSE '' END FROM (SELECT CASE WHEN is_called THEN last_value + 1 ELSE last_value END AS n FROM " +
                       auto_seq + ") s))";
            else
                sql += v ? literal(*v) : std::string("NULL");
            if (r == 0)
                sql += "::text";
        }
        sql += ')';
    }
    sql += ") AS t(";
    for (size_t i = 0; i < names.size(); ++i)
    {
        if (i)
            sql += ", ";
        sql += ident(names[i]);
    }
    sql += ')';
    if (rows.empty())
        sql += " WHERE false";
    else if (!w.where.empty())
        sql += " WHERE " + w.where;
    return true;
}

void sql_session::describe(const pg::column& c, my::column_def& out, std::string& names)
{
    using my::field_type;
    namespace flag = my::column_flag;
    out = my::column_def{};
    const db::relation_desc* r = nullptr;
    const db::column_desc* col = nullptr;
    std::string_view schema;
    if (c.table_oid)
        if (const auto cat = m_db->my_catalog())
        {
            r = cat->relation(c.table_oid);
            if (r)
            {
                for (const auto& cd : r->columns)
                    if (cd.attnum == static_cast<int16_t>(c.table_column))
                        col = &cd;
                if (const db::schema_desc* sc = cat->schema(r->schema))
                    schema = sc->name;
            }
        }
    // The views point into `names`, written whole before any is taken.
    names.clear();
    names.reserve(c.name.size() * 2 + (r ? r->name.size() * 2 : 0) + schema.size());
    names += c.name;
    const size_t org_at = names.size();
    if (col)
        names += col->name;
    const size_t table_at = names.size();
    if (r)
        names += r->name;
    const size_t schema_at = names.size();
    names += schema;
    const std::string_view all = names;
    out.name = all.substr(0, org_at);
    out.org_name = all.substr(org_at, table_at - org_at);
    out.table = out.org_table = all.substr(table_at, schema_at - table_at);
    out.schema = all.substr(schema_at);
    const int32_t m = c.type_mod;
    const auto number = [&](field_type t, uint32_t len) {
        out.type = t;
        out.length = len;
        out.charset = 63;
        out.flags |= flag::binary | 32768;   // NUM_FLAG
    };
    switch (c.type_oid)
    {
    case 16: number(field_type::tiny, 1); break;
    case 21: number(field_type::short_, 6); break;
    case 23:
    case 26: number(field_type::long_, 11); break;
    case 20: number(field_type::longlong, 20); break;
    case 700: number(field_type::float_, 12); out.decimals = m >= 0 && m < 31 ? static_cast<uint8_t>(m) : 31; break;
    case 701: number(field_type::double_, 22); out.decimals = m >= 0 && m < 31 ? static_cast<uint8_t>(m) : 31; break;
    case 1700:
        if (m >= 4)
        {
            const uint32_t p = static_cast<uint32_t>(((m - 4) >> 16) & 0xffff), s = static_cast<uint32_t>((m - 4) & 0xffff);
            number(field_type::newdecimal, p + (s ? 2 : 1));
            out.decimals = static_cast<uint8_t>(s);
        }
        else
        {
            number(field_type::newdecimal, 67);
            out.decimals = 30;
        }
        break;
    case 1082:
        out.type = field_type::date;
        out.length = 10;
        out.charset = 63;
        out.flags |= flag::binary;
        break;
    case 1114:
    case 1184:
        out.type = c.type_oid == 1114 ? field_type::datetime : field_type::timestamp;
        out.length = 19 + (m > 0 ? static_cast<uint32_t>(m) + 1 : 0);
        out.decimals = static_cast<uint8_t>(m > 0 ? m : 0);
        out.charset = 63;
        out.flags |= flag::binary;
        break;
    case 1083:
        out.type = field_type::time;
        out.length = 10 + (m > 0 ? static_cast<uint32_t>(m) + 1 : 0);
        out.decimals = static_cast<uint8_t>(m > 0 ? m : 0);
        out.charset = 63;
        out.flags |= flag::binary;
        break;
    case 17:
        out.type = field_type::blob;
        out.length = 4294967295u;
        out.charset = 63;
        out.flags |= flag::binary | 16;   // BLOB_FLAG
        break;
    case 114:
    case 3802:
        out.type = field_type::json;
        out.length = 4294967295u;
        out.charset = 63;
        out.flags |= flag::binary | 16;
        break;
    case 1043:
        out.type = field_type::var_string;
        out.length = m >= 4 ? static_cast<uint32_t>(m - 4) * 4 : 262140;
        out.charset = 255;
        break;
    case 1042:
        out.type = field_type::string;
        out.length = m >= 4 ? static_cast<uint32_t>(m - 4) * 4 : 4;
        out.charset = 255;
        break;
    case 25:
        // A table's text column is MySQL's LONGTEXT; an expression's text is a VARCHAR.
        out.type = col ? field_type::blob : field_type::var_string;
        out.length = col ? 4294967295u : 262140;
        out.charset = 255;
        if (col)
            out.flags |= 16;
        break;
    default:
        out.type = field_type::var_string;
        out.length = 262140;
        out.charset = 255;
        break;
    }
    // A type of schema mysql's says what Postgres' base type cannot: TINYINT, UNSIGNED, YEAR, CHAR, a TEXT, an ENUM.
    if (col && col->domain)
        if (const auto cat = m_db->my_catalog())
            if (const db::domain_desc* d = cat->domain(col->domain))
                if (const db::schema_desc* sc = cat->schema(d->schema); sc && sc->name == "mysql")
                {
                    std::string_view n = d->name;
                    if (const size_t c = n.find(" collate "); c != std::string_view::npos)
                        n = n.substr(0, c);
                    if (n.find("unsigned") != std::string_view::npos)
                        out.flags |= flag::unsigned_;
                    // A _ci CHAR(n) or VARCHAR(n) is a domain over text_ai_ci: its length is in the name alone.
                    if (n.starts_with("char(") || n.starts_with("varchar("))
                    {
                        out.type = n[0] == 'c' ? field_type::string : field_type::var_string;
                        out.length = static_cast<uint32_t>(std::strtoul(n.data() + n.find('(') + 1, nullptr, 10)) * 4;
                    }
                    if (n.starts_with("tinyint"))
                    {
                        out.type = field_type::tiny;
                        out.length = n.starts_with("tinyint(1)") ? 1 : 4;
                    }
                    else if (n.starts_with("mediumint"))
                    {
                        out.type = field_type::int24;
                        out.length = 9;
                    }
                    else if (n.starts_with("smallint"))
                        out.length = 5;
                    else if (n.starts_with("int"))
                        out.length = 10;
                    else if (n == "year")
                    {
                        out.type = field_type::year;
                        out.length = 4;
                        out.flags |= 64;   // ZEROFILL_FLAG
                    }
                    else if (n.starts_with("char("))
                        out.type = field_type::string;
                    else if (n.starts_with("binary("))
                    {
                        out.type = field_type::string;
                        out.charset = 63;
                        out.flags |= flag::binary;
                    }
                    else if (n.starts_with("varbinary("))
                    {
                        out.type = field_type::var_string;
                        out.charset = 63;
                        out.flags |= flag::binary;
                    }
                    else if (n.ends_with("text") || n.ends_with("blob"))
                    {
                        out.type = field_type::blob;
                        out.length = n.starts_with("tiny") ? 255 : n.starts_with("medium") ? 16777215 : 65535;
                        if (n.ends_with("text"))
                            out.length *= 4;
                        if (n.starts_with("long"))
                            out.length = 4294967295u;
                        out.flags |= 16;
                    }
                    else if (n.starts_with("enum"))
                    {
                        out.type = field_type::string;
                        out.flags |= flag::enum_;
                    }
                    else if (n.starts_with("set"))
                    {
                        out.type = field_type::string;
                        out.flags |= 2048;   // SET_FLAG
                    }
                }
    if (col)
    {
        if (col->not_null)
            out.flags |= flag::not_null;
        if (col->ident != db::column_desc::identity::none)
            out.flags |= 512;   // AUTO_INCREMENT_FLAG
        for (const auto& ix : r->indexes)
            if (!ix.columns.empty() && ix.columns[0] == col->attnum)
                out.flags |= ix.primary ? flag::primary_key : ix.unique ? 4 : 8;
    }
}

}   // namespace socketley::sql
