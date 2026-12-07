#include "db_changes.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>

#include "db_engine.h"
#include "db_json.h"
#include "../../shared/json/json_escape.h"

namespace socketley::sql::db
{

namespace
{

// A DEFAULT's constant as the text its type reads ('x'::character varying, 7, -1.5, true), null for NULL; false for
// any other expression (now(), nextval(...), 'a' || 'b').
bool default_literal(std::string_view sql, std::string& text, bool& null)
{
    const auto trim = [&] {
        while (!sql.empty() && sql.front() == ' ')
            sql.remove_prefix(1);
        while (!sql.empty() && sql.back() == ' ')
            sql.remove_suffix(1);
    };
    const auto type_name = [](std::string_view t) {
        return std::all_of(t.begin(), t.end(), [](char ch) {
            return std::isalnum(static_cast<unsigned char>(ch)) || std::string_view(" _.\"[](),").find(ch) != std::string_view::npos;
        });
    };
    for (bool peeled = true; peeled;)
    {
        trim();
        peeled = false;
        if (sql.size() >= 2 && sql.front() == '(' && sql.back() == ')')
        {
            sql = sql.substr(1, sql.size() - 2);
            peeled = true;
        }
        // CAST(<literal> AS <type>), as the DEFAULT's text writes a cast: the last " AS " outside quotes.
        else if (sql.size() > 6 && std::equal(sql.begin(), sql.begin() + 5, "cast(", [](char a, char b) {
                     return std::tolower(static_cast<unsigned char>(a)) == b;
                 }) && sql.back() == ')')
        {
            const std::string_view inner = sql.substr(5, sql.size() - 6);
            size_t as = std::string_view::npos;
            bool quoted = false;
            for (size_t k = 0; k + 4 <= inner.size(); ++k)
            {
                if (inner[k] == '\'')
                    quoted = !quoted;
                else if (!quoted && (inner.substr(k, 4) == " AS " || inner.substr(k, 4) == " as "))
                    as = k;
            }
            if (as == std::string_view::npos || !type_name(inner.substr(as + 4)))
                return false;
            sql = inner.substr(0, as);
            peeled = true;
        }
    }
    text.clear();
    null = false;
    size_t i = 0;
    if (!sql.empty() && sql[0] == '\'')
    {
        for (i = 1;; ++i)
        {
            if (i >= sql.size())
                return false;
            if (sql[i] == '\'')
            {
                if (i + 1 < sql.size() && sql[i + 1] == '\'')
                {
                    text += '\'';
                    ++i;
                    continue;
                }
                ++i;
                break;
            }
            text += sql[i];
        }
    }
    else
    {
        while (i < sql.size() && sql[i] != ':')
            ++i;
        std::string_view word = sql.substr(0, i);
        while (!word.empty() && word.back() == ' ')
            word.remove_suffix(1);
        const auto is = [&](std::string_view w) {
            return word.size() == w.size() && std::equal(word.begin(), word.end(), w.begin(), [](char a, char b) {
                       return std::tolower(static_cast<unsigned char>(a)) == b;
                   });
        };
        if (is("null"))
            null = true;
        else if (is("true") || is("false"))
            text = is("true") ? "true" : "false";
        else
        {
            size_t k = word.starts_with('-') ? 1 : 0;
            if (k == word.size())
                return false;
            for (; k < word.size(); ++k)
                if (!std::isdigit(static_cast<unsigned char>(word[k])) && word[k] != '.' && word[k] != 'e' &&
                    word[k] != 'E' && word[k] != '+' && word[k] != '-')
                    return false;
            text = word;
        }
    }
    // Casts after it, and nothing that computes: a type's name, its modifiers and array brackets.
    for (const char ch : sql.substr(i))
        if (!std::isalnum(static_cast<unsigned char>(ch)) && std::string_view(" _:.\"[](),").find(ch) == std::string_view::npos)
            return false;
    const std::string_view rest = sql.substr(i);
    return rest.empty() || rest.find_first_not_of(' ') == std::string_view::npos ||
           rest.substr(rest.find_first_not_of(' ')).starts_with("::");
}

// A column's DEFAULT as a change's columns tell it: a constant's value as to_json writes it, else an expression.
void default_of(const column_desc& c, change_column& out, const zone* utc)
{
    std::string text;
    bool null = false;
    if (!default_literal(*c.default_sql, text, null))
    {
        out.default_expr = true;
        return;
    }
    if (null)
        return;
    arena a;
    datum d{};
    db_error e;
    if (!from_text(c.type, text, a, d, e, utc))
    {
        out.default_expr = true;
        return;
    }
    socketley::json::jvalue j;
    jsonb::from_datum(c.type.oid, d, utc, j, true);
    jsonb::write_json(j, out.default_json);
}

int64_t wall_us()
{
    return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

bool same_columns(const change_relation& a, const change_relation& b)
{
    if (a.schema != b.schema || a.table != b.table || a.columns.size() != b.columns.size())
        return false;
    for (size_t i = 0; i < a.columns.size(); ++i)
        if (a.columns[i].name != b.columns[i].name || a.columns[i].type_oid != b.columns[i].type_oid ||
            a.columns[i].key != b.columns[i].key || a.columns[i].typmod != b.columns[i].typmod ||
            a.columns[i].not_null != b.columns[i].not_null || a.columns[i].default_json != b.columns[i].default_json ||
            a.columns[i].default_expr != b.columns[i].default_expr)
            return false;
    return a.replica_identity == b.replica_identity;
}

// A copy's cursor: the table's oid and the last key it gave, in hex ("16384:0a1b").
std::string cursor_of(oid table, std::string_view key)
{
    static constexpr char hex[] = "0123456789abcdef";
    std::string out = std::to_string(table) + ":";
    for (const unsigned char ch : key)
    {
        out += hex[ch >> 4];
        out += hex[ch & 15];
    }
    return out;
}

bool parse_cursor(std::string_view s, oid& table, std::string& key)
{
    const size_t colon = s.find(':');
    if (colon == std::string_view::npos)
        return false;
    const auto r = std::from_chars(s.data(), s.data() + colon, table);
    if (r.ec != std::errc() || r.ptr != s.data() + colon)
        return false;
    const std::string_view h = s.substr(colon + 1);
    if (h.size() % 2)
        return false;
    key.clear();
    for (size_t i = 0; i < h.size(); i += 2)
    {
        const auto nib = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; };
        const int a = nib(h[i]), b = nib(h[i + 1]);
        if (a < 0 || b < 0)
            return false;
        key += static_cast<char>(a << 4 | b);
    }
    return true;
}

}   // namespace

void change_feed::enable(std::string_view db)
{
    if (m_on)
        return;
    m_on = true;
    m_db = std::string(db);
    m_utc.name = "UTC";
    m_e.txns().set_capture(true);
    m_e.txns().set_keep_before(true);
    // A transaction begun before now keeps no changes; its commit is a gap (committed() with whole false).
    m_head = m_from = m_e.store().latest().at().commit_ts;
}

uint64_t change_feed::listen(std::function<void()> f)
{
    const uint64_t id = m_next_listener++;
    m_listeners.emplace(id, std::move(f));
    return id;
}

void change_feed::unlisten(uint64_t id)
{
    m_listeners.erase(id);
}

void change_feed::tick(int64_t now_s)
{
    if (!m_listeners.empty())
        m_seen_s = now_s;
    trim(m_seen_s && now_s - m_seen_s < resume_secs ? ring_bytes : idle_ring_bytes);
}

void change_feed::trim(size_t cap)
{
    while (m_bytes > cap && !m_ring.empty())
    {
        // A transaction goes whole, so no reader's place falls inside one the ring no longer holds.
        const uint64_t ts = m_ring.front().ts;
        while (!m_ring.empty() && m_ring.front().ts == ts)
        {
            m_bytes -= m_ring.front().bytes();
            m_ring.pop_front();
        }
        m_from = ts;
    }
}

void change_feed::gap(uint64_t ts)
{
    m_ring.clear();
    m_bytes = 0;
    m_from = m_head = std::max(m_head, ts);
}

change_feed::shape* change_feed::shape_of(const relation_desc& r, const std::shared_ptr<const catalog_view>& view)
{
    shape& s = m_shapes[r.id];
    if (s.seen == &r && s.held == view)
        return &s;
    auto rel = std::make_shared<change_relation>();
    rel->db = m_db;
    const schema_desc* sc = view->schema(r.schema);
    rel->schema = sc ? sc->name : std::string();
    rel->table = r.name;
    // USING INDEX gives the primary key's columns here, NOTHING the key too: a change without its row says nothing.
    rel->replica_identity = r.replica_identity == 'f' ? 'f' : 'd';
    std::vector<bool> key(r.columns.size() + 1, false);
    if (const index_desc* pk = r.hidden_key ? nullptr : r.primary())
        for (const int16_t a : pk->columns)
            if (a > 0 && static_cast<size_t>(a) <= r.columns.size())
                key[static_cast<size_t>(a - 1)] = true;
    s.types.clear();
    s.all.clear();
    s.column_of.clear();
    for (size_t i = 0; i < r.columns.size(); ++i)
    {
        const column_desc& c = r.columns[i];
        s.types.push_back(c.type);
        s.all.push_back(static_cast<uint16_t>(i));
        if (c.dropped)
        {
            s.column_of.push_back(-1);
            continue;
        }
        s.column_of.push_back(static_cast<int>(rel->columns.size()));
        // pg_type's name, an enum's and an array's (_text) included, which change_event cannot know.
        const type_info* ti = type_of(c.type.oid);
        rel->columns.push_back(change_column{c.name, c.type.oid, ti ? std::string(ti->name) : std::string(), key[i],
                                             c.type.typmod, c.not_null || key[i], {}, false});
        if (c.default_sql)
            default_of(c, rel->columns.back(), &m_utc);
    }
    // The same columns keep their shape, so a reader told them once is not told again.
    if (!s.rel || !same_columns(*s.rel, *rel))
        s.rel = std::move(rel);
    s.missing = missing_values_of(r);
    s.seen = &r;
    s.held = view;
    return &s;
}

bool change_feed::values_of(const shape& s, std::string_view row, std::vector<std::pair<uint32_t, uint32_t>>& side,
                            std::string& blob)
{
    m_arena.clear();
    std::vector<datum> vals(s.types.size());
    const auto nb = std::make_unique<bool[]>(s.types.size() + 1);
    std::span<bool> nulls(nb.get(), s.types.size());
    if (!decode_row(s.types, row, s.all, m_arena, vals, nulls, s.missing.get()))
        return false;
    side.assign(s.rel->columns.size(), {0, feed_change::null_len});
    // Each value as Postgres' to_json writes it, so a change's row is row_to_json's of the same row.
    socketley::json::jvalue j;
    for (size_t i = 0; i < s.types.size(); ++i)
    {
        const int at = s.column_of[i];
        if (at < 0 || nulls[i])
            continue;
        const size_t from = blob.size();
        jsonb::from_datum(s.types[i].oid, vals[i], &m_utc, j, true);
        jsonb::write_json(j, blob);
        side[static_cast<size_t>(at)] = {static_cast<uint32_t>(from), static_cast<uint32_t>(blob.size() - from)};
    }
    return true;
}

void change_feed::committed(uint64_t ts, uint64_t xid, bool whole, std::vector<txn::captured> cs,
                            std::shared_ptr<const catalog_view> view,
                            const std::vector<std::pair<uint64_t, std::shared_ptr<const catalog_view>>>* views)
{
    if (!m_on || !ts)
        return;
    // A commit the feed did not keep whole, or one out of order, is a place no reader can resume across.
    if (!whole || ts <= m_head || !view)
    {
        gap(ts);
        return;
    }
    const int64_t now = wall_us();
    const size_t first = m_ring.size();
    size_t run = 0;
    for (size_t i = 0; i < cs.size(); ++i)
    {
        txn::captured& c = cs[i];
        while (views && run < views->size() && (*views)[run].first <= i)
            ++run;
        const std::shared_ptr<const catalog_view>& at = views && run < views->size() ? (*views)[run].second : view;
        const relation_desc* r = at->by_tree(c.tree);
        // Temporary tables are a session's own, as Postgres' logical decoding leaves them out.
        if (!r || r->k != relation_desc::kind::table || r->temporary)
            continue;
        shape* s = shape_of(*r, at);
        feed_change f;
        f.ts = ts;
        f.xid = xid;
        f.ts_us = now;
        f.op = c.op;
        f.rel = s->rel;
        if (!c.before.empty() && !values_of(*s, c.before, f.before, f.blob))
            continue;
        if (!c.after.empty() && !values_of(*s, c.after, f.after, f.blob))
            continue;
        if (f.op == 'u')
            for (size_t i = 0; i < f.rel->columns.size() && !f.key_changed; ++i)
            {
                if (!f.rel->columns[i].key)
                    continue;
                const auto [ba, bl] = f.before[i];
                const auto [aa, al] = f.after[i];
                f.key_changed = bl != al || std::string_view(f.blob).substr(ba, bl == feed_change::null_len ? 0 : bl) !=
                                                std::string_view(f.blob).substr(aa, al == feed_change::null_len ? 0 : al);
            }
        m_bytes += f.bytes();
        m_ring.push_back(std::move(f));
    }
    if (m_ring.size() > first)
        m_ring.back().last = true;
    m_head = ts;
    trim(m_seen_s && now / 1000000 - m_seen_s < resume_secs ? ring_bytes : idle_ring_bytes);
    // A listener told may close its stream and unlisten others: each is looked up again before it is told.
    std::vector<uint64_t> ids;
    ids.reserve(m_listeners.size());
    for (const auto& [id, f] : m_listeners)
        ids.push_back(id);
    for (const uint64_t id : ids)
        if (const auto it = m_listeners.find(id); it != m_listeners.end())
        {
            auto f = it->second;
            f();
        }
}

void change_feed::write_line(const feed_change& c, bool full_before, bool with_columns, std::string& out)
{
    const change_relation& rel = *c.rel;
    const auto side = [&](const std::vector<std::pair<uint32_t, uint32_t>>& in, bool keys_only,
                          std::vector<change_value>& vals) {
        vals.resize(in.size());
        for (size_t i = 0; i < in.size(); ++i)
        {
            const auto [at, len] = in[i];
            if (len == feed_change::null_len || (keys_only && !rel.columns[i].key))
                vals[i] = change_value{change_value::kind::null, {}};
            else
                vals[i] = change_value{change_value::kind::json, std::string_view(c.blob).substr(at, len)};
        }
    };
    const bool has_key = std::any_of(rel.columns.begin(), rel.columns.end(), [](const change_column& k) { return k.key; });
    // REPLICA IDENTITY FULL, a reader that asks for it, or a table without a key: the whole old row.
    const bool full = full_before || !has_key || rel.replica_identity == 'f';
    std::vector<change_value> before, after;
    if (!c.after.empty())
        side(c.after, false, after);
    // DEFAULT: a delete's key, an update's old key when it changed.
    if (!c.before.empty() && (full || c.op == 'd' || c.key_changed))
        side(c.before, !full, before);
    const std::string pos = std::to_string(c.ts);
    socketley::sql::change ch;
    ch.o = static_cast<socketley::sql::change::op>(c.op);
    ch.pos = pos;
    ch.xid = c.xid;
    ch.ts_us = c.ts_us;
    ch.rel = &rel;
    ch.before = before;
    ch.after = after;
    ch.with_columns = with_columns;
    write_json(ch, out);
}

bool change_feed::wanted(const feed_query& q, const change_relation& rel) const
{
    if (q.tables.empty())
        return true;
    return std::any_of(q.tables.begin(), q.tables.end(),
                       [&](const auto& t) { return t.first == rel.schema && t.second == rel.table; });
}

struct copy_run
{
    feed_query q;
    std::function<void(feed_page)> done;
    feed_page out;
    std::shared_ptr<const catalog_view> view;
    std::vector<oid> tables;     // still to copy, in oid order, the current one first
    std::string key;             // the last key given of the current table, empty at its start
    bool started{false};         // whether `key` was given (an empty key is a key too)
    std::shared_ptr<txn> t;
    std::unique_ptr<txn_cursor> cur;
    size_t bytes{0};
    std::set<const change_relation*> page_told;
    std::weak_ptr<bool> alive;
};

void change_feed::page(feed_query q, std::function<void(feed_page)> done)
{
    m_seen_s = wall_us() / 1000000;
    feed_page out;
    std::set<const change_relation*> page_told;
    std::set<const change_relation*>& told = q.told ? *q.told : page_told;
    if (q.now)
    {
        out.since = m_head;
        return done(std::move(out));
    }
    if (q.after.empty() && !q.fresh && q.since >= m_from && q.since <= m_head)
    {
        // The changes after the reader's place, at most `limit`, cut anywhere: (since, skip) says where.
        auto it = std::partition_point(m_ring.begin(), m_ring.end(), [&](const feed_change& f) { return f.ts <= q.since; });
        uint64_t since = q.since;
        uint32_t skip = 0;
        if (q.skip && it != m_ring.end())
        {
            const uint64_t ts = it->ts;
            for (; skip < q.skip && it != m_ring.end() && it->ts == ts; ++it)
                ++skip;
            // The reader had read that transaction whole.
            if (it == m_ring.end() || it->ts != ts)
            {
                since = ts;
                skip = 0;
            }
        }
        size_t bytes = 0, looked = 0;
        constexpr size_t max_looked = 50000;
        for (; it != m_ring.end() && out.events.size() < q.limit && bytes < q.max_bytes && looked < max_looked; ++it)
        {
            ++looked;
            if (wanted(q, *it->rel))
            {
                feed_event ev;
                ev.id = it->ts;
                ev.name = std::string(1, it->op);
                const bool cols = told.insert(it->rel.get()).second;
                write_line(*it, q.full_before, cols, ev.data);
                ev.ends_txn = it->last;
                bytes += ev.data.size();
                out.events.push_back(std::move(ev));
            }
            if (it->last)
            {
                since = it->ts;
                skip = 0;
            }
            else
                ++skip;
        }
        if (it == m_ring.end())
        {
            since = m_head;
            skip = 0;
        }
        out.since = since;
        out.skip = skip;
        out.more = it != m_ring.end();
        return done(std::move(out));
    }
    auto run = std::make_shared<copy_run>();
    run->view = m_e.catalog_now();
    if (!run->view)
    {
        out.error = "the database is not ready";
        return done(std::move(out));
    }
    oid from = 0;
    if (q.after.empty())
    {
        // Not kept, never read, or a place this database never reached: the copy first.
        ++m_resets;
        out.events.push_back(feed_event{m_head, "reset", "{}", true});
        q.at = m_head;
    }
    else if (!parse_cursor(q.after, from, run->key))
    {
        out.error = "after is no cursor of this feed";
        return done(std::move(out));
    }
    else
        run->started = true;
    for (const auto& r : run->view->relations())
        if (r->k == relation_desc::kind::table && !r->temporary && r->tree && r->id >= from)
        {
            const schema_desc* sc = run->view->schema(r->schema);
            if (!q.tables.empty() &&
                std::none_of(q.tables.begin(), q.tables.end(),
                             [&](const auto& t) { return sc && t.first == sc->name && t.second == r->name; }))
                continue;
            run->tables.push_back(r->id);
        }
    std::sort(run->tables.begin(), run->tables.end());
    // A table the cursor names that is gone since: the copy goes on at the next.
    if (run->started && (run->tables.empty() || run->tables.front() != from))
    {
        run->started = false;
        run->key.clear();
    }
    run->out = std::move(out);
    run->q = std::move(q);
    run->done = std::move(done);
    copy_page(run);
}

void change_feed::copy_page(std::shared_ptr<copy_run> run)
{
    std::set<const change_relation*>& told = run->q.told ? *run->q.told : run->page_told;
    const auto finish = [&](bool more) {
        if (run->t)
        {
            run->t->statement_end();
            run->t->rollback();
        }
        run->cur.reset();
        run->t.reset();
        feed_page& out = run->out;
        if (!more)
        {
            // The copy is whole: the reader stands at its position, from which the changes follow.
            out.events.push_back(feed_event{run->q.at, "synced", "{}", true});
            out.copying = false;
            out.since = run->q.at;
            out.skip = 0;
            out.more = true;
        }
        else
        {
            out.copying = true;
            out.at = run->q.at;
            out.more = true;
        }
        auto done = std::move(run->done);
        done(std::move(out));
    };
    while (!run->tables.empty())
    {
        const relation_desc* r = run->view->relation(run->tables.front());
        if (!r)
        {
            run->tables.erase(run->tables.begin());
            run->started = false;
            run->key.clear();
            continue;
        }
        if (!run->t)
        {
            run->t = m_e.txns().begin(m_e.new_session(), txn_options{isolation::read_committed, true, 0, {}, false, {}});
            if (db_error e = run->t->statement_begin())
            {
                run->out.error = e.message;
                auto done = std::move(run->done);
                return done(std::move(run->out));
            }
        }
        if (!run->cur)
            run->cur = run->t->scan(r->tree, run->key, false);
        shape* s = shape_of(*r, run->view);
        std::string_view key, row;
        for (;;)
        {
            const step st = run->cur->next(key, row);
            if (st == step::wait)
            {
                // The page's read holds the run until it comes.
                run->cur->when_ready([this, run] { copy_page(run); });
                return;
            }
            if (st == step::error)
            {
                run->out.error = run->t->read_error().message.empty() ? std::string("a read failed")
                                                                      : run->t->read_error().message;
                run->cur.reset();
                auto done = std::move(run->done);
                return done(std::move(run->out));
            }
            if (st == step::end)
                break;
            // The scan begins at the cursor's key, which the page before gave already.
            if (run->started && key == run->key)
                continue;
            run->started = true;
            run->key.assign(key);
            feed_change f;
            f.ts = run->q.at;
            f.ts_us = wall_us();
            f.op = 'r';
            f.rel = s->rel;
            if (!values_of(*s, row, f.after, f.blob))
                continue;
            feed_event ev;
            ev.id = run->q.at;
            ev.name = "r";
            write_line(f, false, told.insert(f.rel.get()).second, ev.data);
            run->bytes += ev.data.size();
            run->out.events.push_back(std::move(ev));
            if (run->out.events.size() >= run->q.limit || run->bytes >= run->q.max_bytes)
            {
                run->out.after = cursor_of(r->id, run->key);
                return finish(true);
            }
        }
        run->cur.reset();
        run->tables.erase(run->tables.begin());
        run->started = false;
        run->key.clear();
    }
    finish(false);
}

}   // namespace socketley::sql::db
