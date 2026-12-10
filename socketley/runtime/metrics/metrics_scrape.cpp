#include "metrics_scrape.h"

#include <algorithm>
#include <charconv>
#include <cmath>

#include <arpa/inet.h>

#include "metrics_query.h"
#include "metrics_time.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/net/mesh_whois.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/secret_file.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::metrics
{

namespace
{

bool valid_label_name(std::string_view n)
{
    if (n.empty() || n.starts_with("__") || (n[0] >= '0' && n[0] <= '9'))
        return false;
    for (const char c : n)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'))
            return false;
    return true;
}

uint64_t fnv(std::string_view s)
{
    uint64_t h = 1469598103934665603ull;
    for (const char c : s)
        h = (h ^ static_cast<unsigned char>(c)) * 1099511628211ull;
    return h;
}

// The first time after `now` that is `offset` past a whole multiple of `every`.
int64_t next_after(int64_t now, int64_t every, int64_t offset)
{
    const int64_t k = (now - offset) >= 0 ? (now - offset) / every + 1 : 0;
    return k * every + offset;
}

bool same(const target_config& a, const target_config& b)
{
    return a.name == b.name && a.url == b.url && a.every_ms == b.every_ms && a.timeout_ms == b.timeout_ms &&
           a.bearer == b.bearer && a.labels == b.labels && a.db == b.db;
}

}   // namespace

bool parse_targets(std::string_view text, int64_t default_every_ms, std::vector<target_config>& out, std::string& why,
                   bool* mesh_lines, std::vector<log_source_config>* logs)
{
    out.clear();
    if (logs)
        logs->clear();
    if (mesh_lines)
        *mesh_lines = false;
    for (const auto& line : socketley::split_target_lines(text))
    {
        const auto refuse = [&](std::string w) {
            why = "line " + std::to_string(line.line_no) + ": " + w;
            return false;
        };
        if (line.fields.size() < 2)
            return refuse("a target is `name url`, then every=, timeout= or labels");
        target_config t;
        t.name.assign(line.fields[0]);
        if (!socketley::valid_target_name(t.name))
            return refuse("a target's name is letters, digits, '-', '_' and '.'");
        for (const auto& o : out)
            if (o.name == t.name)
                return refuse("the target " + t.name + " is named twice");
        if (logs)
            for (const auto& o : *logs)
                if (o.name == t.name)
                    return refuse("the target " + t.name + " is named twice");
        t.url.assign(line.fields[1]);
        if (is_log_url(t.url))
        {
            if (!logs)
                return refuse(t.url + " is a log source, which this file is not read for");
            log_source_config lc;
            std::string bad;
            if (!parse_log_source(t.name, t.url, {line.fields.begin() + 2, line.fields.end()}, lc, bad))
                return refuse(bad);
            lc.line_no = line.line_no;
            logs->push_back(std::move(lc));
            continue;
        }
        // mesh:<node>/<selector>:<port>[/path]: read whole here, its members found once the line's options are.
        std::string mesh_node, mesh_selector, mesh_tail;
        if (t.url.starts_with("mesh:"))
        {
            const std::string_view rest = std::string_view(t.url).substr(5);
            const size_t slash = rest.find('/');
            if (slash == std::string_view::npos || slash == 0)
                return refuse(t.url + ": a mesh target is mesh:<node>/<selector>:<port>[/path]");
            mesh_node = std::string(rest.substr(0, slash));
            std::string_view sel = rest.substr(slash + 1);
            const size_t path = sel.find('/');
            const std::string_view tail_path = path == std::string_view::npos ? std::string_view("/metrics") : sel.substr(path);
            sel = sel.substr(0, path);
            const size_t colon = sel.rfind(':');
            uint32_t port = 0;
            if (colon == std::string_view::npos || colon + 1 == sel.size() ||
                std::from_chars(sel.data() + colon + 1, sel.data() + sel.size(), port).ptr != sel.data() + sel.size() ||
                port == 0 || port > 65535 || colon == 0 || mesh_node.find("..") != std::string::npos)
                return refuse(t.url + ": a mesh target is mesh:<node>/<selector>:<port>[/path]");
            mesh_selector = std::string(sel.substr(0, colon));
            mesh_tail = ":" + std::to_string(port) + std::string(tail_path);
            if (mesh_lines)
                *mesh_lines = true;
        }
        else if (t.url.starts_with("postgres://") || t.url.starts_with("postgresql://") || t.url.starts_with("mysql://"))
        {
            std::string bad;
            if (!parse_db_url(t.url, t.db.emplace(), bad))
                return refuse(t.url + ": " + bad);
        }
        else if (std::string bad; !socketley::parse_http_url(t.url, t.where, bad))
            return refuse(t.url + ": " + bad);
        t.every_ms = default_every_ms;
        for (size_t i = 2; i < line.fields.size(); ++i)
        {
            const std::string_view f = line.fields[i];
            const size_t eq = f.find('=');
            if (eq == std::string_view::npos || eq == 0)
                return refuse(std::string(f) + " is no name=value");
            const std::string_view k = f.substr(0, eq), v = f.substr(eq + 1);
            if (k == "every" || k == "timeout")
            {
                int64_t ms = 0;
                if (!parse_duration(v, ms) || ms < 1000 || ms > 3600 * 1000)
                    return refuse(std::string(k) + "= is a duration from 1s to 1h");
                (k == "every" ? t.every_ms : t.timeout_ms) = ms;
                continue;
            }
            if ((k == "credentials" || k == "query") && !t.db)
                return refuse(std::string(k) + "= belongs to a postgres:// or mysql:// line");
            if (k == "credentials")
            {
                std::string pw, bad;
                if (!socketley::persist::read_secret_file(std::string(v), pw, bad))
                    return refuse(bad);
                // The password is the file's first line.
                pw = pw.substr(0, pw.find('\n'));
                if (!pw.empty() && pw.back() == '\r')
                    pw.pop_back();
                t.db->server.password = std::move(pw);
                continue;
            }
            if (k == "query")
            {
                std::string text, bad;
                if (!socketley::read_file(std::string(v), text, {.missing_ok = false, .max_bytes = 1u << 20}, &bad))
                    return refuse(bad.empty() ? std::string(v) + " does not read" : bad);
                if (!parse_db_queries(text, t.db->queries, bad))
                    return refuse(std::string(v) + ": " + bad);
                continue;
            }
            if (k == "bearer" && t.db)
                return refuse("bearer= belongs to an http line; a database takes credentials=");
            if (k == "bearer")
            {
                std::string tok;
                if (!socketley::read_file(std::string(v), tok))
                    return refuse(std::string(v) + " does not read");
                while (!tok.empty() && (tok.back() == '\n' || tok.back() == '\r' || tok.back() == ' '))
                    tok.pop_back();
                if (tok.empty() || tok.find_first_of("\r\n") != std::string::npos)
                    return refuse(std::string(v) + " holds no token of one line");
                t.bearer = std::move(tok);
                continue;
            }
            if (!valid_label_name(k) || k == "job" || k == "instance")
                return refuse(std::string(k) + " is no label a target may set");
            t.labels.push_back({std::string(k), std::string(v)});
        }
        if (t.timeout_ms == 0)
            t.timeout_ms = std::min<int64_t>(t.every_ms, 10'000);
        if (t.timeout_ms > t.every_ms)
            return refuse("timeout= is no longer than every=");
        std::sort(t.labels.begin(), t.labels.end(), [](const label& a, const label& b) { return a.name < b.name; });
        for (size_t i = 1; i < t.labels.size(); ++i)
            if (t.labels[i].name == t.labels[i - 1].name)
                return refuse("the label " + t.labels[i].name + " is given twice");
        if (!mesh_node.empty())
        {
            // Every member the selector names, as the node's whois says them now; a node that is not running names none.
            std::string whois, unread;
            socketley::net::whois_table table;
            if (!socketley::read_file(socketley::net::whois_path(mesh_node), whois, {.missing_ok = true}, nullptr) ||
                whois.empty() || !socketley::net::parse_whois(whois, table, unread))
                continue;
            std::vector<std::pair<std::string, std::string>> members;
            for (const auto& [key, id] : table.by_address)
                if (key.size() == 4 && id.is(mesh_selector) && !id.name.empty())
                {
                    char buf[INET_ADDRSTRLEN] = {};
                    ::inet_ntop(AF_INET, key.data(), buf, sizeof buf);
                    members.emplace_back(id.name, buf);
                }
            std::sort(members.begin(), members.end());
            for (const auto& [member, address] : members)
            {
                target_config one = t;
                one.name = t.name + "-" + member;
                one.url = "http://" + address + mesh_tail;
                std::string bad;
                if (!socketley::valid_target_name(one.name) || !socketley::parse_http_url(one.url, one.where, bad) ||
                    std::any_of(out.begin(), out.end(), [&](const target_config& o) { return o.name == one.name; }))
                    continue;
                if (std::none_of(one.labels.begin(), one.labels.end(), [](const label& l) { return l.name == "node"; }))
                    one.labels.push_back({"node", member});
                std::sort(one.labels.begin(), one.labels.end(), [](const label& a, const label& b) { return a.name < b.name; });
                out.push_back(std::move(one));
            }
            continue;
        }
        out.push_back(std::move(t));
    }
    return true;
}

struct scraper::target
{
    target_config cfg;
    std::string instance;
    std::unique_ptr<socketley::http_peer> peer;
    std::unique_ptr<db_scrape> db;
    std::shared_ptr<bool> alive{std::make_shared<bool>(true)};
    int64_t offset{0};
    int64_t next{0};

    // The scrape in flight: the time it is stamped with, and when it began.
    bool running{false};
    bool timed_out{false};
    int64_t stamp{0};
    int64_t began_ms{0};
    std::chrono::steady_clock::time_point began{};

    // Scrapes counted from 1, and the last that answered, whose series a scrape without them ends.
    uint64_t n{0};
    uint64_t ok_n{0};
    struct entry
    {
        uint32_t id;
        uint64_t seen;
        // Its place in `order`, the series of the last scrape in the order the body gave them.
        uint32_t at{0};
    };
    using cache_map = std::unordered_map<std::string, entry, string_hash, string_equal>;
    cache_map cache;
    // The last scrape's series by place, a refused one null, which a body in the same order matches without a hash.
    std::vector<cache_map::value_type*> order, next_order;
    struct meta
    {
        metric_type type{metric_type::untyped};
        std::string help;
        bool dirty{false};
    };
    std::unordered_map<std::string, meta, string_hash, string_equal> metas;
    uint32_t up_id{no_series}, dur_id{no_series}, samples_id{no_series};

    // What the last scrape came to.
    bool tried{false};
    bool up{false};
    std::string last_error;
    int64_t last_ms{0};
    double last_secs{0};
    uint64_t last_samples{0};
    uint64_t series{0};
};

scraper::scraper(event_loop& loop, file_io& io, hash_pool& resolver, store& s, std::string owner)
    : m_loop(loop), m_io(io), m_resolver(resolver), m_store(s), m_owner(std::move(owner))
{
}

scraper::~scraper()
{
    stop();
}

void scraper::stop()
{
    *m_alive = false;
    for (auto& t : m_targets)
    {
        *t->alive = false;
        if (t->peer)
            t->peer->stop();
        if (t->db)
            t->db->stop();
    }
}

bool scraper::drained() const
{
    return std::all_of(m_targets.begin(), m_targets.end(), [](const auto& t) { return !t->db || t->db->drained(); });
}

bool scraper::configure(std::string path, int64_t default_every_ms, std::string& why)
{
    m_path = std::move(path);
    m_stamp = socketley::file_stamp::of(m_path);
    std::string text;
    if (!socketley::read_file(m_path, text, {.missing_ok = false, .max_bytes = 1u << 20}, &why))
        return false;
    std::vector<target_config> cfgs;
    std::vector<log_source_config> logs;
    if (!parse_targets(text, default_every_ms, cfgs, why, &m_mesh_lines, &logs))
    {
        why = m_path + ": " + why;
        return false;
    }
    if (logs != m_log_sources)
    {
        m_log_sources = std::move(logs);
        ++m_log_sources_gen;
    }
    const int64_t now = wall::now_ms_coarse();
    std::vector<std::unique_ptr<target>> next;
    for (auto& c : cfgs)
    {
        // A target whose line did not change goes on with its connection, its cache and its schedule.
        const auto it = std::find_if(m_targets.begin(), m_targets.end(),
                                     [&](const auto& t) { return t && same(t->cfg, c); });
        if (it != m_targets.end())
        {
            next.push_back(std::move(*it));
            continue;
        }
        auto t = std::make_unique<target>();
        t->cfg = std::move(c);
        t->instance = t->cfg.db ? t->cfg.db->address : t->cfg.where.host + ":" + std::to_string(t->cfg.where.port);
        t->offset = static_cast<int64_t>(fnv(t->cfg.name) % static_cast<uint64_t>(t->cfg.every_ms));
        t->next = next_after(now, t->cfg.every_ms, t->offset);
        label_set ls = t->cfg.labels;
        ls.push_back({"instance", t->instance});
        ls.push_back({"job", t->cfg.name});
        ls.push_back({std::string(name_label), ""});
        const auto put = [&](std::string_view metric, uint32_t& id) {
            for (auto& l : ls)
                if (l.name == name_label)
                    l.value.assign(metric);
            label_set sorted = ls;
            std::sort(sorted.begin(), sorted.end(), [](const label& a, const label& b) { return a.name < b.name; });
            id = m_store.get_or_create(sorted);
        };
        put("up", t->up_id);
        put("scrape_duration_seconds", t->dur_id);
        put("scrape_samples_scraped", t->samples_id);
        next.push_back(std::move(t));
    }
    m_store.set_meta("up", metric_type::gauge, "1 when the last scrape of a target answered, 0 when it did not.");
    m_store.set_meta("scrape_duration_seconds", metric_type::gauge, "How long the last scrape of a target took.");
    m_store.set_meta("scrape_samples_scraped", metric_type::gauge, "Samples the last scrape of a target gave.");
    // A target gone from the file has its series end now, as Prometheus ends them.
    for (auto& t : m_targets)
    {
        if (!t)
            continue;
        *t->alive = false;
        if (t->peer)
            t->peer->stop();
        if (t->db)
            t->db->stop();
        for (const auto& [k, e] : t->cache)
            if (e.seen == t->ok_n && e.id != no_series)
                m_store.mark_stale(e.id, now);
        for (const uint32_t id : {t->up_id, t->dur_id, t->samples_id})
            if (id != no_series)
                m_store.mark_stale(id, now);
    }
    m_targets = std::move(next);
    return true;
}

void scraper::refresh(int64_t default_every_ms)
{
    if (m_path.empty())
        return;
    const auto st = socketley::file_stamp::of(m_path);
    // A file that names a mesh's members is read again every half minute too: who they are changes without it.
    const int64_t now_ms = wall::now_ms_coarse();
    const bool members_due = m_mesh_lines && now_ms - m_mesh_looked_ms >= 30'000;
    if (m_stamp && *m_stamp == st && !members_due)
        return;
    m_mesh_looked_ms = now_ms;
    const size_t before = m_targets.size();
    const bool quiet = m_stamp && *m_stamp == st;
    std::string why;
    if (!configure(m_path, default_every_ms, why))
        LOG_ERROR(("metrics " + m_owner + ": " + why + "; the targets before are kept").c_str());
    else if (!quiet || m_targets.size() != before)
        LOG_INFO(("metrics " + m_owner + ": " + std::to_string(m_targets.size()) + " target(s) from " + m_path).c_str());
}

int64_t scraper::next_due() const
{
    int64_t at = INT64_MAX;
    for (const auto& t : m_targets)
        at = std::min(at, t->next);
    return at;
}

bool scraper::busy() const
{
    return std::any_of(m_targets.begin(), m_targets.end(), [](const auto& t) { return t->running; });
}

size_t scraper::up() const
{
    return static_cast<size_t>(std::count_if(m_targets.begin(), m_targets.end(), [](const auto& t) { return t->up; }));
}

void scraper::run_due(int64_t now)
{
    for (auto& t : m_targets)
    {
        // A timer is a millisecond or two early by the coarse clock, which is the same tick.
        if (t->next > now + 2)
            continue;
        const int64_t stamp = t->next;
        t->next = next_after(std::max(now, stamp), t->cfg.every_ms, t->offset);
        // A target still answering the last scrape skips this one, as Prometheus does.
        if (!t->running)
            start(*t, stamp);
    }
}

void scraper::start(target& t, int64_t stamp)
{
    if (t.cfg.db)
    {
        if (!t.db)
            t.db = std::make_unique<db_scrape>(m_loop, *t.cfg.db);
        t.running = true;
        t.timed_out = false;
        t.stamp = stamp;
        t.began = std::chrono::steady_clock::now();
        t.began_ms = wall::now_ms_coarse();
        target* tp = &t;
        std::weak_ptr<bool> alive = t.alive;
        t.db->run(static_cast<uint32_t>(t.cfg.timeout_ms), [this, tp, alive](std::string body, std::string why) {
            const auto held = alive.lock();
            if (!held || !*held)
                return;
            tp->running = false;
            ++m_fig.scrapes;
            finish_body(*tp, body);
            // The exporter's answer says pg_up 0 and is stored; why the server did not answer is kept beside it.
            if (!why.empty())
            {
                if (tp->last_error != why)
                    LOG_WARN(("metrics " + m_owner + ": the database " + tp->cfg.name + " (" + tp->cfg.url +
                              ") does not answer: " + why).c_str());
                tp->last_error = std::move(why);
            }
        });
        return;
    }
    if (!t.peer)
        t.peer = std::make_unique<socketley::http_peer>(m_loop, m_io, m_resolver, t.cfg.where, std::string{},
                                                        "metrics " + m_owner + ": the target " + t.cfg.name);
    t.running = true;
    t.timed_out = false;
    t.stamp = stamp;
    t.began = std::chrono::steady_clock::now();
    t.began_ms = wall::now_ms_coarse();
    socketley::http_request rq;
    char secs[32];
    std::snprintf(secs, sizeof secs, "%g", static_cast<double>(t.cfg.timeout_ms) / 1000.0);
    rq.head = "GET " + (t.cfg.where.path.empty() ? std::string("/") : t.cfg.where.path) +
              " HTTP/1.1\r\nHost: " + t.cfg.where.authority() +
              "\r\nAccept: text/plain;version=0.0.4,*/*;q=0.1\r\nUser-Agent: socketley-metrics\r\n"
              "X-Prometheus-Scrape-Timeout-Seconds: " + secs + "\r\nConnection: keep-alive\r\n";
    if (!t.cfg.bearer.empty())
        rq.head += "Authorization: Bearer " + t.cfg.bearer + "\r\n";
    rq.head += "\r\n";
    rq.answer_secs = static_cast<int>((t.cfg.timeout_ms + 999) / 1000);
    rq.max_answer = max_body;
    target* tp = &t;
    std::weak_ptr<bool> alive = t.alive;
    t.peer->exchange(std::move(rq), [this, tp, alive](socketley::http_answer a) {
        const auto held = alive.lock();
        if (!held || !*held)
            return;
        finish(*tp, a);
    });
}

void scraper::finish(target& t, const socketley::http_answer& a)
{
    t.running = false;
    ++m_fig.scrapes;
    if (t.timed_out)
        return fail(t, "the scrape took longer than its timeout of " + format_duration_ms(t.cfg.timeout_ms));
    if (a.status != 200)
        return fail(t, a.status ? "the target answered HTTP " + std::to_string(a.status)
                                : (a.failure.empty() ? std::string("no answer") : a.failure));
    finish_body(t, a.body);
}

void scraper::finish_body(target& t, std::string_view body)
{

    // The sink of this scrape: a hit costs a hash of the line's bytes, a miss reads its labels into a label set.
    struct sink final : text_sink
    {
        store& s;
        target& t;
        scrape_figures& fig;
        int64_t stamp;
        uint64_t n;
        uint64_t samples{0};
        label_set ls;
        // The place in t.order the next line is expected at.
        size_t cursor{0};

        sink(store& st, target& tg, scrape_figures& f, int64_t at, uint64_t no) : s(st), t(tg), fig(f), stamp(at), n(no)
        {
            t.next_order.clear();
        }

        void placed(target::cache_map::value_type* e)
        {
            if (e)
                e->second.at = static_cast<uint32_t>(t.next_order.size());
            t.next_order.push_back(e);
        }

        std::string_view expected() override
        {
            return cursor < t.order.size() && t.order[cursor] ? std::string_view(t.order[cursor]->first)
                                                               : std::string_view{};
        }

        void on_expected(double value, bool has_timestamp, int64_t timestamp_ms) override
        {
            ++samples;
            auto* e = t.order[cursor++];
            e->second.seen = n;
            placed(e);
            s.append(e->second.id, has_timestamp ? timestamp_ms : stamp, value);
        }

        void on_sample(const text_sample& x) override
        {
            ++samples;
            uint32_t id = no_series;
            if (const auto it = t.cache.find(x.series); it != t.cache.end())
            {
                id = it->second.id;
                // A refused series is not marked seen, so it ages out of the cache and is asked for again.
                if (id == no_series)
                {
                    placed(nullptr);
                    return;
                }
                // The body moved against the last one: what follows is expected after this series' last place.
                if (it->second.at < t.order.size() && t.order[it->second.at] == &*it)
                    cursor = it->second.at + 1;
                it->second.seen = n;
                placed(&*it);
            }
            else
            {
                ls.clear();
                ls.push_back({std::string(name_label), std::string(x.name)});
                for (const text_label& l : x.labels)
                {
                    if (l.value.empty() || l.name == name_label)
                        continue;
                    // A label the target sets wins, and the scraped one is kept beside it, as honor_labels: false.
                    const bool clash = l.name == "job" || l.name == "instance" ||
                                       std::any_of(t.cfg.labels.begin(), t.cfg.labels.end(),
                                                   [&](const label& c) { return c.name == l.name; });
                    ls.push_back({clash ? "exported_" + std::string(l.name) : std::string(l.name),
                                  std::string(l.value)});
                }
                for (const label& c : t.cfg.labels)
                    ls.push_back(c);
                ls.push_back({"instance", t.instance});
                ls.push_back({"job", t.cfg.name});
                std::sort(ls.begin(), ls.end(), [](const label& a, const label& b) { return a.name < b.name; });
                ls.erase(std::unique(ls.begin(), ls.end(),
                                     [](const label& a, const label& b) { return a.name == b.name; }),
                         ls.end());
                id = s.get_or_create(ls);
                if (id == no_series)
                    ++fig.series_refused;
                const auto made = t.cache.emplace(std::string(x.series), target::entry{id, id == no_series ? 0 : n}).first;
                placed(id == no_series ? nullptr : &*made);
                if (id == no_series)
                    return;
            }
            s.append(id, x.has_timestamp ? x.timestamp_ms : stamp, x.value);
        }

        void on_type(std::string_view family, metric_type type) override
        {
            auto it = t.metas.find(family);
            if (it == t.metas.end())
                it = t.metas.emplace(std::string(family), target::meta{}).first;
            if (it->second.type != type)
            {
                it->second.type = type;
                it->second.dirty = true;
            }
        }

        void on_help(std::string_view family, std::string_view help) override
        {
            auto it = t.metas.find(family);
            if (it == t.metas.end())
                it = t.metas.emplace(std::string(family), target::meta{}).first;
            if (it->second.help != help)
            {
                it->second.help.assign(help);
                it->second.dirty = true;
            }
        }
    };

    const uint64_t n = ++t.n;
    sink k(m_store, t, m_fig, t.stamp, n);
    text_stats st;
    m_parser.parse(body, k, st);
    m_fig.samples += k.samples;
    m_fig.lines_refused += st.refused;
    for (auto& [name, m] : t.metas)
        if (m.dirty)
        {
            m_store.set_meta(name, m.type, m.help);
            m.dirty = false;
        }
    // What the last scrape had and this one did not ends at this one's time; what is long unseen leaves the cache.
    uint64_t live = 0;
    for (auto it = t.cache.begin(); it != t.cache.end();)
    {
        auto& e = it->second;
        if (e.seen == n)
            ++live;
        else if (e.seen == t.ok_n && e.id != no_series && t.ok_n != 0)
            m_store.mark_stale(e.id, t.stamp);
        if (e.seen + 10 < n)
            it = t.cache.erase(it);
        else
            ++it;
    }
    // What the next scrape is matched against; every series in it was seen now, so none was erased above.
    t.order.swap(t.next_order);
    t.next_order.clear();
    t.ok_n = n;
    t.series = live;
    t.up = true;
    t.tried = true;
    t.last_error.clear();
    t.last_samples = k.samples;
    put_up(t, 1, std::chrono::duration<double>(std::chrono::steady_clock::now() - t.began).count(),
           static_cast<double>(k.samples));
}

void scraper::fail(target& t, std::string why)
{
    ++m_fig.failures;
    ++t.n;
    // A target that does not answer has all its series end, as a series it no longer sends does.
    if (t.ok_n != 0)
        for (const auto& [k, e] : t.cache)
            if (e.seen == t.ok_n && e.id != no_series)
                m_store.mark_stale(e.id, t.stamp);
    t.ok_n = 0;
    t.series = 0;
    if (t.up || !t.tried || t.last_error != why)
        LOG_WARN(("metrics " + m_owner + ": the target " + t.cfg.name + " (" + t.cfg.url + ") is down: " + why).c_str());
    t.up = false;
    t.tried = true;
    t.last_error = std::move(why);
    t.last_samples = 0;
    put_up(t, 0, std::chrono::duration<double>(std::chrono::steady_clock::now() - t.began).count(), 0);
}

void scraper::put_up(target& t, double up, double secs, double samples)
{
    t.last_ms = t.began_ms;
    t.last_secs = secs;
    if (t.up_id != no_series)
        m_store.append(t.up_id, t.stamp, up);
    if (t.dur_id != no_series)
        m_store.append(t.dur_id, t.stamp, secs);
    if (t.samples_id != no_series)
        m_store.append(t.samples_id, t.stamp, samples);
}

void scraper::tick(int64_t now)
{
    const auto steady = std::chrono::steady_clock::now();
    for (auto& t : m_targets)
    {
        if (t->db && t->running && now - t->began_ms > t->cfg.timeout_ms)
        {
            // The round is ended here; its connection goes with it, a new one for the next.
            t->db->stop();
            t->running = false;
            ++m_fig.scrapes;
            fail(*t, "the scrape took longer than its timeout of " + format_duration_ms(t->cfg.timeout_ms));
            continue;
        }
        if (!t->peer)
            continue;
        if (t->running && now - t->began_ms > t->cfg.timeout_ms)
        {
            // Ended here, which tells the scrape it failed; the connection goes with it, a new one for the next.
            t->timed_out = true;
            auto peer = std::move(t->peer);
            peer->stop();
            continue;
        }
        t->peer->tick(steady);
    }
}

void scraper::targets_json(std::string& out, bool& first) const
{
    for (const auto& t : m_targets)
    {
        out += first ? "" : ",";
        first = false;
        const auto& w = t->cfg.where;
        out += "{\"discoveredLabels\":{\"__address__\":";
        json::quote_into(out, t->instance);
        out += ",\"__metrics_path__\":";
        json::quote_into(out, w.path.empty() ? std::string_view("/") : std::string_view(w.path));
        out += ",\"__scheme__\":";
        out += t->cfg.db ? (t->cfg.db->server.p == sql::proto::mysql ? "\"mysql\"" : "\"postgres\"")
                         : w.tls ? "\"https\"" : "\"http\"";
        out += ",\"job\":";
        json::quote_into(out, t->cfg.name);
        out += "},\"labels\":{";
        bool f = true;
        label_set ls = t->cfg.labels;
        ls.push_back({"instance", t->instance});
        ls.push_back({"job", t->cfg.name});
        std::sort(ls.begin(), ls.end(), [](const label& a, const label& b) { return a.name < b.name; });
        for (const auto& l : ls)
        {
            out += f ? "" : ",";
            f = false;
            json::quote_into(out, l.name);
            out += ':';
            json::quote_into(out, l.value);
        }
        out += "},\"scrapePool\":";
        json::quote_into(out, t->cfg.name);
        out += ",\"scrapeUrl\":";
        json::quote_into(out, t->cfg.url);
        out += ",\"globalUrl\":";
        json::quote_into(out, t->cfg.url);
        out += ",\"lastError\":";
        json::quote_into(out, t->last_error);
        out += ",\"lastScrape\":";
        json::quote_into(out, t->tried ? format_rfc3339(t->last_ms) : std::string("0001-01-01T00:00:00Z"));
        out += ",\"lastScrapeDuration\":";
        format_value(t->last_secs, out);
        out += ",\"health\":";
        out += !t->tried ? "\"unknown\"" : t->up ? "\"up\"" : "\"down\"";
        out += ",\"scrapeInterval\":";
        json::quote_into(out, format_duration_ms(t->cfg.every_ms));
        out += ",\"scrapeTimeout\":";
        json::quote_into(out, format_duration_ms(t->cfg.timeout_ms));
        out += '}';
    }
}

void scraper::targets_text(std::string& out) const
{
    for (const auto& t : m_targets)
    {
        out += t->cfg.name;
        out += '\t';
        out += t->cfg.url;
        out += '\t';
        out += !t->tried ? "unknown" : t->up ? "up" : "down";
        out += "\tevery ";
        out += format_duration_ms(t->cfg.every_ms);
        out += '\t';
        out += std::to_string(t->series) + " series";
        if (t->tried)
        {
            char buf[48];
            std::snprintf(buf, sizeof buf, "\t%.3fs", t->last_secs);
            out += buf;
        }
        if (!t->last_error.empty())
            out += "\t" + t->last_error;
        out += '\n';
    }
}

}   // namespace socketley::metrics
