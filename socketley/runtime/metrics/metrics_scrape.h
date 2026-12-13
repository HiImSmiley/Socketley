#pragma once
// The Prometheus endpoints a metrics runtime scrapes: a file of targets read again when it changes, one connection kept
// per target, each scraped at its own interval staggered across it, and a cache per target from the bytes a series
// is written as to its id, so a label is parsed only for a series not seen before.
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "../../shared/http/outbound_http.h"
#include "../../shared/persist/file_stamp.h"
#include "../../shared/util/transparent_string.h"
#include "metrics_collect.h"
#include "metrics_sql.h"
#include "metrics_store.h"
#include "metrics_text.h"

namespace socketley::metrics
{

// One line of a --scrape file.
struct target_config
{
    std::string name;
    std::string url;
    socketley::http_target where;
    int64_t every_ms{0};
    int64_t timeout_ms{0};
    // The token sent as `Authorization: Bearer`, read from the file bearer= names.
    std::string bearer;
    // The line's own labels, sorted, without job and instance.
    label_set labels;
    // A postgres:// or mysql:// line: the server, the password from credentials=, the queries from query=.
    std::optional<db_target> db;
};

// `name url [every=dur] [timeout=dur] [bearer=file] [label=value ...]` a line, `#` beginning a comment; false with `why`.
// A url postgres://user@host[:port][/db] or mysql://... is a database, scraped as postgres_exporter or mysqld_exporter
// would be, its password in credentials=<file> (chmod 600) and its own queries in query=<file>.
// A url written mesh:<node>/<selector>:<port>[/path] is every member of that mesh node's network the selector names
// (tag:<name>, a user, autogroup:tagged) at that port, each a target of its own named <name>-<member> with the label
// node=<member>; `mesh_lines` is then set, since who that is changes without the file changing.
// A line whose url is journal:, file: or syslog:// is a log source (metrics_collect.h), put in `logs`; without
// `logs` such a line is refused.
bool parse_targets(std::string_view text, int64_t default_every_ms, std::vector<target_config>& out, std::string& why,
                   bool* mesh_lines = nullptr, std::vector<log_source_config>* logs = nullptr);

struct scrape_figures
{
    uint64_t scrapes{0};
    uint64_t failures{0};
    uint64_t samples{0};
    // New series a target named past --max-series.
    uint64_t series_refused{0};
    uint64_t lines_refused{0};
};

class scraper
{
public:
    // The most bytes a scrape's answer may hold.
    static constexpr size_t max_body = 16u << 20;

    scraper(event_loop& loop, file_io& io, hash_pool& resolver, store& s, std::string owner);
    ~scraper();

    // The targets the file names now, each kept as it was where its line did not change; false with `why`.
    bool configure(std::string path, int64_t default_every_ms, std::string& why);
    // The file read again when it changed, a broken one said in the log and the targets before kept.
    void refresh(int64_t default_every_ms);

    // The earliest time a target is due, INT64_MAX for none.
    int64_t next_due() const;
    // Every target due by `now` begun, stamped with the time it was due.
    void run_due(int64_t now);
    // A scrape past its timeout ended as failed, and stalled connections let go.
    void tick(int64_t now);
    // Whether a scrape is in flight, which the tick then watches.
    bool busy() const;
    void stop();
    // Every database connection stop() ended is freed.
    bool drained() const;

    size_t size() const { return m_targets.size(); }
    size_t up() const;
    const scrape_figures& figures() const { return m_fig; }
    const std::string& path() const { return m_path; }
    // The log sources the file names, and a count that moves whenever they change.
    const std::vector<log_source_config>& log_sources() const { return m_log_sources; }
    uint64_t log_sources_gen() const { return m_log_sources_gen; }

    // The Prometheus API's activeTargets entries, appended to `out` as a JSON array's members.
    void targets_json(std::string& out, bool& first) const;
    // One line a target, for the CLI.
    void targets_text(std::string& out) const;

private:
    struct target;
    void start(target& t, int64_t stamp);
    void finish(target& t, const socketley::http_answer& a);
    void finish_body(target& t, std::string_view body);
    void fail(target& t, std::string why);
    void put_up(target& t, double up, double secs, double samples);

    event_loop& m_loop;
    file_io& m_io;
    hash_pool& m_resolver;
    store& m_store;
    std::string m_owner;
    std::string m_path;
    std::optional<socketley::file_stamp> m_stamp;
    // The file names members of a mesh, who are looked up again every half minute.
    bool m_mesh_lines{false};
    int64_t m_mesh_looked_ms{0};
    std::vector<std::unique_ptr<target>> m_targets;
    std::vector<log_source_config> m_log_sources;
    uint64_t m_log_sources_gen{0};
    text_parser m_parser;
    scrape_figures m_fig;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::metrics
