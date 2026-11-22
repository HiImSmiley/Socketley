#pragma once
// A metrics runtime's logs (--logs): every line the daemon and its workers write, kept a file a day and answered with a
// subset of LogQL over Loki's HTTP API, so Grafana's Loki data source reads it as it reads a Loki.
//
// A file is records of `u32 length | u32 crc32c | i64 ms | u8 level | u16 runtime length | runtime | text`; a torn
// tail is where a crash cut it and reads as its end. A line's labels are job="socketley", instance, name (the runtime,
// absent for the daemon's own) and level. The query logs of this machine's resolvers (dns_query_log, the same records
// a day a file, <state>/dns/<name>.resolver/querylog-<shard>/) are read beside them, read-only, as job="socketley-dns"
// with the resolver's name: a question a line.
//
// LogQL taken: a selector `{label="v", label!="v", label=~"re", label!~"re"}`, line filters `|= "s"`, `!= "s"`,
// `|~ "re"`, `!~ "re"` (a regex found anywhere in the line), and over them `count_over_time(...[d])`,
// `rate(...[d])`, `bytes_over_time(...[d])`, `bytes_rate(...[d])`, with `sum|count|min|max|avg [by|without (...)]`
// around them. Anything without a selector is PromQL and goes to the metrics engine.
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "shared/util/regex.h"
#include "metrics_logs_index.h"
#include "metrics_types.h"

namespace socketley::metrics
{

struct log_view
{
    int64_t t{0};
    // "socketley" for the store's own lines, "socketley-dns" for a resolver's query log.
    std::string_view job;
    std::string_view level;
    std::string_view runtime;
    std::string_view text;
};

struct log_stats
{
    uint64_t lines{0};
    uint64_t bytes_on_disk{0};
    uint64_t files{0};
    uint64_t torn{0};
};

class log_store
{
public:
    log_store() = default;
    ~log_store();
    log_store(const log_store&) = delete;
    log_store& operator=(const log_store&) = delete;

    // `dir` made when absent, its files counted; false with `why`.
    bool open(const std::string& dir, int64_t keep_ms, std::string& why);
    bool is_open() const { return m_open; }
    void append(int64_t t, std::string_view level, std::string_view runtime, std::string_view text);
    // What was appended written to its file.
    void flush();
    // The days past --logs-keep removed.
    void retain(int64_t now);
    void close();

    // The resolvers' query logs under `dns_root` (<state>/dns) read beside the store's own lines.
    void follow_dns(std::string dns_root) { m_dns_root = std::move(dns_root); }

    // The lines in [mint, maxt] that `keep` takes, newest first when `backward`, `each` until it says stop; the
    // store's own and the resolvers', merged a day at a time in time order.  With `needles` (logql_needles()) only
    // the store's lines whose trigrams hold every needle's are read.
    void scan(int64_t mint, int64_t maxt, bool backward, const std::function<bool(const log_view&)>& each,
              const std::vector<std::vector<uint32_t>>* needles = nullptr) const;
    const log_grams::figures& grams() const { return m_grams.fig(); }
    int64_t last_t() const { return m_last_t; }
    const log_stats& stats() const { return m_st; }

private:
    std::string path_of(int64_t day) const;
    // The whole records of `path`, and the offset after the last, where a crash may have cut it.
    size_t read_file(const std::string& path, std::vector<std::pair<size_t, size_t>>& recs, std::string& data) const;

    std::string m_dir;
    std::string m_dns_root;
    int64_t m_keep_ms{0};
    bool m_open{false};
    int m_fd{-1};
    int64_t m_day{INT64_MIN};
    std::string m_buf;
    int64_t m_last_t{INT64_MIN};
    mutable log_stats m_st;
    mutable log_grams m_grams;
};

// A LogQL query parsed: the selector, the line filters, and the function over them when it is a metric query.
struct logql
{
    std::vector<matcher> selector;
    // The selector's regexes compiled, beside it, null for one that is no regex.
    std::vector<std::shared_ptr<regex>> selector_re;
    struct filter
    {
        enum class kind : uint8_t { contains, not_contains, re, not_re };
        kind k{kind::contains};
        std::string text;
        std::shared_ptr<regex> re;
    };
    std::vector<filter> filters;
    // `| json` or `| logfmt`: each field of a line a label of it (nested JSON joined by `_`; a name a stream label
    // has already gets `_extracted`), and the label filters after it on them: = != =~ !~ on text, > >= < <= == !=
    // on numbers.
    enum class parser : uint8_t { none, json, logfmt };
    parser parse{parser::none};
    struct label_filter
    {
        std::string name, op, value;
        bool numeric{false};
        double number{0};
        std::shared_ptr<regex> re;
    };
    std::vector<label_filter> label_filters;

    // count_over_time, rate, bytes_over_time or bytes_rate; empty for a log query.
    std::string fn;
    int64_t range_ms{0};
    // sum, count, min, max, avg; empty for none.
    std::string agg;
    bool without{false};
    std::vector<std::string> grouping;

    // What the regexes have cost, bytes times their programs, and whether the query spent what it may: a match is
    // false once it has, and the answer says so instead of what it found.
    mutable uint64_t work{0};
    mutable bool     over{false};
};

// What a LogQL query's regexes may cost, in VM instructions times bytes: about two seconds of the loop.
inline constexpr uint64_t logql_max_work = uint64_t{1} << 32;
// The longest LogQL query and the most line filters it may hold.
inline constexpr size_t logql_max_length  = 64 * 1024;
inline constexpr size_t logql_max_filters = 16;

// False with `why` (Loki's message style) when `q` is not in the subset; `is_log` false when it has no selector.
bool parse_logql(std::string_view q, logql& out, bool& is_log, std::string& why);

// The labels of a line, sorted.
void log_labels(const log_view& l, std::string_view instance, label_set& out);
// Whether the line passes, `labels` gaining what a `| json` or `| logfmt` stage extracts from it.
bool logql_matches(const logql& q, label_set& labels, std::string_view text);
// The trigrams each of a query's line filters must find (`|=` and `|~`; none for `!=`, `!~` or a text under three
// bytes), for log_store::scan.
std::vector<std::vector<uint32_t>> logql_needles(const logql& q);

// The `data` member of Loki's query_range answer: streams for a log query, a matrix for a metric query over
// [start, end] at `step`; `limit` lines at most for a log query.
void logql_range(const log_store& s, const logql& q, std::string_view instance, int64_t start, int64_t end,
                 int64_t step, size_t limit, bool backward, std::string& out);
// The same at one time: a metric query's vector, or a log query's newest `limit` lines up to `t`.
void logql_instant(const log_store& s, const logql& q, std::string_view instance, int64_t t, size_t limit,
                   std::string& out);
// The label names, or one label's values, of the lines in [start, end], as Loki's `data` arrays.
void log_label_names(const log_store& s, std::string_view instance, int64_t start, int64_t end, std::string& out);
void log_label_values(const log_store& s, std::string_view instance, std::string_view name, int64_t start, int64_t end,
                      std::string& out);

}   // namespace socketley::metrics
