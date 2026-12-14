#pragma once
// The log lines a metrics runtime collects itself, so a server needs no promtail, Alloy, Vector or Fluent Bit beside
// it: this machine's journal, log files by a glob, and syslog from the network (a router, a NAS). Each is a line of
// the --scrape file, as promtail has them among its scrape_configs, and every line it brings goes into --logs as a
// stream of its own, answered over Loki's API like the daemon's lines.
//
//   name journal:[/dir] [unit=a.service,b.service] [priority=warning] [label=value ...]
//   name file:/var/log/nginx/*.log [label=value ...]
//   name syslog://[addr]:port [rate-limit=n] [label=value ...]     (syslog+udp:// or syslog+tcp:// for one of them,
//                                                                    syslog+tls:// for RFC 5425 under --tls)
//
// A journal file's entries and a log file's bytes are read as far as the store holds their lines, and that position
// is saved with them (log_store::set_position), so a restart neither loses a line nor collects one twice.
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "metrics_types.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/event_loop_definitions.h"

class runtime_instance;
class tls_context;

namespace socketley
{
class file_io;
namespace net
{
class udp_ports;
}
}

namespace socketley::metrics
{

class log_store;

struct log_source_config
{
    enum class kind : uint8_t { journal, file, syslog };
    kind k{kind::journal};
    // The line's name, every line's job label.
    std::string name;
    size_t line_no{0};
    // journal: a directory of journal files, empty for this machine's; file: the glob; syslog: the address bound.
    std::string where;
    uint16_t port{0};
    // syslog: over UDP, TCP, or TCP in TLS (RFC 5425) with the runtime's --tls certificate.
    bool udp{false}, tcp{false}, tls{false};
    // journal: the units taken (none: every one), and the least urgent priority taken.
    std::vector<std::string> units;
    int max_priority{7};
    // syslog: lines a second taken from one sender, as --rate-limit counts requests.
    uint32_t rate_limit{0};
    // The line's own labels, sorted.
    label_set labels;
    bool operator==(const log_source_config&) const = default;
};

// Whether `url` names a log source rather than a target to scrape.
bool is_log_url(std::string_view url);
// A --scrape line whose url is_log_url: its fields after the url, false with `why`.
bool parse_log_source(std::string_view name, std::string_view url, const std::vector<std::string_view>& options,
                      log_source_config& out, std::string& why);

struct collect_figures
{
    uint64_t lines{0};
    uint64_t bytes{0};
    // Lines a sender sent past its rate-limit=, and messages longer than a line may be.
    uint64_t refused{0};
    uint64_t cut{0};
    // Journal entries not whole where their file said one is, fields compressed in a way that would not open.
    uint64_t corrupt{0};
    uint64_t unopened{0};
    // Files a source would read and may not.
    uint64_t denied{0};
    uint64_t rotations{0};
    uint64_t truncations{0};
};

class log_collector
{
public:
    // `udp` is the owner's one set of datagram ports, which claims every receive of `owner`; `tls` the runtime's
    // certificate (--tls), none without it.
    log_collector(event_loop& loop, file_io& io, io_handler& owner, runtime_instance& rt, log_store& logs,
                  net::udp_ports& udp, const tls_context* tls);
    ~log_collector();
    log_collector(const log_collector&) = delete;
    log_collector& operator=(const log_collector&) = delete;

    // The sources the --scrape file names now: one whose line did not change goes on as it was, a new one starts and
    // one gone stops; false with `why` when a new one cannot start (refused at the runtime's start, said in the log
    // after an edit).
    bool configure(const std::vector<log_source_config>& sources, std::string& why);
    // The work a timer does: a look at every file, for a change inotify did not tell, and the store written when
    // much waits.
    void tick(int64_t now);
    // A completion of a syslog connection or a file read; false when it is none of the collector's.
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    void on_loop_turn();
    void stop();
    bool drained() const;
    size_t size() const { return m_sources.size(); }

    const collect_figures& figures() const { return m_fig; }
    // One line a source for the CLI's stats: its name, kind, lines, and what is wrong with it.
    void stats_lines(std::string& out) const;

    struct source;

    // What every source shares, open to them since the kinds of source live in the .cpp alone.
    event_loop& m_loop;
    file_io& m_io;
    io_handler& m_owner;
    runtime_instance& m_rt;
    log_store& m_logs;
    net::udp_ports& m_udp;
    const tls_context* m_tls;
    std::vector<std::unique_ptr<source>> m_sources;
    // Sources replaced or gone, kept until the ring owes them nothing.
    std::vector<std::unique_ptr<source>> m_retired;
    collect_figures m_fig;
    bool m_stopped{false};
};

}   // namespace socketley::metrics
