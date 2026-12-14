#pragma once
// What a shield runs on its worker: the ban list, the socket its runtimes report on, the ban file they read, the XDP
// program on its interfaces, the trap ports, its lists and the links to the other shields of --nodes.
#include <array>
#include <atomic>
#include <chrono>
#include <deque>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "shield_bans.h"
#include "shield_xdp.h"
#include "../../shared/cluster/nodes_file.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/event_loop_definitions.h"
#include "../../shared/net/failure_bar.h"
#include "../../shared/persist/file_stamp.h"

class shield_instance;

namespace socketley::cluster
{
class node_links;
}

namespace socketley::shield
{

class shield_run : public io_handler
{
public:
    shield_run(shield_instance& owner, event_loop& loop);
    ~shield_run() override;
    shield_run(const shield_run&) = delete;
    shield_run& operator=(const shield_run&) = delete;

    bool start(std::string& why);
    void stop();
    bool drained() const;
    void on_loop_turn();
    void on_cqe(struct io_uring_cqe* cqe) override;

    std::string stats() const;
    // `bans [--json]`, `ban <prefix> [<duration>]`, `unban <prefix>`, `why <address>`; text that opens with "error"
    // is a refusal.
    std::string verb(const std::vector<std::string>& words);
    // The ports this daemon's runtimes are given, which no trap takes.
    void daemon_ports(const std::vector<uint16_t>& ports);
    // A script's word (socketley.shield): a ban, its lifting, the packet rate of one source.
    bool script_ban(std::string_view prefix, int64_t seconds, std::string& why);
    bool script_unban(std::string_view prefix);
    void script_rate(uint64_t per_second);

    // The ports trapped now, TCP.
    const std::vector<uint16_t>& traps() const { return m_trap_ports; }

private:
    struct listener
    {
        uint16_t port{0};
        int fd{-1};
        io_request req{};
        bool pending{false};
    };
    struct list_source
    {
        std::string source;    // as the flag names it
        bool allow{false};
        std::string path;      // the file read: the source, or the copy of a URL
        int64_t next_ms{0};    // when a URL is fetched again
        std::string status;
        socketley::file_stamp stamp;
        std::vector<ip_block> prefixes;
        size_t skipped{0};
        int index{-1};         // a block list's bit in the table
    };

    // Reports.
    bool open_reports(std::string& why);
    void arm_reports();
    void drain_reports();
    void take(const report& r);
    // A ban from an event, through the script's word; `duration_ms` -1 for what the history says.
    bool ban_event(const ip_block& who, reason why, std::string_view source, int64_t duration_ms = -1,
                   std::string_view ja4 = {});
    void apply(const std::vector<ban_table::change>& changes, bool tell_nodes, std::string_view origin = {});
    void mark_dirty();
    void write_bans();
    void persist();

    // The tick: bans that ended, lists due, the file and the state, the nodes.
    void arm_tick();
    void tick();
    void arm_flush();

    // Traps.
    void open_traps();
    void arm_trap(listener& l);
    void trap_done(listener& l, struct io_uring_cqe* cqe);
    // A trapped connection held open, its scanner left waiting, the oldest let go when the pit is full.
    void tarpit(int fd);
    void release_tarpit(bool all);

    // What is never banned.
    void build_never();

    // Lists.
    void configure_lists();
    void read_lists(bool force);
    void fetch_due();
    void finish_fetch();

    // Nodes.
    bool start_nodes(std::string& why);
    bool node_frame(uint32_t from, char tag, std::string_view body);
    void tell_nodes(char tag, const std::string& body);
    void sync_nodes();
    std::string ban_line(const ip_block& p, const ban_table::entry& e, int64_t now_ms) const;

    std::string answer_bans(bool json) const;
    std::string answer_why(std::string_view addr) const;

    shield_instance& m_owner;
    event_loop& m_loop;
    std::string m_dir;
    ban_table m_table;
    xdp_filter m_xdp;
    std::string m_xdp_off;   // why XDP does not filter, empty while it does

    int m_report_fd{-1};
    std::string m_report_path;
    io_request m_report_req{};
    bool m_report_armed{false};
    // TLS handshakes naming no name, three in ten minutes before a ban.
    socketley::failure_bar m_tls_bar{3, std::chrono::minutes(10)};

    io_request m_tick_req{};
    struct __kernel_timespec m_tick_ts{};
    bool m_tick_armed{false};
    io_request m_flush_req{};
    struct __kernel_timespec m_flush_ts{};
    bool m_flush_armed{false};
    bool m_dirty{false};
    bool m_state_dirty{false};
    int64_t m_written_ms{0};

    std::vector<std::unique_ptr<listener>> m_traps;
    std::vector<uint16_t> m_trap_ports;
    // The XDP SYN stage's inputs, looked at each tick: the sysctl every time, the listening ports every fifth.
    void syn_watch(bool ports);
    uint32_t m_syn_ticks{0};
    std::vector<uint16_t> m_daemon_ports;
    // The tarpit: descriptors of trapped connections and when each is let go, oldest first.
    std::deque<std::pair<int, int64_t>> m_tarpit;
    size_t m_tarpit_max{0};

    std::vector<list_source> m_lists;
    std::thread m_fetcher;
    bool m_fetching{false};
    struct fetched
    {
        size_t at;
        std::string source, status;
        bool ok;
    };
    std::vector<fetched> m_fetch_out;
    // What the fetching thread fills and the flag it sets when done, shared with it so a shield that stops while a
    // list is on its way can leave the thread to finish alone.
    std::pair<std::shared_ptr<std::vector<fetched>>, std::shared_ptr<std::atomic<bool>>> m_fetch_job;
    // The prefixes put into the kernel's allow tries, taken out again when what is never banned changes.
    std::vector<ip_block> m_allow_in_kernel;

    socketley::cluster::nodes_config m_nodes;
    std::unique_ptr<socketley::cluster::node_links> m_links;
    std::vector<bool> m_node_up;
    // Frames taken from each node in the current minute, past which more are dropped.
    std::vector<uint32_t> m_node_frames;
    int64_t m_node_minute{0};
    std::vector<ip_block> m_node_addresses;

    bool m_stopped{false};
    struct counters
    {
        uint64_t reports{0}, bad_reports{0}, banned{0}, unbanned{0}, from_nodes{0}, to_nodes{0}, node_dropped{0},
            trapped{0}, script_spared{0}, tarpitted{0};
        std::array<uint64_t, reasons> by_reason{};
    } m_c;
};

}   // namespace socketley::shield
