#pragma once
// A shield runtime: one ban list for this host, fed by the runtimes that report to it (--shield <name>), by lists
// (--blocklist, --allowlist) and by the shields of --nodes, and enforced in the drivers of --interface by XDP and at
// every runtime's accept.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/runtime/run_holder.h"
#include "../../shared/runtime/runtime_instance.h"

namespace socketley::shield
{
class shield_run;
}

class shield_instance : public runtime_instance
{
public:
    explicit shield_instance(std::string_view name);
    ~shield_instance() override;

    // The interfaces XDP is attached to (--interface), comma-separated; none filters on no interface.
    void set_interfaces(std::string_view v) { m_interfaces = std::string(v); }
    std::string_view get_interfaces() const { return m_interfaces; }
    // The other shields it shares bans with (--nodes), a nodes file.
    void set_nodes(std::string_view v) { m_nodes = std::string(v); }
    std::string_view get_nodes() const { return m_nodes; }
    // Lists of addresses it bans and never bans (--blocklist, --allowlist): files and https:// addresses.
    void set_blocklist(std::string_view v) { m_blocklist = std::string(v); }
    std::string_view get_blocklist() const { return m_blocklist; }
    void set_allowlist(std::string_view v) { m_allowlist = std::string(v); }
    std::string_view get_allowlist() const { return m_allowlist; }

    socketley::shield::shield_run* run() const { return m_run.get(); }
    // <state>/shield/<name>.
    std::string state_dir() const;

    std::string config_refusal() const override;
    void on_cqe(struct io_uring_cqe* cqe) override;
    bool setup(event_loop& loop) override;
    void teardown(event_loop& loop) override;
    void on_loop_turn() override;
    bool runs_drained() override;
    size_t get_connection_count() const override;
    std::string stats_lines() const override;
    bool run_verb(uint64_t ticket, const worker_proto::verb_call& call) override;
    void on_runtime_map(std::string_view payload) override;
    bool wants_runtime_map() const override { return true; }

private:
    std::string m_interfaces, m_nodes, m_blocklist, m_allowlist;
    std::vector<uint16_t> m_daemon_ports;
    socketley::run_holder<socketley::shield::shield_run> m_run;
};
