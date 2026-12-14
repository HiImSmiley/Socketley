#pragma once
// The cgroup v2 subtree the daemon was delegated: the daemon in daemon/, every runtime in rt-<name>/, its limits written and its use read back.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "limit_values.h"

#include <sys/types.h>

namespace socketley::cgroup
{

// What one runtime may use, each zero or empty for no limit.
struct limits
{
    uint64_t    memory_bytes = 0;
    // Thousandths of a core, so 0.5 is 500.
    uint32_t    cpu_milli = 0;
    // A cpuset list as cpuset.cpus takes it.
    std::string cpus;

    bool operator==(const limits&) const = default;
};

// What a runtime's cgroup says about it, summed over its shards.
struct usage
{
    bool     present = false;
    uint64_t memory_bytes = 0;
    // Of memory_bytes, what its processes and their children hold themselves and what is page cache (memory.stat).
    uint64_t memory_anon = 0;
    uint64_t memory_file = 0;
    // Zero when the file says max.
    uint64_t memory_limit = 0;
    // cpu.max as thousandths of a core, zero for max.
    uint32_t cpu_limit_milli = 0;
    uint64_t cpu_usage_usec = 0;
    uint64_t cpu_throttled_usec = 0;
    uint64_t nr_throttled = 0;
    uint64_t events_high = 0;
    uint64_t events_max = 0;
    uint64_t events_oom = 0;
    uint64_t events_oom_kill = 0;
    uint64_t pids = 0;
    // PSI "some" over the last ten seconds as a fraction, negative on a kernel that keeps no pressure figures.
    double   memory_pressure = -1;
    double   cpu_pressure = -1;
};

// The cpu.max period, 100 ms as systemd and the kernel default to.
inline constexpr uint32_t cpu_period_usec = 100000;
// The most threads and processes one runtime may hold, so one that spawns without end cannot take the machine's pids.
inline constexpr uint32_t pids_max = 4096;
// What `stats` prints about a runtime's cgroup, a `key:value` line each.
std::string stats_text(const usage& u, const limits& l);

// A PSI file's "some avg10=1.23 ..." as 0.0123, negative when it says nothing.
double some_avg10(std::string_view pressure_file);

// The directory a runtime's cgroup has, its name kept to the characters valid_runtime_name allows.
std::string runtime_dir(std::string_view name);

// The first line of `/proc/self/cgroup` that names the unified hierarchy, as its path ("/user.slice/..."), or empty.
std::string own_path(std::string_view proc_self_cgroup);
// Whether `own` is the cgroup the daemon made for the runtime `name` (or one of its shards'), whose pressure is its own.
bool is_runtime_cgroup(std::string_view own, std::string_view name);

// The least memory.max from the cgroup `own` (a path as own_path gives it) up to the hierarchy's root at `mount`:
// what bounds the process's memory, page cache included. 0 when none is set (every level says max, or none is read).
uint64_t memory_max_above(const std::string& mount, std::string_view own);
// memory_max_above for this process, at /sys/fs/cgroup.
uint64_t own_memory_max();

class tree
{
public:
    tree() = default;
    tree(const tree&) = delete;
    tree& operator=(const tree&) = delete;
    ~tree();

    // Takes the cgroup at `mount` + `own` as this daemon's: it moves itself into daemon/ and gives its children the
    // memory, cpu and pids controllers (and cpuset where there is one).  False, with refusal() saying why, when the
    // cgroup is not one this user was delegated.  `image` is a test's copy of a tree, whose files are created, not found.
    bool open(const std::string& mount, const std::string& own, pid_t self, bool image = false);
    void close();

    bool active() const { return m_root >= 0; }
    // Why this daemon has no cgroups to give its runtimes, empty while it has.
    const std::string& refusal() const { return m_why; }
    bool has_cpuset() const { return m_cpuset; }
    // The delegated cgroup, as a path under the mount.
    const std::string& path() const { return m_path; }

    // A descriptor of the cgroup the worker of `name` runs in (shard `shard`, or -1 for an unsharded runtime), made when
    // missing, for fork_into and then the caller to close; -1 with `err` when it cannot be made.
    int  place(std::string_view name, int shard, std::string& err);
    // Writes the limits into the runtime's cgroup, at once for processes already in it.
    bool apply(std::string_view name, const limits& l, std::string& err);
    usage read(std::string_view name) const;
    // The same of the whole delegated cgroup, the daemon and every runtime together, and what the unit limits it to.
    usage read_root() const;
    // The runtime's cgroup and its shards' removed, which the kernel does only once no process is left in them.
    void remove(std::string_view name);
    // Every rt-* cgroup that has no process in it removed, but those of the runtimes `keep` names (by runtime_dir), which
    // a restart finds from runtimes since removed and a removal leaves while its worker is still on its way out.
    void sweep(const std::vector<std::string>& keep = {});

private:
    bool write_at(int dir, const char* file, std::string_view value, std::string& err) const;
    bool controllers_for_children(int dir, bool on, std::string& err) const;
    void remove_shards(int dir) const;

    int         m_root = -1;
    std::string m_path;
    std::string m_why = "the daemon has not looked for a cgroup";
    bool        m_image = false;
    bool        m_cpuset = false;
    // The controllers this tree gives its children, as subtree_control takes them.
    std::vector<std::string> m_controllers;
};

// The daemon's tree, opened once at its start; inactive in a worker and in a CLI.
tree& host();

// fork(), but into the cgroup `cgroup_fd` names when it is one, through clone3(CLONE_INTO_CGROUP) so the child never
// runs outside it; a kernel without clone3 moves the child through cgroup.procs before it returns to the caller.  As
// with fork(), the child may only make async-signal-safe calls before it execs.
pid_t fork_into(int cgroup_fd);

}   // namespace socketley::cgroup
