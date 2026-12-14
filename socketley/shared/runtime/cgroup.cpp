#include "cgroup.h"

#include "../util/size_suffix.h"

#include <cctype>
#include <cerrno>
#include <charconv>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <system_error>

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace socketley::cgroup
{

namespace {

#ifndef SYS_clone3
constexpr long sys_clone3 = 435;
#else
constexpr long sys_clone3 = SYS_clone3;
#endif

// linux/sched.h's struct clone_args up to the cgroup field (CLONE_ARGS_SIZE_VER2), spelled here so <sched.h> and it never meet.
struct clone3_args
{
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls, set_tid, set_tid_size, cgroup;
};
constexpr uint64_t clone_into_cgroup = 0x200000000ULL;

constexpr int dir_flags = O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;

std::string read_at(int dir, const char* file)
{
    std::string out;
    const int fd = ::openat(dir, file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return out;
    char buf[4096];
    for (;;)
    {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n <= 0)
            break;
        out.append(buf, static_cast<size_t>(n));
        if (out.size() > (1u << 20))
            break;
    }
    ::close(fd);
    return out;
}

bool has_word(std::string_view text, std::string_view word)
{
    size_t pos = 0;
    while (pos < text.size())
    {
        while (pos < text.size() && (text[pos] == ' ' || text[pos] == '\n' || text[pos] == '+'))
            ++pos;
        size_t end = pos;
        while (end < text.size() && text[end] != ' ' && text[end] != '\n')
            ++end;
        if (text.substr(pos, end - pos) == word)
            return true;
        pos = end;
    }
    return false;
}

bool blank(std::string_view text)
{
    return text.find_first_not_of(" \n\t") == std::string_view::npos;
}

uint64_t to_u64(std::string_view s)
{
    uint64_t v = 0;
    std::from_chars(s.data(), s.data() + s.size(), v);
    return v;
}

// The number after `key` at the start of a line of a flat-keyed file (cpu.stat, memory.events).
uint64_t keyed(std::string_view text, std::string_view key)
{
    size_t pos = 0;
    while (pos < text.size())
    {
        const size_t nl  = text.find('\n', pos);
        const std::string_view line = text.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
        if (line.size() > key.size() && line.starts_with(key) && line[key.size()] == ' ')
            return to_u64(line.substr(key.size() + 1));
        if (nl == std::string_view::npos)
            break;
        pos = nl + 1;
    }
    return 0;
}

std::string base_name(const std::string& path)
{
    const size_t slash = path.rfind('/');
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

std::string parent_of(const std::string& path)
{
    const size_t slash = path.rfind('/');
    return slash == 0 || slash == std::string::npos ? std::string() : path.substr(0, slash);
}

}   // namespace

double some_avg10(std::string_view text)
{
    if (!text.starts_with("some "))
        return -1;
    const size_t at = text.find("avg10=");
    if (at == std::string_view::npos)
        return -1;
    const std::string_view v = text.substr(at + 6);
    uint64_t whole = 0, frac = 0;
    auto [p, ec] = std::from_chars(v.data(), v.data() + v.size(), whole);
    if (ec != std::errc{})
        return -1;
    unsigned digits = 0;
    if (p < v.data() + v.size() && *p == '.')
        for (++p; p < v.data() + v.size() && *p >= '0' && *p <= '9' && digits < 2; ++p, ++digits)
            frac = frac * 10 + static_cast<uint64_t>(*p - '0');
    while (digits++ < 2)
        frac *= 10;
    return (static_cast<double>(whole) + static_cast<double>(frac) / 100.0) / 100.0;
}


std::string stats_text(const usage& u, const limits& l)
{
    auto seconds = [](uint64_t usec) {
        const std::string cs = std::to_string((usec + 5000) / 10000);
        return cs.size() < 3 ? "0." + std::string(3 - cs.size() - 1, '0') + cs : cs.substr(0, cs.size() - 2) + "." + cs.substr(cs.size() - 2);
    };
    auto ratio = [](double r) {
        if (r < 0)
            return std::string("unknown");
        const std::string s = std::to_string(static_cast<uint64_t>(r * 10000 + 0.5));
        return s.size() < 5 ? "0." + std::string(4 - s.size(), '0') + s : s.substr(0, s.size() - 4) + "." + s.substr(s.size() - 4);
    };
    std::string out;
    out += "memory_limit:" + (l.memory_bytes ? format_memory(l.memory_bytes) : std::string("max")) + "\n";
    out += "cpu_limit:" + (l.cpu_milli ? format_cpu(l.cpu_milli) : std::string("max")) + "\n";
    if (!u.present)
        return out;
    out += "cgroup_memory:" + std::to_string(u.memory_bytes) + "\n";
    out += "cgroup_memory_anon:" + std::to_string(u.memory_anon) + "\n";
    out += "cgroup_memory_file:" + std::to_string(u.memory_file) + "\n";
    out += "cgroup_cpu_seconds:" + seconds(u.cpu_usage_usec) + "\n";
    out += "cgroup_cpu_throttled_seconds:" + seconds(u.cpu_throttled_usec) + "\n";
    out += "cgroup_memory_high_events:" + std::to_string(u.events_high) + "\n";
    out += "cgroup_oom_kills:" + std::to_string(u.events_oom_kill) + "\n";
    out += "cgroup_pids:" + std::to_string(u.pids) + "\n";
    out += "memory_pressure:" + ratio(u.memory_pressure) + "\n";
    out += "cpu_pressure:" + ratio(u.cpu_pressure) + "\n";
    return out;
}

std::string runtime_dir(std::string_view name)
{
    std::string out = "rt-";
    for (unsigned char c : name)
        out += (std::isalnum(c) || c == '-' || c == '_' || c == '.') ? static_cast<char>(c) : '_';
    return out;
}

uint64_t memory_max_above(const std::string& mount, std::string_view own)
{
    uint64_t least = 0;
    std::string at(own);
    for (;;)
    {
        // The root has no memory.max of its own; each level below it may.
        if (!at.empty() && at != "/")
        {
            std::string text;
            if (FILE* f = std::fopen((mount + at + "/memory.max").c_str(), "re"))
            {
                char buf[64];
                const size_t n = std::fread(buf, 1, sizeof buf - 1, f);
                std::fclose(f);
                text.assign(buf, n);
            }
            uint64_t v = 0;
            const auto r = std::from_chars(text.data(), text.data() + text.size(), v);
            if (r.ec == std::errc() && v > 0 && (least == 0 || v < least))
                least = v;
        }
        const size_t slash = at.rfind('/');
        if (slash == std::string::npos || at.size() <= 1)
            break;
        at.resize(slash);
    }
    return least;
}

uint64_t own_memory_max()
{
    std::string text;
    if (FILE* f = std::fopen("/proc/self/cgroup", "re"))
    {
        char buf[4096];
        const size_t n = std::fread(buf, 1, sizeof buf, f);
        std::fclose(f);
        text.assign(buf, n);
    }
    const std::string own = own_path(text);
    return own.empty() ? 0 : memory_max_above("/sys/fs/cgroup", own);
}

std::string own_path(std::string_view text)
{
    size_t pos = 0;
    while (pos < text.size())
    {
        const size_t nl = text.find('\n', pos);
        const std::string_view line = text.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
        if (line.starts_with("0::"))
            return std::string(line.substr(3));
        if (nl == std::string_view::npos)
            break;
        pos = nl + 1;
    }
    return {};
}

bool is_runtime_cgroup(std::string_view own, std::string_view name)
{
    const std::string dir = "/" + runtime_dir(name);
    if (own.ends_with(dir))
        return true;
    const size_t slash = own.rfind('/');
    if (slash == std::string_view::npos || !own.substr(slash + 1).starts_with("shard-"))
        return false;
    return own.substr(0, slash).ends_with(dir);
}

tree::~tree()
{
    close();
}

void tree::close()
{
    if (m_root >= 0)
        ::close(m_root);
    m_root = -1;
    m_controllers.clear();
    m_cpuset = false;
}

bool tree::write_at(int dir, const char* file, std::string_view value, std::string& err) const
{
    const int fd = ::openat(dir, file, O_WRONLY | O_CLOEXEC | O_NOFOLLOW | (m_image ? O_CREAT | O_TRUNC : 0), 0644);
    if (fd < 0)
    {
        err = std::string("cannot open ") + file + " in " + m_path + ": " + std::strerror(errno);
        return false;
    }
    const ssize_t n = ::write(fd, value.data(), value.size());
    const int e = errno;
    ::close(fd);
    if (n != static_cast<ssize_t>(value.size()))
    {
        err = std::string("cannot write '") + std::string(value) + "' to " + file + " in " + m_path + ": "
            + (n < 0 ? std::strerror(e) : "short write");
        return false;
    }
    return true;
}

bool tree::controllers_for_children(int dir, bool on, std::string& err) const
{
    std::string v;
    for (const std::string& c : m_controllers)
        v += (v.empty() ? "" : " ") + std::string(on ? "+" : "-") + c;
    return write_at(dir, "cgroup.subtree_control", v, err);
}

bool tree::open(const std::string& mount, const std::string& own, pid_t self, bool image)
{
    close();
    m_image = image;
    // The root of a cgroup namespace is one a container's only process may take; the machine's own root holds every
    // other process, which the check below refuses.
    if (own.empty() || own[0] != '/')
    {
        m_why = "/proc/self/cgroup names no cgroup v2 path (cgroup v1 is not supported)";
        return false;
    }
    std::string path = own == "/" ? std::string() : own;
    int fd = ::open((mount + path).c_str(), dir_flags);
    if (fd < 0)
    {
        m_why = "cannot open its cgroup " + mount + path + ": " + std::strerror(errno);
        return false;
    }
    // A daemon already in daemon/, as a re-exec in place finds itself, takes the cgroup above it.
    bool inside = false;
    if (base_name(path) == "daemon")
    {
        const int up = ::openat(fd, "..", dir_flags & ~O_NOFOLLOW);
        if (up >= 0 && has_word(read_at(up, "cgroup.subtree_control"), "memory"))
        {
            ::close(fd);
            fd     = up;
            path   = parent_of(path);
            inside = true;
        }
        else if (up >= 0)
            ::close(up);
    }
    m_path = path.empty() ? mount : mount + path;
    auto refuse = [&](std::string why)
    {
        ::close(fd);
        m_why = std::move(why);
        return false;
    };

    const std::string ctl = read_at(fd, "cgroup.controllers");
    if (!has_word(ctl, "memory") || !has_word(ctl, "cpu"))
        return refuse("its cgroup " + m_path + " is not given the memory and cpu controllers (the unit needs Delegate=memory cpu cpuset pids)");
    if (::faccessat(fd, "cgroup.subtree_control", W_OK, 0) != 0 || ::faccessat(fd, "cgroup.procs", W_OK, 0) != 0)
        return refuse("its cgroup " + m_path + " is not delegated to this user (the unit needs Delegate=memory cpu cpuset pids)");

    if (!inside)
    {
        // The kernel lets only a cgroup without processes of its own give controllers to its children, so the daemon
        // must be alone in it to move itself down.
        const std::string procs = read_at(fd, "cgroup.procs");
        const std::string me    = std::to_string(self);
        size_t pos = 0;
        while (pos < procs.size())
        {
            const size_t nl = procs.find('\n', pos);
            const std::string_view p(procs.data() + pos, (nl == std::string::npos ? procs.size() : nl) - pos);
            if (!p.empty() && p != me)
                return refuse("its cgroup " + m_path + " holds other processes than the daemon (start it in a unit or a scope of its own with Delegate=yes)");
            if (nl == std::string::npos)
                break;
            pos = nl + 1;
        }
        if (::mkdirat(fd, "daemon", 0755) != 0 && errno != EEXIST)
            return refuse("cannot make " + m_path + "/daemon: " + std::strerror(errno));
        const int d = ::openat(fd, "daemon", dir_flags);
        std::string err;
        const bool moved = d >= 0 && write_at(d, "cgroup.procs", me, err);
        if (d >= 0)
            ::close(d);
        if (!moved)
            return refuse(err.empty() ? "cannot open " + m_path + "/daemon" : err);
    }

    for (const char* c : {"memory", "cpu", "pids", "cpuset"})
        if (has_word(ctl, c))
            m_controllers.emplace_back(c);
    m_cpuset = has_word(ctl, "cpuset");
    m_root   = fd;
    std::string err;
    if (!controllers_for_children(fd, true, err))
    {
        close();
        m_why = err;
        return false;
    }
    m_why.clear();
    sweep();
    return true;
}

void tree::remove_shards(int dir) const
{
    const int fd = ::openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return;
    DIR* d = ::fdopendir(fd);
    if (!d)
    {
        ::close(fd);
        return;
    }
    std::vector<std::string> names;
    while (dirent* e = ::readdir(d))
        if (std::strncmp(e->d_name, "shard-", 6) == 0)
            names.emplace_back(e->d_name);
    ::closedir(d);
    for (const std::string& n : names)
    {
        if (m_image)
        {
            const int sub = ::openat(dir, n.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
            if (DIR* s = sub >= 0 ? ::fdopendir(sub) : nullptr)
            {
                std::vector<std::string> files;
                while (dirent* e = ::readdir(s))
                    if (e->d_type == DT_REG)
                        files.emplace_back(e->d_name);
                for (const std::string& f : files)
                    ::unlinkat(::dirfd(s), f.c_str(), 0);
                ::closedir(s);
            }
            else if (sub >= 0)
                ::close(sub);
        }
        ::unlinkat(dir, n.c_str(), AT_REMOVEDIR);
    }
}

int tree::place(std::string_view name, int shard, std::string& err)
{
    if (!active())
    {
        err = m_why;
        return -1;
    }
    const std::string dir = runtime_dir(name);
    if (::mkdirat(m_root, dir.c_str(), 0755) != 0 && errno != EEXIST)
    {
        err = "cannot make " + m_path + "/" + dir + ": " + std::strerror(errno);
        return -1;
    }
    const int rt = ::openat(m_root, dir.c_str(), dir_flags);
    if (rt < 0)
    {
        err = "cannot open " + m_path + "/" + dir + ": " + std::strerror(errno);
        return -1;
    }
    if (shard < 0)
    {
        // One that ran sharded before keeps its shards' cgroups, and no process may join a cgroup that gives controllers to children.
        if (!blank(read_at(rt, "cgroup.subtree_control")))
        {
            remove_shards(rt);
            if (!controllers_for_children(rt, false, err))
            {
                ::close(rt);
                return -1;
            }
        }
        return rt;
    }
    if (!has_word(read_at(rt, "cgroup.subtree_control"), "memory") && !controllers_for_children(rt, true, err))
    {
        ::close(rt);
        return -1;
    }
    const std::string sh = "shard-" + std::to_string(shard);
    if (::mkdirat(rt, sh.c_str(), 0755) != 0 && errno != EEXIST)
    {
        err = "cannot make " + m_path + "/" + dir + "/" + sh + ": " + std::strerror(errno);
        ::close(rt);
        return -1;
    }
    const int s = ::openat(rt, sh.c_str(), dir_flags);
    if (s < 0)
        err = "cannot open " + m_path + "/" + dir + "/" + sh + ": " + std::strerror(errno);
    ::close(rt);
    return s;
}

bool tree::apply(std::string_view name, const limits& l, std::string& err)
{
    if (!active())
    {
        err = m_why;
        return false;
    }
    const std::string dir = runtime_dir(name);
    if (::mkdirat(m_root, dir.c_str(), 0755) != 0 && errno != EEXIST)
    {
        err = "cannot make " + m_path + "/" + dir + ": " + std::strerror(errno);
        return false;
    }
    const int rt = ::openat(m_root, dir.c_str(), dir_flags);
    if (rt < 0)
    {
        err = "cannot open " + m_path + "/" + dir + ": " + std::strerror(errno);
        return false;
    }
    bool ok = true;
    const std::string max = l.memory_bytes ? std::to_string(l.memory_bytes) : std::string("max");
    // memory.high is left at max: without swap a runaway held there stalls instead of reaching the kill at memory.max,
    // whose reclaim already comes first.
    ok = ok && write_at(rt, "memory.max", max, err) && write_at(rt, "memory.high", "max", err);
    // Without swap a limit is one the runtime cannot page its way past; a kernel without swap accounting has no file.
    if (ok && (m_image || ::faccessat(rt, "memory.swap.max", W_OK, 0) == 0))
        ok = write_at(rt, "memory.swap.max", l.memory_bytes ? "0" : "max", err);
    const std::string quota = l.cpu_milli ? std::to_string(uint64_t{l.cpu_milli} * cpu_period_usec / 1000) : std::string("max");
    ok = ok && write_at(rt, "cpu.max", quota + " " + std::to_string(cpu_period_usec), err);
    if (ok && m_cpuset)
        ok = write_at(rt, "cpuset.cpus", l.cpus.empty() ? std::string("\n") : l.cpus, err);
    for (const std::string& c : m_controllers)
        if (ok && c == "pids")
            ok = write_at(rt, "pids.max", std::to_string(pids_max), err);
    ::close(rt);
    return ok;
}

namespace {

usage read_dir(int rt)
{
    usage u;
    u.present      = true;
    u.memory_bytes = to_u64(read_at(rt, "memory.current"));
    const std::string stat = read_at(rt, "memory.stat");
    u.memory_anon  = keyed(stat, "anon");
    u.memory_file  = keyed(stat, "file");
    const std::string max = read_at(rt, "memory.max");
    u.memory_limit = max.starts_with("max") ? 0 : to_u64(max);
    const std::string cpu = read_at(rt, "cpu.stat");
    u.cpu_usage_usec     = keyed(cpu, "usage_usec");
    u.cpu_throttled_usec = keyed(cpu, "throttled_usec");
    u.nr_throttled       = keyed(cpu, "nr_throttled");
    const std::string ev = read_at(rt, "memory.events");
    u.events_high     = keyed(ev, "high");
    u.events_max      = keyed(ev, "max");
    u.events_oom      = keyed(ev, "oom");
    u.events_oom_kill = keyed(ev, "oom_kill");
    u.pids            = to_u64(read_at(rt, "pids.current"));
    u.memory_pressure = some_avg10(read_at(rt, "memory.pressure"));
    u.cpu_pressure    = some_avg10(read_at(rt, "cpu.pressure"));
    const std::string cpu_max = read_at(rt, "cpu.max");
    if (!cpu_max.starts_with("max"))
    {
        const size_t sp = cpu_max.find(' ');
        const uint64_t quota = to_u64(cpu_max.substr(0, sp)), period = sp == std::string::npos ? 0 : to_u64(cpu_max.substr(sp + 1));
        if (period)
            u.cpu_limit_milli = static_cast<uint32_t>(quota * 1000 / period);
    }
    return u;
}

}   // namespace

usage tree::read(std::string_view name) const
{
    if (!active())
        return {};
    const std::string dir = runtime_dir(name);
    const int rt = ::openat(m_root, dir.c_str(), dir_flags);
    if (rt < 0)
        return {};
    usage u = read_dir(rt);
    ::close(rt);
    return u;
}

usage tree::read_root() const
{
    return active() ? read_dir(m_root) : usage{};
}

void tree::remove(std::string_view name)
{
    if (!active())
        return;
    const std::string dir = runtime_dir(name);
    const int rt = ::openat(m_root, dir.c_str(), dir_flags);
    if (rt < 0)
        return;
    remove_shards(rt);
    ::close(rt);
    if (m_image)
    {
        const int sub = ::openat(m_root, dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (DIR* s = sub >= 0 ? ::fdopendir(sub) : nullptr)
        {
            std::vector<std::string> files;
            while (dirent* e = ::readdir(s))
                if (e->d_type == DT_REG)
                    files.emplace_back(e->d_name);
            for (const std::string& f : files)
                ::unlinkat(::dirfd(s), f.c_str(), 0);
            ::closedir(s);
        }
        else if (sub >= 0)
            ::close(sub);
    }
    ::unlinkat(m_root, dir.c_str(), AT_REMOVEDIR);
}

void tree::sweep(const std::vector<std::string>& keep)
{
    if (!active() || m_image)
        return;
    const int fd = ::openat(m_root, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR* d = fd >= 0 ? ::fdopendir(fd) : nullptr;
    if (!d)
    {
        if (fd >= 0)
            ::close(fd);
        return;
    }
    std::vector<std::string> names;
    while (dirent* e = ::readdir(d))
        if (std::strncmp(e->d_name, "rt-", 3) == 0 && std::find(keep.begin(), keep.end(), e->d_name) == keep.end())
            names.emplace_back(e->d_name);
    ::closedir(d);
    // The kernel refuses to remove one a process is still in, which is what keeps a live worker's cgroup.
    for (const std::string& n : names)
    {
        const int rt = ::openat(m_root, n.c_str(), dir_flags);
        if (rt < 0)
            continue;
        remove_shards(rt);
        ::close(rt);
        ::unlinkat(m_root, n.c_str(), AT_REMOVEDIR);
    }
}

tree& host()
{
    static tree t;
    return t;
}

pid_t fork_into(int cgroup_fd)
{
    if (cgroup_fd < 0)
        return ::fork();
    clone3_args a{};
    a.flags       = clone_into_cgroup;
    a.exit_signal = SIGCHLD;
    a.cgroup      = static_cast<uint64_t>(cgroup_fd);
    const long r = ::syscall(sys_clone3, &a, sizeof a);
    if (r >= 0)
        return static_cast<pid_t>(r);
    // Only a kernel that has no clone3, or none that takes a cgroup, is moved the old way; any other refusal is the cgroup's, and the child is not made.
    if (errno != ENOSYS && errno != E2BIG)
        return -1;
    const int procs = ::openat(cgroup_fd, "cgroup.procs", O_WRONLY | O_CLOEXEC);
    if (procs < 0)
        return -1;
    const pid_t child = ::fork();
    if (child == 0)
    {
        if (::write(procs, "0", 1) != 1)
            _exit(127);
        ::close(procs);
        return 0;
    }
    ::close(procs);
    return child;
}

}   // namespace socketley::cgroup
