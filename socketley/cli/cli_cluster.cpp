#include "cli.h"
#include "../daemon/ipc_client.h"
#include "command_hashing.h"
#include "../shared/cluster/cluster_discovery.h"
#include "../shared/cluster/cluster_state.h"
#include "../shared/json/json_doc.h"
#include "../shared/persist/read_file.h"
#include "../shared/runtime/stats_text.h"

#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>
#include <chrono>
#include <thread>
#include <iomanip>
#include <ctime>
#include <unistd.h>
#include <dirent.h>
#include "../shared/util/transparent_string.h"

namespace {

using socketley::json::int_of;
using socketley::json::string_of;

// What a daemon's file in the cluster directory may be, as the daemon's own scan bounds it.
constexpr size_t cluster_file_max = size_t{4} << 20;

struct cluster_daemon
{
    std::string name;
    std::string host;
    int64_t heartbeat = 0;
    struct rt_info
    {
        std::string name;
        std::string type;
        std::string group;
        uint16_t port = 0;
        std::string state;
        int64_t connections = 0;
    };
    std::vector<rt_info> runtimes;
    bool stale = false;
};

std::vector<cluster_daemon> load_cluster_dir(const std::string& dir)
{
    std::vector<cluster_daemon> daemons;
    time_t now = std::time(nullptr);

    DIR* d = opendir(dir.c_str());
    if (!d)
        return daemons;

    struct dirent* entry;
    while ((entry = readdir(d)) != nullptr)
    {
        std::string_view fname(entry->d_name);
        // The ".json" test is also what keeps a half-written "<name>.json.tmp"
        // out; see the longer note in cluster_discovery.cpp::scan().
        if (fname.size() < 6 || fname.substr(fname.size() - 5) != ".json")
            continue;

        // As the daemon reads them: a regular file of at most a claim's size, since other machines write this directory.
        std::string path = dir + "/" + std::string(fname);
        std::string content;
        if (!socketley::read_file(path, content, {.max_bytes = cluster_file_max, .regular_only = true}))
            continue;

        socketley::json::jvalue doc;
        if (!socketley::json::json_reader(content).document(doc))
            continue;

        cluster_daemon cd;
        cd.name = std::string(string_of(doc, "daemon"));
        cd.host = std::string(string_of(doc, "host"));
        cd.heartbeat = int_of(doc, "heartbeat");

        if (cd.name.empty())
            continue;

        cd.stale = (now - cd.heartbeat) > 10;

        if (const auto* list = socketley::json::member(doc, "runtimes"))
            for (const auto& obj : list->items)
            {
                cluster_daemon::rt_info rt;
                rt.name = std::string(string_of(obj, "name"));
                rt.type = std::string(string_of(obj, "type"));
                rt.group = std::string(string_of(obj, "group"));
                rt.port = static_cast<uint16_t>(int_of(obj, "port"));
                rt.state = std::string(string_of(obj, "state"));
                rt.connections = int_of(obj, "connections");
                cd.runtimes.push_back(std::move(rt));
            }

        daemons.push_back(std::move(cd));
    }

    closedir(d);
    return daemons;
}

std::string format_heartbeat_ago(int64_t heartbeat)
{
    time_t now = std::time(nullptr);
    int64_t diff = now - heartbeat;
    if (diff < 0) diff = 0;

    if (diff < 60)
        return std::to_string(diff) + "s ago";
    if (diff < 3600)
        return std::to_string(diff / 60) + "m ago";
    return std::to_string(diff / 3600) + "h ago";
}

} // namespace

// ─── Subcommand implementations ───

static int cluster_ls(const std::string& dir)
{
    auto daemons = load_cluster_dir(dir);
    if (daemons.empty())
        return 0;

    std::cout << std::left
              << std::setw(14) << "DAEMON"
              << std::setw(18) << "HOST"
              << std::setw(10) << "RUNTIMES"
              << std::setw(10) << "RUNNING"
              << "HEARTBEAT\n";

    for (const auto& d : daemons)
    {
        int running = 0;
        for (const auto& rt : d.runtimes)
            if (rt.state == "running") ++running;

        std::string hb = d.stale ? "stale" : format_heartbeat_ago(d.heartbeat);

        std::cout << std::setw(14) << d.name
                  << std::setw(18) << d.host
                  << std::setw(10) << d.runtimes.size()
                  << std::setw(10) << running
                  << hb << "\n";
    }

    return 0;
}

static int cluster_ps(const std::string& dir)
{
    auto daemons = load_cluster_dir(dir);

    bool any = false;
    for (const auto& d : daemons)
        if (!d.stale && !d.runtimes.empty()) { any = true; break; }

    if (!any)
        return 0;

    std::cout << std::left
              << std::setw(14) << "DAEMON"
              << std::setw(16) << "NAME"
              << std::setw(8)  << "TYPE"
              << std::setw(8)  << "PORT"
              << std::setw(8)  << "GROUP"
              << std::setw(6)  << "CONN"
              << "STATUS\n";

    for (const auto& d : daemons)
    {
        if (d.stale)
            continue;

        for (const auto& rt : d.runtimes)
        {
            std::cout << std::setw(14) << d.name
                      << std::setw(16) << rt.name
                      << std::setw(8)  << rt.type
                      << std::setw(8)  << (rt.port > 0 ? std::to_string(rt.port) : "-")
                      << std::setw(8)  << (rt.group.empty() ? "-" : rt.group)
                      << std::setw(6)  << rt.connections
                      << rt.state << "\n";
        }
    }

    return 0;
}

static int cluster_group(const std::string& dir, std::string_view group_name)
{
    auto daemons = load_cluster_dir(dir);

    bool any = false;

    std::cout << std::left
              << std::setw(14) << "DAEMON"
              << std::setw(16) << "NAME"
              << std::setw(8)  << "PORT"
              << std::setw(6)  << "CONN"
              << "STATUS\n";

    for (const auto& d : daemons)
    {
        if (d.stale)
            continue;

        for (const auto& rt : d.runtimes)
        {
            if (rt.group == group_name)
            {
                any = true;
                std::cout << std::setw(14) << d.name
                          << std::setw(16) << rt.name
                          << std::setw(8)  << (rt.port > 0 ? std::to_string(rt.port) : "-")
                          << std::setw(6)  << rt.connections
                          << rt.state << "\n";
            }
        }
    }

    if (!any)
    {
        std::cerr << "no members in group: " << group_name << "\n";
        return 1;
    }

    return 0;
}

static int cluster_show(const std::string& dir, std::string_view daemon_name)
{
    // The name is pasted into a path, so it has to be a name, validated as
    // cmd_daemon_name validates it one process over.
    if (daemon_name.empty() ||
        daemon_name.find('/')  != std::string_view::npos ||
        daemon_name.find('\\') != std::string_view::npos ||
        daemon_name.find("..") != std::string_view::npos)
    {
        std::cerr << "invalid daemon name: " << daemon_name << "\n"
                  << "  A daemon name is a file name in the cluster directory, "
                     "not a path.\n";
        return 1;
    }

    std::string path = dir + "/" + std::string(daemon_name) + ".json";
    std::string content;
    if (!socketley::read_file(path, content, {.max_bytes = cluster_file_max, .regular_only = true}))
    {
        std::cerr << "daemon not found: " << daemon_name << "\n";
        return 1;
    }

    std::cout << content << "\n";
    return 0;
}

static int cluster_stats(const std::string& dir, const std::string& local_name,
                         const std::string& local_host)
{
    auto daemons = load_cluster_dir(dir);

    int healthy = 0, stale = 0;
    int total_runtimes = 0, running_runtimes = 0;
    std::unordered_map<std::string, int, string_hash, string_equal> groups;

    for (const auto& d : daemons)
    {
        if (d.stale)
        {
            ++stale;
            continue;
        }
        ++healthy;

        for (const auto& rt : d.runtimes)
        {
            ++total_runtimes;
            if (rt.state == "running")
                ++running_runtimes;
            if (!rt.group.empty())
                groups[rt.group]++;
        }
    }

    // This node's own line first, because everything under it describes the
    // cluster as seen from outside and a daemon not in it is missing from all
    // of it.
    std::cout << "Node: " << local_name
              << " (" << local_host << ") — cluster on, dir " << dir << "\n";

    std::cout << "Daemons: " << daemons.size()
              << " (" << healthy << " healthy, " << stale << " stale)\n";
    std::cout << "Runtimes: " << total_runtimes
              << " total, " << running_runtimes << " running\n";

    if (!groups.empty())
    {
        std::cout << "Groups:";
        bool first = true;
        for (const auto& [name, count] : groups)
        {
            if (!first) std::cout << ",";
            first = false;
            std::cout << " " << name << " (" << count << " members)";
        }
        std::cout << "\n";
    }

    return 0;
}

static int cluster_watch(const std::string& dir, const std::string& local_name,
                         const std::string& local_host)
{
    while (true)
    {
        // Clear screen
        std::cout << "\033[2J\033[H";
        std::cout << "Cluster: " << dir << "\n\n";
        cluster_ps(dir);
        std::cout << "\n";
        cluster_stats(dir, local_name, local_host);
        std::cout << "\n(refreshing every 2s, Ctrl+C to stop)\n";
        usleep(2000000);
    }
}

namespace {

// One `key:value` line out of the daemon's cluster-status reply.
std::string status_field(std::string_view body, std::string_view key)
{
    return std::string(socketley::stats_text::field(body, key));
}

} // namespace

// ─── Raft mode: the cluster's runtimes ───

namespace {

// A declaration refused while an election runs is sent again, 100 ms apart for ten seconds, as nothing of it was proposed.
int cluster_send(const std::string& command, std::string& data)
{
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    for (;;)
    {
        const int rc = ipc_send(command, data);
        if (rc <= 0 || data.find(socketley::cluster::try_again_reply) == std::string::npos ||
            std::chrono::steady_clock::now() >= until)
            return rc;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

// Sends a declaration until this node has applied it: one a follower passed on is gone if the leader it went to lost
// its place before committing it, and a second copy changes nothing, since applying any of them twice is a no-op.
int declare(const std::string& command, const std::string& applied)
{
    using clock = std::chrono::steady_clock;
    const auto until = clock::now() + std::chrono::seconds(10);
    for (bool again = false;; again = true)
    {
        std::string data;
        const int rc = cluster_send(command, data);
        if (rc < 0)
            return ipc_report_failure(rc);
        if (rc != 0)
        {
            // A copy sent again and refused because the first is in place already.
            std::string ignored;
            if (again && ipc_send(applied, ignored) == 0)
                return 0;
            if (!data.empty())
                cli_print(data);
            return rc;
        }
        if (!again && !data.empty())
            cli_print(data);
        // Two seconds for the commit and the leader's next message, several heartbeats on a loaded machine.
        const auto resend = std::min(until, clock::now() + std::chrono::seconds(2));
        for (;;)
        {
            std::string ignored;
            const int r = ipc_send(applied, ignored);
            if (r < 0)
                return ipc_report_failure(r);
            if (r == 0)
                return 0;
            if (clock::now() >= resend)
                break;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        if (clock::now() >= until)
            break;
    }
    std::cout << "the cluster accepted the command but this node has not applied it after 10 s\n"
                 "  `socketley cluster raft-status` says whether the cluster has a leader and a quorum\n";
    return 2;
}

// The verbs that go to the Raft node: they are answered from the replicated state and not from the directory below.
int cluster_raft_verb(int argc, char** argv)
{
    const std::string_view sub = argv[2];
    std::string command;
    std::string applied;

    if (sub == "raft-status" || sub == "placement" || sub == "nodes")
    {
        command = sub == "placement" ? "cluster-placement" : sub == "nodes" ? "cluster-nodes" : "raft-status";
    }
    else if (sub == "rebalance")
    {
        if (argc > 4 || (argc == 4 && std::string_view(argv[3]) != "--dry-run"))
        {
            std::cout << "usage: cluster rebalance [--dry-run]\n";
            return 1;
        }
        command = argc == 4 ? "cluster-rebalance --dry-run" : "cluster-rebalance";
    }
    else if (sub == "plan")
    {
        // The commands it weighs, as the cluster verbs take them, apart by a lone ';' (\; in a shell).
        if (argc < 4)
        {
            std::cout << "usage: cluster plan [--json] <create|edit|scale|remove|drain|undrain|rebalance ...> [\\; ...]\n";
            return 1;
        }
        command = "cluster-plan";
        std::string_view verb;
        int at = 0;
        for (int i = 3; i < argc; ++i)
        {
            const std::string_view a = argv[i];
            if (a.empty())
            {
                std::cout << "an empty argument cannot be part of a cluster runtime's flags\n";
                return 1;
            }
            if (a == ";" || (i == 3 && a == "--json"))
                verb = {}, at = 0;
            else if (verb.empty())
                verb = a, at = 0;
            else
                ++at;
            // A path is made absolute as create and edit make it, past the type and the name.
            const bool flag = (verb == "create" && at > 2) || (verb == "edit" && at > 1);
            command += ' ';
            command += socketley::cluster::quote_arg(flag ? cli_caller_path(argv[i - 1], argv[i]) : std::string(a));
        }
    }
    else if (sub == "edit")
    {
        if (argc < 4)
        {
            std::cout << "usage: cluster edit <name> [flags] [--replicas <n>|all] [--on <nodes>]\n";
            return 1;
        }
        command = std::string("cluster-edit ") + socketley::cluster::quote_arg(argv[3]);
        std::string flags;
        for (int i = 4; i < argc; ++i)
        {
            if (argv[i][0] == '\0')
            {
                std::cout << "an empty argument cannot be part of a cluster runtime's flags\n";
                return 1;
            }
            flags += ' ';
            flags += socketley::cluster::quote_arg(i > 4 ? cli_caller_path(argv[i - 1], argv[i]) : std::string(argv[i]));
        }
        command += flags;
        applied = std::string("cluster-has ") + socketley::cluster::quote_arg(argv[3]) + " edit" + flags;
    }
    else if (sub == "update")
    {
        // The fleet's rolling update: what every node installs, at the same path on each, or where it stands.
        const std::string_view a = argc > 3 ? std::string_view(argv[3]) : std::string_view{};
        // A start or a resume is sent until this node has applied it (declare), as every other declaration is.
        if (argc == 4 && (a == "--status" || a == "--resume" || a == "--rollback"))
        {
            command = "cluster-update " + std::string(a);
            if (a == "--resume")
                applied = "cluster-update --applied resumed";
        }
        else if (argc == 5 && a == "--binary")
        {
            char real[4096];
            if (!::realpath(argv[4], real))
            {
                std::cout << argv[4] << ": " << std::strerror(errno) << "\n";
                return 1;
            }
            command = std::string("cluster-update binary ") + socketley::cluster::quote_arg(real);
            applied = "cluster-update --applied " + socketley::cluster::quote_arg(std::string("binary:") + real);
        }
        else if (argc == 5 && a == "--deb")
        {
            char real[4096];
            if (!::realpath(argv[4], real))
            {
                std::cout << argv[4] << ": " << std::strerror(errno) << "\n";
                return 1;
            }
            // The package's own version, as dpkg reads it, is what the nodes report once they run it.
            std::string version;
            if (FILE* p = ::popen(("dpkg-deb -f '" + std::string(real) + "' Version 2>/dev/null").c_str(), "r"))
            {
                char buf[128];
                if (std::fgets(buf, sizeof buf, p))
                    version = buf;
                ::pclose(p);
            }
            while (!version.empty() && (version.back() == '\n' || version.back() == ' '))
                version.pop_back();
            if (version.empty())
            {
                std::cout << real << " is not a .deb dpkg can read\n";
                return 1;
            }
            command = std::string("cluster-update deb ") + socketley::cluster::quote_arg(real) + " " + version;
            applied = "cluster-update --applied " + socketley::cluster::quote_arg(std::string("deb:") + real);
        }
        else if (argc == 5 && a == "--to")
        {
            const std::string version = argv[4][0] == 'v' ? argv[4] + 1 : argv[4];
            command = "cluster-update release " + version;
            applied = "cluster-update --applied " + socketley::cluster::quote_arg(version);
        }
        else
        {
            std::cout << "usage: cluster update [--binary FILE | --deb FILE | --to VERSION | --status | --resume | --rollback]\n";
            return 1;
        }
    }
    else if (sub == "drain" || sub == "undrain")
    {
        bool wait = false, force = false, bad = argc < 4;
        for (int i = 4; i < argc; ++i)
        {
            const std::string_view a = argv[i];
            if (sub == "drain" && a == "--wait")
                wait = true;
            else if (sub == "drain" && a == "--force")
                force = true;
            else
                bad = true;
        }
        if (bad)
        {
            std::cout << (sub == "drain" ? "usage: cluster drain <node> [--wait] [--force]\n" : "usage: cluster undrain <node>\n");
            return 1;
        }
        command = std::string(sub == "drain" ? "cluster-drain " : "cluster-undrain ") + argv[3] + (force ? " --force" : "");
        const int rc = declare(command, std::string("cluster-drained ") + argv[3] +
                                            (sub == "undrain" ? " undrain" : force ? " force" : " drain"));
        if (rc != 0 || !wait)
            return rc;
        // Until the node holds nothing, saying what is left each time that changes.
        std::string said;
        for (;;)
        {
            std::string left;
            const int r = ipc_send(std::string("cluster-drained ") + argv[3], left);
            if (r < 0)
                return ipc_report_failure(r);
            if (r == 0)
                return 0;
            if (r == 2)
            {
                cli_print(left);
                return 1;
            }
            if (left != said)
                cli_print(left);
            said = left;
            ::usleep(250000);
        }
    }
    else if (sub == "create")
    {
        if (argc < 5)
        {
            std::cout << "usage: cluster create <type> <name> [flags] [--replicas <n>|all] [--on <nodes>]\n";
            return 1;
        }
        command = "cluster-create";
        std::string replicas = "1";
        for (int i = 3; i < argc; ++i)
        {
            if (argv[i][0] == '\0')
            {
                std::cout << "an empty argument cannot be part of a cluster runtime's flags\n";
                return 1;
            }
            command += ' ';
            // A flag that names a file is made absolute here, because the daemon on each node resolves it against its own directory,
            // and every word travels quoted so a path with a space in it stays one argument all the way to `create`.
            command += socketley::cluster::quote_arg(i > 4 ? cli_caller_path(argv[i - 1], argv[i]) : std::string(argv[i]));
            if (std::string_view(argv[i - 1]) == "--replicas")
                replicas = argv[i];
        }
        applied = std::string("cluster-has ") + argv[4] + " " + replicas;
    }
    else if (sub == "remove")
    {
        if (argc != 4)
        {
            std::cout << "usage: cluster remove <name>\n";
            return 1;
        }
        command = std::string("cluster-remove ") + argv[3];
        applied = std::string("cluster-has ") + argv[3] + " absent";
    }
    else
    {
        if (argc != 5)
        {
            std::cout << "usage: cluster scale <name> <replicas>\n";
            return 1;
        }
        command = std::string("cluster-scale ") + argv[3] + " " + argv[4];
        applied = std::string("cluster-has ") + argv[3] + " " + argv[4];
    }

    if (!applied.empty())
        return declare(command, applied);
    std::string data;
    const int rc = cluster_send(command, data);
    if (rc < 0)
        return ipc_report_failure(rc);
    if (!data.empty())
        cli_print(data);
    return rc;
}

} // namespace

// ─── Main dispatch ───

int cli_cluster(int argc, char** argv)
{
    // Raft mode has its own source of truth, so it is asked before the directory-mode gate below.
    if (argc > 2)
    {
        const std::string_view sub = argv[2];
        if (sub == "raft-status" || sub == "placement" || sub == "create" || sub == "remove" || sub == "scale"
            || sub == "nodes" || sub == "drain" || sub == "undrain" || sub == "update" || sub == "rebalance"
            || sub == "edit" || sub == "plan")
            return cluster_raft_verb(argc, argv);
    }

    // Ask the daemon about itself rather than the directory about the daemon,
    // because "not in cluster mode" covers both never asked and asked and
    // refused.
    std::string status;
    int rc = ipc_send("cluster-status", status);
    if (rc < 0)
    {
        return ipc_report_failure(rc);
    }

    if (status_field(status, "cluster") != "on")
    {
        std::string err = status_field(status, "error");
        if (err.empty())
        {
            std::cerr << "daemon is not in cluster mode "
                         "(use: daemon --name <n> --cluster <dir>)\n";
            return 1;
        }

        std::string dir = status_field(status, "dir");
        std::cerr << "cluster mode is off: " << err << "\n"
                  << "  this daemon is serving, but it publishes nothing into "
                  << dir << " and no peer can see it.\n"
                  << "  give it a name no live daemon holds, or wait for the "
                     "holder's heartbeat to age out,\n"
                  << "  then: socketley daemon --name <n> --cluster " << dir << "\n";
        return 1;
    }

    std::string dir        = status_field(status, "dir");
    std::string local_name = status_field(status, "name");
    std::string local_host = status_field(status, "host");

    std::string subcmd;
    int i = 2;

    if (i < argc)
        subcmd = argv[i];

    if (subcmd.empty())
    {
        // Default to ls
        return cluster_ls(dir);
    }

    switch (fnv1a(subcmd.data()))
    {
        case fnv1a("ls"):
            return cluster_ls(dir);

        case fnv1a("ps"):
            return cluster_ps(dir);

        case fnv1a("group"):
            if (i + 1 >= argc)
            {
                std::cerr << "usage: cluster group <name>\n";
                return 1;
            }
            return cluster_group(dir, argv[i + 1]);

        case fnv1a("show"):
            if (i + 1 >= argc)
            {
                std::cerr << "usage: cluster show <daemon-name>\n";
                return 1;
            }
            return cluster_show(dir, argv[i + 1]);

        case fnv1a("stats"):
            return cluster_stats(dir, local_name, local_host);

        case fnv1a("watch"):
            return cluster_watch(dir, local_name, local_host);

        default:
            std::cerr << "unknown cluster subcommand: " << subcmd << "\n";
            return 1;
    }
}
