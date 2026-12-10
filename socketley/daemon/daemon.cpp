#include "daemon.h"
#include <cmath>
#include <unordered_set>
#include <vector>
#include "daemon_handler.h"
#include "metrics_endpoint.h"
#include "../shared/util/log_ring.h"
#include "raft_host.h"
#include "../shared/runtime/cgroup.h"
#include "type_manifest.h"
#include "../shared/loop/event_loop.h"
#include "../shared/runtime/process_identity.h"
#include "../shared/runtime/runtime_manager.h"
#include "../shared/util/logging.h"
#include "../shared/persist/paths.h"
#include "../shared/ipc/daemon_client.h"
#include "../shared/persist/state_persistence.h"
#include "../shared/runtime/runtime_config_apply.h"
#include "../shared/lua/lua_context.h"
#include "../shared/net/dns_client.h"
#include "../shared/net/fast_lo.h"
#include "../runtime/server/server_instance.h"
#include "../runtime/client/client_instance.h"
#include "../runtime/proxy/proxy_instance.h"
#include "../runtime/cache/cache_instance.h"
#include "../runtime/storage/storage_instance.h"
#include "../runtime/dns/dns_instance.h"
#include "../runtime/sync/sync_instance.h"
#include "../runtime/idp/idp_instance.h"
#include "../runtime/db/db_instance.h"
#include "../cli/command_hashing.h"
#include "../runtime/worker/worker_main.h"
#include "../shared/loop/eventfd_wake.h"
#include "../shared/util/number_parse.h"
#include "../shared/util/settings.h"

#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/un.h>
#include <unistd.h>
#include <iostream>
#include <fstream>
#include <filesystem>
#include <string>
#include <string_view>
#ifndef SOCKETLEY_NO_LUA
#include <sol/sol.hpp>
#include "lua_setup.h"
#include "../shared/util/transparent_string.h"
#endif
#include "../shared/util/image_trim.h"
#include "../shared/util/capabilities.h"

static int g_signal_write_fd = -1;

static void signal_handler(int)
{
    if (g_signal_write_fd >= 0)
        socketley::eventfd_bump(g_signal_write_fd);
}

// Everything a daemon configuration file can say, read in one pass and
// applied in three places, because the ring settings have to reach the loop
// before init() while the identity needs a handler that is already serving.
struct daemon_config
{
    uint16_t    metrics_port = 0;
    // The credentials file the dashboard's admins sign in from.
    std::string dashboard_credentials;
    // The idp runtime whose admins sign in to the dashboard, beside or instead of the credentials.
    std::string dashboard_idp;
    // Where alerts are posted, empty for nowhere.
    std::string alert_webhook;
    std::string alert_mail;
    // The mqtt runtime the daemon publishes its alerts and its runtimes' states on, empty for none.
    std::string events;
    // The dns runtime every process of this daemon resolves through, empty for /etc/resolv.conf as before.
    std::string resolver;
    std::string name;
    std::string cluster;
    std::string cpus;
    // What the file's `settings` table holds that cannot be, one line each; the daemon does not start on it.
    std::string settings_refusal;
};

// Which file this daemon reads its settings from, extracted because `dashboard`
// has to name it: telling an operator to configure a file and not saying which
// one is the same as not telling them.
static std::string resolve_config_path(const std::string& config_path)
{
    // SOCKETLEY_CONFIG first, which is also how the test suite gives each
    // daemon a config of its own.
    const char* env = socketley::settings::text("SOCKETLEY_CONFIG");
    if (env && env[0])
        return env;
    return config_path;
}

static daemon_config load_daemon_config(const std::string& config_path)
{
    daemon_config out;
    const std::string path = resolve_config_path(config_path);

    if (path.empty())
        return out;

    // Check if file exists
    std::ifstream check(path);
    if (!check.good())
        return out;
    check.close();

#ifdef SOCKETLEY_NO_LUA
    // A build without an interpreter has nothing to run config.lua with, said
    // once rather than failing on each key.
    std::cerr << "[config] " << path << " ignored: built without Lua\n";
    return out;
#else
    sol::state lua;

    // The same set `socketley --lua` opens, and its include(), so one file can be read by either and os and io stay
    // shut in both.
    std::error_code abs_ec;
    lua_setup::open(lua, std::filesystem::absolute(path, abs_ec).string());

    // Bounded like every other chunk in this process, against the process
    // default rather than a `callback_timeout_ms` of the config's own, because
    // this file configures the daemon and not a runtime.
    auto result = [&] {
        lua_deadline::scope guard(lua.lua_state(), "the daemon configuration file",
                                  lua_deadline::default_ms());
        return lua.safe_script_file(path, sol::script_pass_on_error);
    }();
    if (!result.valid())
    {
        sol::error err = result;
        std::cerr << "[config] error loading " << path << ": " << err.what() << "\n";
        return out;
    }

    // `daemon` is the table `socketley --lua` already reads and the one this
    // file is documented under; `config` is the spelling that shipped first
    // and still works, with both at once refused rather than merged because
    // two tables setting one field is a file nobody can read.
    sol::optional<sol::table> daemon = lua["daemon"].get<sol::optional<sol::table>>();
    sol::optional<sol::table> config = lua["config"].get<sol::optional<sol::table>>();

    if (daemon && config)
    {
        std::cerr << "[config] " << path << " has both a `daemon` and a `config` "
                     "table: they are two spellings of one thing, so name it once\n";
        return out;
    }

    sol::optional<sol::table>& table = daemon ? daemon : config;
    if (!table)
        return out;

    // Pointer keys: gcc folds sol2's literal-key getters of two lengths into one and warns of a bound none crosses.
    auto text = [&](const char* key) { return table->get<sol::optional<std::string>>(key); };

    sol::optional<std::string> ll = text("log_level");
    if (ll)
    {
        log_level level;
        if (log_level_from_string(ll->c_str(), level))
            logger::g_level = level;
    }

    sol::optional<int> mp = table->get<sol::optional<int>>(static_cast<const char*>("metrics_port"));
    if (mp && *mp > 0 && *mp <= 65535)
        out.metrics_port = static_cast<uint16_t>(*mp);

    sol::optional<std::string> dc = text("dashboard_credentials");
    if (dc && !dc->empty())
        out.dashboard_credentials = *dc;

    sol::optional<std::string> di = text("dashboard_idp");
    if (di && !di->empty())
        out.dashboard_idp = *di;

    sol::optional<std::string> rs = text("resolver");
    if (rs && !rs->empty())
        out.resolver = *rs;

    sol::optional<std::string> hook = text("alert_webhook");
    if (hook && !hook->empty())
        out.alert_webhook = *hook;

    sol::optional<std::string> mail = text("alert_mail");
    if (mail && !mail->empty())
        out.alert_mail = *mail;

    sol::optional<std::string> events = text("events");
    if (events && !events->empty())
        out.events = *events;

    sol::optional<std::string> name = text("name");
    if (name && !name->empty())
        out.name = *name;

    sol::optional<std::string> cluster = text("cluster");
    if (cluster && !cluster->empty())
        out.cluster = *cluster;

    sol::optional<std::string> cpus = text("cpus");
    if (cpus && !cpus->empty())
        out.cpus = *cpus;

    // Every SOCKETLEY_* knob by its short name, checked against the table of them before any is taken.
    if (const auto knobs = table->get<sol::optional<sol::table>>(static_cast<const char*>("settings")))
    {
        std::vector<std::pair<const socketley::settings::setting*, std::string>> take;
        for (const auto& [k, v] : *knobs)
        {
            const std::string key = k.is<std::string>() ? k.as<std::string>() : std::string("(a key that is no name)");
            const auto* s = socketley::settings::by_config_name(key);
            if (!s)
            {
                out.settings_refusal += "[config] settings." + key + " is no setting; socketley settings --all lists them\n";
                continue;
            }
            if (s->who != socketley::settings::audience::tuning && s->who != socketley::settings::audience::test)
            {
                out.settings_refusal += "[config] settings." + key + " is read from the environment of the process "
                                        "that needs it, not from this file\n";
                continue;
            }
            std::string value;
            if (v.get_type() == sol::type::boolean)
                value = v.as<bool>() ? "1" : "0";
            else if (v.get_type() == sol::type::number)
            {
                const double d = v.as<double>();
                if (d != std::floor(d) || d < -9.0e18 || d > 9.0e18)
                {
                    out.settings_refusal += "[config] settings." + key + " is not a whole number\n";
                    continue;
                }
                value = std::to_string(static_cast<int64_t>(d));
            }
            else if (v.get_type() == sol::type::string)
                value = v.as<std::string>();
            else
            {
                out.settings_refusal += "[config] settings." + key + " is not a boolean, a number or a string\n";
                continue;
            }
            if (const std::string why = socketley::settings::refusal(*s, value); !why.empty())
            {
                out.settings_refusal += "[config] settings." + why + "\n";
                continue;
            }
            take.emplace_back(s, std::move(value));
        }
        // All or nothing, so a daemon that refuses its file has changed nothing.
        if (out.settings_refusal.empty())
            for (const auto& [s, value] : take)
                socketley::settings::apply(*s, value);
    }

    return out;
#endif
}

// One line naming the socket this daemon serves, written where a CLI can find
// it without knowing the path -- the state directory's key spells `/` as `_`
// and cannot be turned back into a path.
static std::filesystem::path register_daemon(const socketley_paths& paths)
{
    if (paths.daemons_dir.empty())
        return {};

    std::error_code ec;
    std::filesystem::create_directories(paths.daemons_dir, ec);
    if (ec)
        return {};

    // Keyed by pid, because two daemons may serve two sockets and a file per
    // socket would need the same lossy spelling the state directory uses.
    const std::filesystem::path entry =
        paths.daemons_dir / (std::to_string(::getpid()) + ".daemon");

    std::ofstream f(entry, std::ios::trunc);
    if (!f.is_open())
        return {};
    f << paths.socket_path.string() << "\n";
    return entry;
}

// The first time a keyed state directory is used, whatever was in the
// directory it used to share is copied into it once -- marked on disk rather
// than inferred, and only when nobody is serving the default socket, because
// "keyed empty, legacy populated" equally describes a second daemon started
// beside a live one.
static void adopt_legacy_state(const socketley_paths& paths)
{
    namespace fs = std::filesystem;

    if (paths.legacy_state_dir.empty() || paths.state_dir.empty())
        return;   // this daemon is on the default path; nothing ever moved

    const fs::path marker = paths.state_dir / ".adopted";

    std::error_code ec;
    if (fs::exists(marker, ec))
        return;

    auto count_json = [](const fs::path& dir) {
        size_t n = 0;
        std::error_code lec;
        for (const auto& e : fs::directory_iterator(dir, lec))
        {
            if (e.is_regular_file() && e.path().extension() == ".json")
                ++n;
        }
        return n;   // a directory that does not exist iterates zero times
    };

    auto write_marker = [&](const std::string& body) {
        std::ofstream f(marker, std::ios::trunc);
        if (!f.is_open())
            return;
        f << "# socketley state directory for the daemon on socket\n"
          << "#   " << paths.socket_path.string() << "\n"
          << "#\n"
          << body
          << "#\n"
          << "# This file is what makes that a one-time event.  Delete it and the\n"
          << "# next restart will ask again, which is rarely what you want.\n";
    };

    // Never adopt into a directory that already holds runtimes: those are this
    // daemon's own, and a copy over the top of them would be resurrecting
    // something under a name that is already in use.
    const size_t existing = count_json(paths.state_dir);
    if (existing > 0)
    {
        write_marker("# Nothing was adopted: this directory already held " +
                     std::to_string(existing) + " runtime(s).\n");
        return;
    }

    // An empty legacy directory is nothing to adopt, full stop, which is also
    // the ordinary state of a box that has only ever run keyed daemons.
    const size_t available = count_json(paths.legacy_state_dir);
    if (available == 0)
    {
        write_marker("# Nothing was adopted: " + paths.legacy_state_dir.string() +
                     "\n# held no runtimes at this daemon's first start.\n");
        return;
    }

    const std::string dsock = paths.default_socket_path.string();
    const socketley::daemon_identity owner =
        socketley::daemon_probe(dsock.c_str(), nullptr, 1000);

    if (owner != socketley::daemon_identity::absent)
    {
        // Loud and naming both directories, because to the operator this looks
        // exactly like the runtimes vanishing, and no marker is written.
        LOG_WARN(("state: NOT adopting " + std::to_string(available) +
                  " runtime(s) from " + paths.legacy_state_dir.string() +
                  " into " + paths.state_dir.string() +
                  " — a daemon is serving " + dsock +
                  " and those runtimes belong to it").c_str());
        LOG_WARN(("state: this daemon starts with no runtimes.  They are not lost: "
                  "stop the daemon on " + dsock +
                  " and restart this one to adopt them, or copy the .json files "
                  "across by hand.  Adopting them now would bind ports that "
                  "daemon is already serving.").c_str());
        return;
    }

    size_t copied = 0, failed = 0;
    for (const auto& e : fs::directory_iterator(paths.legacy_state_dir, ec))
    {
        if (!e.is_regular_file() || e.path().extension() != ".json")
            continue;
        std::error_code cec;
        if (fs::copy_file(e.path(), paths.state_dir / e.path().filename(),
                          fs::copy_options::skip_existing, cec))
            ++copied;
        else
            ++failed;
    }

    write_marker("# " + std::to_string(copied) +
                 " runtime(s) were copied here at first start from\n#   " +
                 paths.legacy_state_dir.string() +
                 "\n# which is the directory a daemon on the default socket path uses,\n"
                 "# and which this daemon shared with it before its state directory\n"
                 "# was keyed to its socket.  Nothing was serving " + dsock +
                 " at the\n# time, so those runtimes were unowned.  The originals were left"
                 " in place.\n");

    if (copied > 0)
    {
        LOG_INFO(("state: adopted " + std::to_string(copied) +
                  " runtime(s) from " + paths.legacy_state_dir.string() +
                  " into " + paths.state_dir.string() +
                  " (nothing was serving " + dsock + ")").c_str());
    }
    if (failed > 0)
    {
        LOG_WARN(("state: " + std::to_string(failed) + " runtime(s) in " +
                  paths.legacy_state_dir.string() +
                  " could not be copied and will not be restored").c_str());
    }
}

#ifndef SOCKETLEY_NO_LUA
// The runtimes the configuration file's `runtimes` names that the daemon has not, made as it says and started where it
// says so; one it has is left as it is, for `socketley --lua` to bring to what the file says.
static void make_setup_runtimes(const std::string& path, daemon_handler& handler, runtime_manager& manager)
{
    std::error_code ec;
    if (path.empty() || !std::filesystem::exists(path, ec))
        return;
    sol::state lua;
    const std::string top = std::filesystem::absolute(path, ec).string();
    lua_setup::open(lua, top);
    std::string why;
    std::vector<lua_setup::runtime_entry> entries;
    {
        lua_deadline::scope guard(lua.lua_state(), "the daemon configuration file", lua_deadline::default_ms());
        if (auto r = lua.safe_script_file(top, sol::script_pass_on_error); !r.valid())
        {
            const sol::error err = r;
            LOG_ERROR(("[config] " + path + ": its runtimes were not read: " + err.what()).c_str());
            return;
        }
        entries = lua_setup::runtimes(lua, top, why);
    }
    if (!why.empty())
        LOG_ERROR(("[config] " + path + ": " + why).c_str());
    for (lua_setup::runtime_entry& e : entries)
    {
        if (!e.refused.empty())
        {
            LOG_ERROR(("[config] " + (e.name.empty() ? std::string("an entry") : e.name) + " was not made: " + e.refused).c_str());
            continue;
        }
        if (manager.get(e.name))
            continue;
        if (e.start == 1)
            e.create.emplace_back("-s");
        std::string out;
        if (handler.run_internal(e.create, out, false) != 0)
            LOG_ERROR(("[config] " + e.name + " was not made: " + out).c_str());
        else
            LOG_INFO(("[config] made " + e.name).c_str());
    }
}
#endif

static void restore_runtimes(state_persistence& persistence,
                              runtime_manager& manager, event_loop& loop)
{
    auto configs = persistence.load_all();
    if (configs.empty())
        return;

    LOG_INFO("restoring runtimes from state");

    // The runtimes pass 1 refused, carried to pass 2 because the two are
    // separate loops over the same list and a state file cannot say "and this
    // one did not come up".
    std::unordered_set<std::string, string_hash, string_equal> scriptless;
    // Attached runtimes whose process is not the one that attached any more: left stopped, as nothing serves them.
    std::unordered_set<std::string, string_hash, string_equal> gone;

    // Pass 1: Create all runtimes and apply configs
    for (const auto& cfg : configs)
    {
        // Skipped rather than repaired, because str_to_type falls back to
        // runtime_server and restoring a registered type whose manifest is
        // gone would bind a server on its port.
        if (!cfg.type_name.empty() && cfg.type_name != type_to_string(cfg.type))
        {
            LOG_WARN(("restore: " + cfg.name + " has type \"" + cfg.type_name +
                      "\", which no manifest declares; not restored").c_str());
            continue;
        }

        if (!manager.create(cfg.type, cfg.name))
        {
            LOG_WARN("restore: could not create runtime (already exists?)");
            continue;
        }

        auto* instance = manager.get(cfg.name);
        if (!instance)
            continue;

        // Restore persisted ID
        instance->set_id(cfg.id);

        // Always set runtime manager and event loop
        instance->set_runtime_manager(&manager);
        instance->set_event_loop(&loop);

        // Restore group
        if (!cfg.group.empty())
            instance->set_group(cfg.group);

        // Restore ownership
        if (!cfg.owner.empty())
            instance->set_owner(cfg.owner);
        instance->set_child_policy(
            cfg.child_policy == 1 ? runtime_instance::child_policy::remove
                                  : runtime_instance::child_policy::stop);

        // Every runtime this daemon supervises comes back behind a worker
        // whatever the state file says, because honouring `"out_of_process":
        // false` would restore an arrangement this build cannot create or
        // test.
        // An external runtime is the exception, and the mark declines rather
        // than this line testing for it, because the file is read here in no
        // particular order.
        instance->mark_out_of_process();

        // What this runtime asked its I/O to run as, restored before start(),
        // with a set this machine no longer has dropped with a warning rather
        // than refused.
        if (!cfg.cpus.empty())
        {
            cpu_set_spec spec;
            std::string err;
            if (parse_cpu_set(cfg.cpus, spec, err))
                instance->set_cpus(spec);
            else
                LOG_WARN("restore: this machine cannot satisfy a persisted --cpus set");
        }

        // External (attached) runtimes: mark as external so start() skips io_uring setup
        if (cfg.external_runtime)
        {
            if (cfg.managed && !cfg.exec_path.empty())
                instance->mark_managed(cfg.exec_path);
            else
                instance->mark_external();
            // Its process only while it is still that process: after a restart the number may be anyone's, and a
            // state file of before the identity was kept names none, so its pid is not taken either.
            if (cfg.pid > 0)
            {
                const auto pid = static_cast<pid_t>(cfg.pid);
                if (const int fd = cfg.pid_identity.empty() ? -1 : socketley::open_process(pid, cfg.pid_identity); fd >= 0)
                    instance->hold_process(pid, fd, cfg.pid_identity);
                else if (!cfg.managed)
                    gone.insert(cfg.name);
            }
        }

        // The common fields from the one list, because the second copy that
        // stood here had drifted -- `shards` was missing, so a four-shard
        // proxy came back with one worker and `show` stopped reporting the
        // field.
        apply_common_config(*instance, cfg);

        // Not part of the common list because it belongs to a client, and this
        // restore still has its own typed switch below.
        if (cfg.reconnect >= 0) instance->set_reconnect(cfg.reconnect);

        if (!cfg.lua_script.empty())
        {
            // Marked rather than warned about.  The other three routes to a
            // runtime with a script refuse outright when it will not load --
            // `create --lua` removes the runtime and exits 1, `import` answers
            // 1, and a script's own socketley.create returns the reason -- and
            // the Lua route says why in as many words: "a runtime with no
            // callbacks is indistinguishable from a working one until traffic
            // arrives."
            //
            // This route logged a WARN and started it anyway, so a server came
            // back with no on_http_request answering 404, a filter chain gone,
            // and `ls` green.  Coming back WRONG is worse than not coming back,
            // and the only channel here is the log, where a WARN among the
            // restore's other lines is easy to walk past.
            if (!instance->load_lua_script(cfg.lua_script))
            {
                LOG_ERROR(("restore: " + cfg.name + " was not started: its script "
                           + cfg.lua_script + " did not load"
                           + (lua_diag::text().empty()
                                  ? std::string{}
                                  : " -- " + lua_diag::text())
                           + ".  Fix the script and `start " + cfg.name
                           + "`; it is left stopped rather than running with no "
                             "callbacks at all").c_str());
                instance->mark_failed();
                scriptless.insert(cfg.name);
            }
        }

        // Its type's own fields, the same function a worker rebuilds the runtime with; the manager every one
        // reaches is set above.
        apply_typed_config(*instance, cfg);

        // A broker's "on", which a state made before kept for its file under the state directory, was read as that
        // file's path; written so now, so the file says it and no later build is asked to read the word.
        if (cfg.type == runtime_mqtt && cfg.persistent_path == "on")
            persistence.save_runtime(instance);
    }

    // Pass 2: Start runtimes that were running
    for (const auto& cfg : configs)
    {
        if (!cfg.was_running)
            continue;

        // Its script did not load, and pass 1 said so and marked it.  Starting
        // it here would be the very thing that refusal was for.
        if (scriptless.count(cfg.name) || gone.count(cfg.name))
            continue;

        // Named, because a daemon restoring several runtimes would otherwise
        // report a refusal with nothing to attach it to, and the runtime is
        // left `failed` where `ls` shows it.
        std::string refusal;
        if (!manager.start(cfg.name, loop, &refusal))
            LOG_WARN(("restore: could not start runtime " + cfg.name +
                      (refusal.empty() ? "" : " -- " + refusal)).c_str());
        else
            LOG_DEBUG("restored runtime");
    }
}

// The daemon's own command line, which is the ring policy and nothing else
// yet, because a ring is fixed at creation and only the environment could
// reach init() in time -- and unknown arguments are refused rather than
// ignored.
static bool parse_daemon_flags(int argc, char** argv, event_loop& loop,
                               bool& saw_cpus, raft_host_config& raft,
                               socketley::fast_lo_mode& lo_mode,
                               socketley::fast_lo_limits& lo_limits)
{
    // argv[0] is the binary and argv[1] is "daemon", so a daemon started with
    // no arguments decides nothing and leaves the environment in charge.
    for (int i = 2; i < argc; ++i)
    {
        const std::string_view arg = argv[i];

        switch (fnv1a(arg))
        {
            case fnv1a("--cpus"):
            {
                if (i + 1 >= argc)
                {
                    std::cout << "--cpus requires a CPU set: max | 0-3 | 0,1,2,3\n";
                    return false;
                }
                cpu_set_spec cpus;
                std::string err;
                if (!parse_cpu_set(argv[++i], cpus, err))
                {
                    // The same refusal `create --cpus` gives, because a daemon
                    // running nowhere near where its operator believes makes
                    // every later measurement a measurement of something else.
                    std::cout << "invalid --cpus value: " << err << "\n";
                    return false;
                }
                loop.set_cpus(cpus);
                saw_cpus = true;
                break;
            }

            case fnv1a("--raft-init"):
                raft.init = true;
                break;

            // The mode is optional and all is the default, because a local
            // client of another process is where the shortcut earns most:
            // runtimes already reach each other's published nodes over unix.
            case fnv1a("--fast-lo"):
                lo_mode = socketley::fast_lo_mode::all;
                if (i + 1 < argc && argv[i + 1][0] != '-' &&
                    !socketley::parse_fast_lo_mode(argv[++i], lo_mode))
                {
                    std::cout << "invalid --fast-lo value: " << argv[i] << "\n"
                              << "  own: between this daemon's runtimes; all: also local "
                                 "clients of other processes; trust: all, redirecting into "
                                 "foreign readers too\n";
                    return false;
                }
                break;

            // The two memory bounds a redirected backlog is held under, so the
            // shortcut cannot put the host's TCP memory under pressure.
            case fnv1a("--fast-lo-limit"):
                if (i + 1 >= argc ||
                    !socketley::parse_fast_lo_limit(argv[++i], lo_limits))
                {
                    std::cout << "--fast-lo-limit takes <per-pair-MiB>,<global-MiB>, "
                                 "two positive integers with global >= per-pair\n";
                    return false;
                }
                break;

            case fnv1a("--raft-insecure"):
                raft.insecure = true;
                break;

            case fnv1a("--raft-listen"):
            case fnv1a("--raft-advertise"):
            case fnv1a("--raft-name"):
            case fnv1a("--raft-join"):
            case fnv1a("--raft-cert"):
            case fnv1a("--raft-key"):
            case fnv1a("--raft-ca"):
            case fnv1a("--raft-zone"):
            {
                if (i + 1 >= argc || argv[i + 1][0] == '-')
                {
                    std::cout << arg << " requires a value\n";
                    return false;
                }
                const std::string v = argv[++i];
                switch (fnv1a(arg))
                {
                    case fnv1a("--raft-listen"):    raft.listen    = v; break;
                    case fnv1a("--raft-advertise"): raft.advertise = v; break;
                    case fnv1a("--raft-name"):      raft.name      = v; break;
                    case fnv1a("--raft-join"):      raft.join      = v; break;
                    case fnv1a("--raft-cert"):      raft.cert      = v; break;
                    case fnv1a("--raft-key"):       raft.key       = v; break;
                    case fnv1a("--raft-zone"):      raft.zone      = v; break;
                    default:                        raft.ca        = v; break;
                }
                break;
            }

            // What this node gives the fleet's placement, when it is not the whole machine.
            case fnv1a("--raft-capacity"):
            {
                std::string err;
                if (i + 1 >= argc || !parse_raft_capacity(argv[++i], raft.capacity_ram, raft.capacity_cpu, err))
                {
                    std::cout << (err.empty() ? std::string("--raft-capacity takes <memory>,<cores>, such as 6G,3.5") : err) << "\n";
                    return false;
                }
                break;
            }

            // How long a silent node is given before its replicas move, in seconds or with an ms suffix.
            case fnv1a("--raft-down-after"):
            {
                if (i + 1 >= argc || !parse_raft_down_after(argv[++i], raft.down_after_ms))
                {
                    std::cout << "--raft-down-after takes a duration such as 4s or 3500ms, at least one millisecond\n";
                    return false;
                }
                break;
            }

            // How long an updated node runs its replicas ready before a rolling update goes on, the same spelling.
            case fnv1a("--raft-gate"):
            {
                if (i + 1 >= argc || !parse_raft_down_after(argv[++i], raft.gate_ms))
                {
                    std::cout << "--raft-gate takes a duration such as 60s or 2000ms, at least one millisecond\n";
                    return false;
                }
                break;
            }

            default:
                std::cout << "unknown daemon flag: " << arg << "\n"
                          << "  socketley daemon takes --cpus <set>, --fast-lo [own|all|trust] "
                             "and the --raft-* flags.\n"
                          << "  Runtime flags belong on `create`; this command "
                             "configures the process's ring.\n";
                return false;
        }
    }

    return true;
}

int daemon_start(runtime_manager& manager, event_loop& loop,
                 int argc, char** argv)
{
    // The supervisor forks and execs this binary with `proxy-worker` to serve
    // each runtime, so dispatching it here rather than at each caller is what
    // lets an SDK daemon start a runtime at all.
    if (argc > 1 && argv[1] && std::string_view(argv[1]) == "proxy-worker")
        return worker_main(3);

    // Before anything else, including the "is one already running" check: a
    // command line the daemon cannot honour is worth an exit code whether or
    // not this process was going to be the one serving the socket.
    bool saw_cpus = false;
    raft_host_config raft_cfg;
    socketley::fast_lo_mode lo_mode = socketley::fast_lo_mode::off;
    socketley::fast_lo_limits lo_limits;
    if (!parse_daemon_flags(argc, argv, loop, saw_cpus, raft_cfg, lo_mode, lo_limits))
        return 1;
    if (const std::string why = raft_config_refusal(raft_cfg); !why.empty())
    {
        std::cout << why;
        return 1;
    }

    // Resolve paths (system vs dev mode)
    auto paths = socketley_paths::resolve();
    if (!paths.state_dir_refusal.empty())
    {
        std::cout << paths.state_dir_refusal << "\n";
        return 2;
    }

    // Set socket path for daemon_handler and ipc_client
    daemon_handler::socket_path = paths.socket_path.string();
    // A longer path than a unix address holds would be bound cut short, under a name nobody asked for.
    if (daemon_handler::socket_path.size() >= sizeof(sockaddr_un{}.sun_path))
    {
        std::cout << "the daemon's socket path is longer than the " << sizeof(sockaddr_un{}.sun_path) - 1
                  << " bytes a unix socket address holds: " << daemon_handler::socket_path << "\n";
        return 1;
    }
    daemon_handler::daemons_dir = paths.daemons_dir.string();

    // Whether this daemon is the packaged one, decided from system_mode and
    // the default socket path together, because system_mode alone is settled
    // before SOCKETLEY_SOCKET moves the socket and would open a temp-path
    // daemon to the `socketley` group.
    daemon_handler::system_socket =
        paths.system_mode && paths.socket_path == paths.default_socket_path;

    // Load config file (sets log level, metrics port, etc.) before anything else
    const daemon_config config = load_daemon_config(paths.config_path.string());
    if (!config.settings_refusal.empty())
    {
        std::cout << config.settings_refusal;
        return 1;
    }
    const uint16_t metrics_port = config.metrics_port;
    // Every question this daemon and its workers ask goes to that dns runtime's mailbox, which they inherit by name;
    // while the runtime is not running, the mailbox is not there and they ask resolv.conf's servers as before.
    if (!config.resolver.empty())
    {
        if (config.resolver.find('/') != std::string::npos || config.resolver.size() > 64)
        {
            std::cout << "daemon.resolver must name a dns runtime, not '" << config.resolver << "'\n";
            return 1;
        }
        const std::string box = socketley::resolver_mailbox_dir(paths.socket_path.string(), config.resolver);
        ::setenv("SOCKETLEY_DNS_RESOLVER", box.c_str(), 1);
    }
    // A cluster's resolvers keep their policy and their lists' files alike through <cluster>/dns, which the workers
    // inherit by name.
    if (!config.cluster.empty())
        ::setenv("SOCKETLEY_DNS_CLUSTER", (config.cluster + "/dns").c_str(), 1);

    // The ring setting reaches the loop here because init() is a few lines
    // down, and only where the command line said nothing: a flag typed at the
    // daemon outranks a file it did not read.
    if (!config.cpus.empty() && !saw_cpus)
    {
        cpu_set_spec cpus;
        std::string err;
        if (parse_cpu_set(config.cpus, cpus, err))
            loop.set_cpus(cpus);
        else
            std::cerr << "[config] invalid cpus value: " << err << "\n";
    }

    // And on to whatever this daemon forks, exported unconditionally in the
    // parent at startup, because a worker reads no configuration file and a
    // setenv between the fork and the exec would allocate in a child that must
    // not.
    export_log_level(logger::g_level);

    // One daemon per socket, held by a lock for its whole life, since two started at once both found the path free
    // and the second unlinked the first one's socket.
    const std::string lock_path = daemon_handler::socket_path + ".lock";
    const int lock_fd = ::open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock_fd < 0)
    {
        std::cout << "not starting: " << lock_path << " could not be opened: " << std::strerror(errno) << "\n";
        return 1;
    }
    // Another daemon holds it: one answering here is nothing to do, and one still starting or on its way out is
    // waited for.
    for (int waited_ms = 0; ::flock(lock_fd, LOCK_EX | LOCK_NB) != 0; waited_ms += 50)
    {
        if (daemon_handler::probe_socket() == daemon_handler::socket_state::ours)
        {
            ::close(lock_fd);
            return 0;
        }
        if (waited_ms >= 10000)
        {
            std::cout << "not starting: another daemon holds " << lock_path
                      << " and has not answered on its socket for ten seconds\n";
            ::close(lock_fd);
            return 1;
        }
        ::usleep(50000);
    }

    // A daemon of ours already on this socket is nothing to do and exits 0, in
    // silence, because success is silent.  A socket we may not even connect to
    // is a refusal and says so: the operator asked for a daemon and does not
    // have one.
    switch (daemon_handler::probe_socket())
    {
        // With the lock held no daemon that takes it is alive, so a listener that does not answer is a killed one's,
        // which its ring keeps for a moment after its death: a restart at once found it and exited 0 without serving.
        case daemon_handler::socket_state::ours:
            if (daemon_handler::socket_answers(2000))
                return 0;
            LOG_INFO(("the socket " + daemon_handler::socket_path + " was left by a daemon that is gone; serving it").c_str());
            break;
        case daemon_handler::socket_state::foreign:
            std::cout << "not starting: " << daemon_handler::socket_path
                      << " belongs to another user\n"
                         "  Set SOCKETLEY_SOCKET to a path of your own, or ask "
                         "the owner to stop that daemon.\n";
            return 1;
        case daemon_handler::socket_state::free:
            break;
    }

    // Before anything is forked, so every worker starts in a cgroup of its own under the one this daemon was delegated.
    {
        std::string own;
        if (FILE* f = std::fopen("/proc/self/cgroup", "r"))
        {
            char buf[4096];
            const size_t n = std::fread(buf, 1, sizeof buf, f);
            std::fclose(f);
            own = socketley::cgroup::own_path(std::string_view(buf, n));
        }
        auto& cgroups = socketley::cgroup::host();
        // Without one nothing is said here: a daemon whose runtimes set no --memory or --cpu has nothing refused, and
        // one that sets them is refused at its create, with this reason (limits_refusal).
        if (cgroups.open("/sys/fs/cgroup", own, ::getpid()))
            LOG_INFO(("cgroups: each runtime runs in a cgroup of its own under " + cgroups.path()).c_str());
    }

    if (!loop.init())
    {
        LOG_ERROR("failed to init event loop");
        return 1;
    }

    // As soon as the loop can hear them, because a restore can take seconds
    // and a SIGTERM inside it took the default action: no teardown at all.
    g_signal_write_fd = loop.get_signal_write_fd();

    // Ignore SIGPIPE — broken pipe errors are handled via io_uring CQE results (-EPIPE)
    signal(SIGPIPE, SIG_IGN);

    // Ignored rather than a stop, because the one thing that sends it to a
    // service is log rotation, and a postrotate `kill -HUP` stopped every
    // runtime on the host; the files are held open, so copytruncate rotates.
    signal(SIGHUP, SIG_IGN);

    struct sigaction sa{};
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);

    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    // Opt-in, and a daemon that cannot attach it serves without it, because it
    // is a shortcut and the path it skips is still there.  Before any worker is
    // forked, which is what reads the variable.
    socketley::fast_lo lo_shortcut;
    ::unsetenv(socketley::fast_lo_env);
    if (lo_mode != socketley::fast_lo_mode::off)
    {
        if (lo_shortcut.start(lo_mode, lo_limits))
            ::setenv(socketley::fast_lo_env, socketley::fast_lo_mode_name(lo_mode), 1);
        else
            LOG_WARN((std::string("fast-lo: unavailable, serving without it: ") +
                      lo_shortcut.reason() +
                      (lo_shortcut.error() ? std::string(" (") + std::strerror(lo_shortcut.error()) + ")"
                                           : std::string())).c_str());
    }
    // After the shortcut has attached and before any worker: CAP_NET_ADMIN and CAP_NET_RAW only for the mesh nodes, CAP_BPF
    // and CAP_NET_ADMIN only for the shields.
    if (const std::string kept = socketley::caps::keep_for_workers(lo_mode != socketley::fast_lo_mode::off);
        !kept.empty())
        LOG_INFO(kept.c_str());

    // Experimental and opt-in: a daemon given --raft-listen that cannot run Raft
    // refuses to start rather than serve without the cluster it was asked for.
    std::unique_ptr<raft_host> raft;
    if (raft_cfg.enabled())
    {
        raft_cfg.dir = (paths.state_dir / "raft").string();
        if (const auto v = socketley::settings::number<uint32_t>("SOCKETLEY_RAFT_TICK_MS"))
            raft_cfg.tick_ms = *v;
        if (const auto v = socketley::settings::number<uint64_t>("SOCKETLEY_RAFT_COMPACT_EVERY"))
            raft_cfg.compact_every = *v;
        if (const auto v = socketley::settings::number<uint64_t>("SOCKETLEY_RAFT_SCALE_UP_MS"))
            raft_cfg.scale_up_ms = *v;
        if (const auto v = socketley::settings::number<uint64_t>("SOCKETLEY_RAFT_SCALE_DOWN_MS"))
            raft_cfg.scale_down_ms = *v;
        if (const std::string why = raft_timing_refusal(raft_cfg); !why.empty())
        {
            std::cout << why;
            loop.shutdown_ring();
            return 1;
        }
        raft = std::make_unique<raft_host>(raft_cfg);
        std::string err;
        if (!raft->start(loop, err))
        {
            std::cout << "raft: " << err << (err.empty() || err.back() != '\n' ? "\n" : "");
            raft->stop();
            loop.shutdown_ring();
            return 2;
        }
    }

    // Give the cross-runtime request channel its ring before any runtime is
    // restored, because a server with --cache posts on its first message and
    // that message can arrive inside restore.
    manager.requests().attach(loop);

    // Which directory this daemon's runtimes live in, said once at startup,
    // because the answer now depends on the socket path and cannot be a
    // constant in the man page.
    LOG_INFO(("state directory: " + paths.state_dir.string()).c_str());

    // Registered types before the state files that may name them, because
    // restore refuses a type name nothing has declared.
    if (const size_t n = type_manifest::load_dir(paths.types_dir); n > 0)
        LOG_INFO(("registered " + std::to_string(n) + " runtime type(s) from " +
                  paths.types_dir.string()).c_str());

    // Before load_all(): an upgrade that keys this daemon's state directory to
    // its socket for the first time takes what it used to share with the
    // default-path daemon along with it.
    adopt_legacy_state(paths);

    // Create state persistence
    state_persistence persistence(paths.state_dir.string());

    daemon_handler handler(manager, loop);
    handler.set_state_persistence(&persistence);
    handler.set_raft(raft.get());

    // Before any worker is started, so each one's stderr comes through the daemon's recent log.
    log_ring::start();

    if (!handler.setup())
    {
        LOG_ERROR("failed to setup ipc socket");
        // Taken down as the later failures take it down, the Raft node and its ring first.
        if (raft)
            raft->stop();
        loop.shutdown_ring();
        log_ring::drain();
        return 1;
    }

    // After setup and before any runtime is restored, because a restored
    // runtime publishes into the cluster this names -- and reported rather
    // than fatal, since a daemon that cannot join is still a daemon that
    // serves its own socket.
    handler.set_resolver_name(config.resolver);
    if (!config.name.empty() || !config.cluster.empty())
    {
        if (const std::string why =
                handler.apply_startup_identity(config.name, config.cluster);
            !why.empty())
            std::cerr << "[config] " << why;
    }

    // The alerts' webhook and the events' broker are reached from this loop, so they are opened first; one that cannot
    // be is said, and the alerts are still logged and shown.
    bool told_open = false;
    if (!config.alert_webhook.empty() || !config.alert_mail.empty() || !config.events.empty())
    {
        std::string why;
        told_open = handler.open_notifications(config.alert_webhook, config.alert_mail, config.events,
                                               paths.state_dir.string(), why);
        if (!told_open)
            LOG_ERROR(("daemon: none of daemon.alert_webhook, daemon.alert_mail and daemon.events is told anything: " +
                       why)
                          .c_str());
    }

    // Start metrics endpoint if configured
    metrics_endpoint metrics(manager);
    bool metrics_bound = false;
    if (metrics_port > 0)
    {
        metrics_bound = metrics.start(metrics_port, {config.dashboard_credentials, paths.state_dir.string(),
                                                     config.alert_webhook, config.dashboard_idp});
        if (metrics_bound)
            LOG_INFO("metrics endpoint started");
        else
            LOG_WARN("failed to start metrics endpoint");
    }
    // Whether it bound, and not just which port was asked for: `dashboard`
    // prints this as a URL, and a second daemon that lost the bind was sending
    // the operator to the first one's numbers.
    handler.set_metrics_port(metrics_port, metrics_bound);

    // So `dashboard` can name the file rather than a name no path resolves to.
    handler.set_config_path(resolve_config_path(paths.config_path.string()));

    // Restore persisted runtimes before entering the event loop
    restore_runtimes(persistence, manager, loop);

    // And fork their workers here rather than leaving it to the first health
    // tick: restore puts a runtime in `running` and spawns nothing, so the
    // daemon logged "daemon started" with every restored out-of-process
    // runtime reading `Up` and no process behind it for up to two seconds.
    handler.start_restored_workers();

#ifndef SOCKETLEY_NO_LUA
    // After the restore, so what the daemon kept is what it has, and the file adds what it has not.
    make_setup_runtimes(resolve_config_path(paths.config_path.string()), handler, manager);
#endif
    // daemon.resolver checked once the runtimes are there, and said when it names no dns runtime that resolves. Only
    // said: such a runtime opens no mailbox, so every process asks resolv.conf until it is one, and one made later,
    // as the man page allows, is taken up from then on.
    if (!config.resolver.empty())
    {
        const auto* rt = manager.get(config.resolver);
        const auto* dns = rt && rt->get_type() == runtime_dns ? static_cast<const dns_instance*>(rt) : nullptr;
        if (!dns || !dns->resolves())
            LOG_WARN(("daemon.resolver names '" + config.resolver + "', which is " +
                      (!rt ? std::string("no runtime of this daemon")
                           : !dns ? std::string("not a dns runtime")
                                  : std::string("a dns runtime without --recursion or --forward, which resolves nothing")) +
                      "; names are asked of /etc/resolv.conf until it is one")
                         .c_str());
    }
    // The page's history and the alerts are a metrics runtime's, so a daemon whose dashboard signs people in, or that
    // is told where alerts go, is given one once and after its configuration file, whose own one then counts.
    if ((metrics_port > 0 && (!config.dashboard_credentials.empty() || !config.dashboard_idp.empty())) ||
        !config.alert_webhook.empty() || !config.alert_mail.empty() || !config.events.empty())
        handler.ensure_dashboard_store(paths.state_dir.string());

    // After the socket is served and before the loop, so an entry exists only
    // for a daemon that is actually answering.
    const std::filesystem::path daemon_entry = register_daemon(paths);

    LOG_INFO("daemon started");

    // Start-up -- parsing, the restore, the workers forked -- ran code that serving does not run again.
    image_trim::release();

    loop.run();

    // First, while the peers are still reachable, so the cluster elects nobody new by timeout.
    if (raft)
    {
        // Nothing may be started while the daemon is on its way out, and the replicas are stopped with the rest below.
        raft->set_on_tick({});
        raft->hand_over(loop);
    }

    // Still with a live ring, because every teardown submits, and run() ending
    // the ring on its way out was a segfault on every SIGTERM that found a
    // runtime running.
    manager.stop_all(loop);

    // Still with a live ring and after stop_all so nothing can post again,
    // because a request left queued is an origin waiting on a wakeup the
    // unmapped ring can no longer produce.
    manager.requests().detach();

    if (raft)
        raft->stop();

    // Nothing more will be submitted, so the ring goes before anything is
    // freed, which is the one point we can prove is safe to release the
    // instances removal kept alive.
    loop.shutdown_ring();

    manager.free_retired();

    handler.teardown();

    g_signal_write_fd = -1;

    // A daemon killed outright leaves its entry behind, which `daemons` reports
    // as dead rather than trusting -- the probe is the authority, not the file.
    if (!daemon_entry.empty())
    {
        std::error_code ec;
        std::filesystem::remove(daemon_entry, ec);
    }

    // A rolling update's turn: the same process started again as the new binary, with the same flags.
    const std::string reexec = raft ? raft->reexec_path() : std::string();
    const int reexec_fd = raft ? raft->reexec_fd() : -1;

    LOG_INFO(reexec.empty() ? "daemon stopped" : ("daemon stopped; starting again as " + reexec).c_str());
    // What the workers wrote last, on its way to stderr before the process ends.
    log_ring::drain();

    if (!reexec.empty())
    {
        std::vector<char*> av(argv, argv + argc);
        av[0] = const_cast<char*>(reexec.c_str());
        av.push_back(nullptr);
        // The new binary raises the limit itself and records what it started with.
        event_loop::restore_inherited_nofile();
        // The descriptor its SHA-256 was checked through, so the file run is the file checked.
        if (reexec_fd >= 0)
            ::fexecve(reexec_fd, av.data(), environ);
        else
            ::execv(reexec.c_str(), av.data());
        std::cout << "the update could not start " << reexec << ": " << std::strerror(errno) << "\n";
        return 2;
    }
    return 0;
}
