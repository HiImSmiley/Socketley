#include "flag_handlers.h"
#include "type_manifest.h"
#include "../shared/util/duration_parse.h"
#include "../shared/runtime/runtime_instance.h"
#include "../shared/net/unix_listener.h"
#include "../shared/net/dial_address.h"
#include "../shared/persist/appending_file.h"
#include "../shared/lua/lua_context.h"
#include "../shared/crypto/tls_context.h"
#include "../shared/crypto/cert_keeper.h"
#include <iostream>
#include <algorithm>
#include <cctype>
#include <charconv>
#include <type_traits>
#include <sys/un.h>
#include <arpa/inet.h>
#include "../shared/runtime/runtime_manager.h"
#include "../runtime/server/server_instance.h"
#include "../runtime/client/client_instance.h"
#include "../runtime/proxy/proxy_instance.h"
#include "../runtime/cache/cache_instance.h"
#include "../runtime/storage/storage_instance.h"
#include "../runtime/dns/dns_instance.h"
#include "../runtime/dns/dns_resolve.h"
#include "../runtime/sync/sync_instance.h"
#include "../runtime/idp/idp_instance.h"
#include "../runtime/tunnel/tunnel_instance.h"
#include "../runtime/db/db_instance.h"
#include "../runtime/mqtt/mqtt_instance.h"
#include "../runtime/mail/mail_instance.h"
#include "../runtime/metrics/metrics_instance.h"
#include "../runtime/mcp/mcp_instance.h"
#include "../runtime/web/web_instance.h"
#include "../runtime/stream/stream_instance.h"
#include "../runtime/search/search_instance.h"
#include "../runtime/sql/sql_instance.h"
#include "../runtime/shield/shield_instance.h"
#include "../shared/net/list_fetch.h"
#include "../runtime/mesh/mesh_instance.h"
#include "../shared/http/http_url.h"
#include "../runtime/metrics/metrics_query.h"
#include "../runtime/metrics/metrics_scrape.h"
#include "../runtime/idp/idp_logic.h"
#include "../runtime/idp/idp_upstream.h"
#include "../shared/net/bind_address.h"
#include "../shared/net/ip_block.h"
#include "../shared/net/dns_feed.h"
#include "../shared/net/idna.h"
#include "../runtime/storage/s3_vhost.h"
#include "../runtime/storage/smb/smb_flag.h"
#include "../shared/persist/sync_mode.h"
#include "../runtime/storage/sync_runners.h"
#include "../shared/persist/read_file.h"
#include "../shared/util/number_parse.h"
#include "../shared/util/text_list.h"
#include "../shared/runtime/runtime_name.h"
#include "../shared/storage/storage_target.h"
#include "../runtime/stream/stream_mirror.h"

// Five flags that describe inbound traffic are refused on a client, which
// accepts none, because they were stored and reported by `show` while no code
// implemented them -- and giving each a meaning on a client is a feature to
// design rather than a gap to plug.
static thread_local std::ostream* t_flag_out = nullptr;

std::ostream& flag_out()
{
    return t_flag_out ? *t_flag_out : std::cout;
}

flag_out_capture::flag_out_capture(std::ostream& to) : m_before(t_flag_out)
{
    t_flag_out = &to;
}

flag_out_capture::~flag_out_capture()
{
    t_flag_out = m_before;
}

static bool refuse_inbound_flag_on_client(const runtime_instance* instance,
                                          const char* flag, const char* why)
{
    if (!instance || instance->get_type() != runtime_client)
        return false;

    flag_out() << flag << " does not apply to a client: " << why << "\n";
    return true;
}

// The mirror, for the one flag that describes OUTBOUND traffic.  --reconnect is
// read in client_instance.cpp and nowhere else, and the man page documents it
// under CLIENT FLAGS, so on a server, proxy or cache it was stored, persisted
// and reported by `show` with nothing to act on it -- the same shape the three
// above were refused for.
static bool refuse_client_flag_elsewhere(const runtime_instance* instance,
                                         const char* flag, const char* why)
{
    if (!instance || instance->get_type() == runtime_client)
        return false;

    flag_out() << flag << " applies to a client: " << why << "\n";
    return true;
}

// Defined further down, beside validate_listen_value; declared here because
// the common create and edit parsers dispatch to it.
static int parse_listen_flag(runtime_instance* rt, const parsed_args& pa, size_t& i);

std::string bind_address_refusal(runtime_type type, std::string_view address, std::string& kept)
{
    const std::string text(address);
    if (address.starts_with("mesh:"))
    {
        const std::string_view node = address.substr(5);
        if (node.empty() || type == runtime_mesh ||
            node.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") != std::string_view::npos ||
            node.find("..") != std::string_view::npos)
            return "invalid listen address \"" + text + "\": mesh:<node> names a mesh node of this machine, "
                   "and is another runtime's to bind, not a mesh runtime's own";
        kept = text;
        return {};
    }
    const std::string bare = socketley::net::bind_literal(address);
    if (bare.empty())
        return "invalid listen address \"" + text + "\": " + std::string(socketley::net::bind_address_forms);
    // A metrics or sql runtime keeps 0.0.0.0 and :: as given, since its port unset is loopback alone.
    const bool loopback_default = type == runtime_metrics || type == runtime_sql;
    kept = socketley::net::bind_every(bare) && !loopback_default ? std::string() : bare;
    return {};
}

static int apply_bind_address(runtime_instance* instance, std::string_view address)
{
    std::string kept;
    if (const std::string why = bind_address_refusal(instance->get_type(), address, kept); !why.empty())
    {
        flag_out() << why << "\n";
        return 1;
    }
    instance->set_bind_address(kept);
    return 0;
}

// `-p port`, or `-p address:port` for --bind and -p at once.
static int parse_port_flag(runtime_instance* instance, std::string_view value)
{
    const size_t colon = value.rfind(':');
    uint16_t port;
    if (!socketley::parse_whole(colon == std::string_view::npos ? value : value.substr(colon + 1), port))
    {
        flag_out() << "invalid port number\n";
        return 1;
    }
    if (colon != std::string_view::npos)
    {
        // An IPv6 address's own colons would be taken for the port's, so it comes in brackets.
        const std::string_view host = value.substr(0, colon);
        if (host.find(':') != std::string_view::npos && !host.starts_with('['))
        {
            flag_out() << "invalid listen address \"" << host << "\": an IPv6 address with a port goes in brackets, "
                       << "such as [::1]:" << value.substr(colon + 1) << "\n";
            return 1;
        }
        if (apply_bind_address(instance, host) != 0)
            return 1;
    }
    instance->set_port(port);
    return 0;
}

// Every duration flag parses through here, so the next one cannot grow a
// second grammar and no site can forget the range check.
// --acme and --acme-email, one decision for create, edit and import: the names are checked as a CA would take them
// for HTTP-01, and the certificate's files become the ones --acme keeps; "" when applied, else the refusal.
std::string acme_refusal(runtime_type type, std::string_view v, bool email)
{
    const char* flag = email ? "--acme-email" : "--acme";
    if (!tls_role_has_handshake(type) || type == runtime_client)
        return std::string(flag) + ": a certificate is issued for a runtime that listens: server, proxy, cache or storage";
    if (email)
    {
        if (v.find('@') == std::string_view::npos || v.find_first_of(" ,\t") != std::string_view::npos)
            return "--acme-email: '" + std::string(v) + "' is not an address";
        return {};
    }
    bool any = false;
    for (std::string_view list = v; !list.empty();)
    {
        const std::string_view name = socketley::take_item(list);
        if (name.empty())
            continue;
        any = true;
        // A wildcard of one label, which is proven over DNS-01 by a dns runtime serving its zone.
        const std::string_view n = name.starts_with("*.") ? name.substr(2) : name;
        // A name whose last label is all digits is an address, which no challenge proves.
        const std::string_view tld = n.substr(n.rfind('.') + 1);
        const bool ok = n.size() <= 253 && n.find('.') != std::string::npos && n.front() != '.' && n.back() != '.' &&
                        !std::all_of(tld.begin(), tld.end(), [](char ch) { return ch >= '0' && ch <= '9'; }) &&
                        std::all_of(n.begin(), n.end(), [](char ch) {
                            return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                                   ch == '-' || ch == '.';
                        });
        if (!ok)
            return "--acme: '" + std::string(name) + "' is not a name a certificate is issued for "
                   "(no addresses, at least one dot, a wildcard only as its first label)";
    }
    if (!any)
        return "--acme requires a name, or several separated by commas";
    return {};
}

std::string apply_acme(runtime_instance* instance, std::string_view v, bool email)
{
    if (std::string why = acme_refusal(instance->get_type(), v, email); !why.empty())
        return why;
    if (email)
    {
        instance->set_acme_email(v);
        return {};
    }
    instance->set_acme_domains(v);
    const auto& names = instance->get_acme_domains();
    instance->set_tls(true);
    instance->set_cert_path(cert_keeper::acme_cert_path(names.front()));
    instance->set_key_path(cert_keeper::acme_key_path(names.front()));
    return {};
}

static int parse_acme_flag(runtime_instance* instance, const parsed_args& pa, size_t& i)
{
    const bool email = pa.hashes[i] == fnv1a("--acme-email");
    if (i + 1 >= pa.count)
    {
        flag_out() << (email ? "--acme-email requires an address\n" : "--acme requires a name, or several separated by commas\n");
        return 1;
    }
    if (const std::string why = apply_acme(instance, pa.args[++i], email); !why.empty())
    {
        flag_out() << why << "\n";
        return 1;
    }
    return 0;
}

// --domain on every runtime but storage, whose own flag of that name also names its buckets' virtual hosts.
static int parse_domain_flag(runtime_instance* instance, const parsed_args& pa, size_t& i)
{
    if (instance->get_type() == runtime_storage)
        return -1;
    // Without a value -- nothing follows, or the next word is another flag -- the runtime's own name is its name.
    const bool own = i + 1 >= pa.count || pa.args[i + 1].starts_with('-');
    if (!own && pa.args[i + 1].empty())
    {
        flag_out() << "--domain requires a name, or several separated by commas; alone it takes the runtime's\n";
        return 1;
    }
    const std::string_view v = own ? instance->get_name() : pa.args[++i];
    for (size_t p = 0; p <= v.size();)
    {
        const size_t comma = std::min(v.find(',', p), v.size());
        if (std::string why; !dns_feed::valid_name(v.substr(p, comma - p), why))
        {
            flag_out() << "--domain: " << why << (own ? " (the runtime's name, taken since no name followed --domain)" : "")
                      << "\n";
            return 1;
        }
        p = comma + 1;
    }
    instance->set_domains(v);
    return 0;
}

// Whether `list` is * or comma-separated web origins as a browser writes them (RFC 6454): a scheme, :// and a host
// with an optional port, nothing after. Never "null", the origin every sandboxed page, file and data: page sends alike,
// so naming it lets any site in; and no pattern, as an origin is matched whole.
static bool origins_ok(std::string_view list)
{
    if (list.empty() || list.find_first_of(" ;") != std::string_view::npos || list.front() == ',' || list.back() == ',' ||
        list.find(",,") != std::string_view::npos)
        return false;
    for (std::string_view rest = list; !rest.empty();)
    {
        const std::string_view one = socketley::take_item(rest, ',');
        if (one == "*")
            continue;
        const size_t sep = one.find("://");
        if (sep == std::string_view::npos || sep == 0 || sep + 3 == one.size())
            return false;
        if (!std::isalpha(static_cast<unsigned char>(one.front())))
            return false;
        for (const char c : one.substr(0, sep))
            if (!std::isalnum(static_cast<unsigned char>(c)) && c != '+' && c != '-' && c != '.')
                return false;
        for (const char c : one.substr(sep + 3))
            if (!std::isalnum(static_cast<unsigned char>(c)) && c != '.' && c != '-' && c != ':' && c != '[' && c != ']')
                return false;
    }
    return true;
}
static constexpr std::string_view origins_usage =
    "--origins requires origins such as https://app.example.com (a scheme, a host and a port, nothing after), "
    "comma-separated, or *; never null, which every sandboxed page sends\n";

static bool parse_duration_flag(const char* flag, std::string_view value,
                                uint64_t max_seconds, uint64_t& out)
{
    switch (parse_duration_seconds(value, max_seconds, out))
    {
        case duration_parse::ok:
            return true;
        case duration_parse::out_of_range:
            flag_out() << flag << " value out of range\n";
            return false;
        default:
            flag_out() << "invalid " << flag << " value\n";
            return false;
    }
}

// A duration flag's value, whole seconds from `min` to `max`; false after saying `usage` when there is none or it
// cannot be.
static bool take_duration(const parsed_args& pa, size_t& i, uint64_t min, uint64_t max, const char* usage,
                          uint64_t& out)
{
    const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    if (v.empty() || parse_duration_seconds(v, max, out) != duration_parse::ok || out < min)
    {
        flag_out() << usage;
        return false;
    }
    ++i;
    return true;
}

// A size flag's value in bytes, with a K, M or G suffix; false after saying which when there is none or it cannot be.
static bool take_size(const parsed_args& pa, size_t& i, const char* flag, size_t& out)
{
    if (i + 1 >= pa.count)
    {
        flag_out() << flag << " requires a size value\n";
        return false;
    }
    if (!parse_size_suffix(pa.args[++i], out))
    {
        flag_out() << "invalid " << flag << " value (use K/M/G suffix)\n";
        return false;
    }
    return true;
}

// The counts, next to the durations and for the same reason: three flags spelled
// this check by hand and all three forgot the end pointer, so `--retry 2x` was
// two and said nothing about the x.
static bool parse_count_flag(const char* flag, std::string_view value,
                             int min, int& out)
{
    int val = 0;
    auto [ptr, ec] = std::from_chars(value.data(), value.data() + value.size(), val);
    if (ec == std::errc::result_out_of_range)
    {
        flag_out() << flag << " value out of range\n";
        return false;
    }
    if (ec != std::errc{} || ptr != value.data() + value.size() || val < min)
    {
        flag_out() << "invalid " << flag << " value\n";
        return false;
    }
    out = val;
    return true;
}

// The flags create and edit take alike, after each has answered its own: one body per flag, so a fix to one
// reaches both.
static int parse_shared_flags(runtime_instance* instance, const parsed_args& pa, size_t& i)
{
    switch (pa.hashes[i])
    {
        // The process's own limits, held by its cgroup and judged against the daemon's delegation once every flag is in.
        case fnv1a("--memory"):
        case fnv1a("--cpu"):
        {
            const bool mem = pa.hashes[i] == fnv1a("--memory");
            if (i + 1 >= pa.count)
            {
                flag_out() << (mem ? "--memory requires a size: 256M | 2G\n" : "--cpu requires a number of cores: 0.5 | 2\n");
                return 1;
            }
            std::string err;
            const std::string_view v = pa.args[++i];
            // `max` lifts the limit again, as the cgroup file and --cpus spell it.
            if (v == "max")
            {
                if (mem)
                    instance->set_memory_limit(0);
                else
                    instance->set_cpu_limit(0);
                return 0;
            }
            uint64_t bytes = 0;
            uint32_t milli = 0;
            if (mem ? !socketley::cgroup::parse_memory(v, bytes, err) : !socketley::cgroup::parse_cpu(v, milli, err))
            {
                flag_out() << err << "\n";
                return 1;
            }
            if (mem)
                instance->set_memory_limit(bytes);
            else
                instance->set_cpu_limit(milli);
            return 0;
        }

        // N workers sharing one listening socket, for the saturated case and
        // no other, asked for and never inferred, because sharding is correct
        // exactly when nothing is shared between connections and nothing can
        // detect that.
        // ─── WHO MAY DECLARE IT ─────────────────────────────────────────────
        // The whole rule with the reason for each half is in
        // shards_config_refusal, asked from five places, so a second copy of
        // the reasoning is a copy that drifts.
        case fnv1a("--shards"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--shards requires a count\n";
                return 1;
            }

            uint32_t n = 0;
            if (!socketley::parse_whole(pa.args[++i], n) || n < 1)
            {
                flag_out() << "invalid shard count\n";
                return 1;
            }

            // Asked here with only the facts that cannot change further along
            // the command line, because a --listen path may be typed after
            // this flag and the whole question is asked again in cmd_create.
            if (const std::string msg = shards_config_refusal(
                    instance->get_type(), n); !msg.empty())
            {
                flag_out() << msg;
                return 1;
            }

            instance->set_shards(n);
            return 0;
        }

        case fnv1a("-p"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "-p requires a port number\n";
                return 1;
            }
            return parse_port_flag(instance, pa.args[++i]);
        }

        case fnv1a("--bind"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--bind requires an address\n";
                return 1;
            }
            return apply_bind_address(instance, pa.args[++i]);
        }

        case fnv1a("--log"):
            if (i + 1 >= pa.count)
            {
                flag_out() << "--log requires a file path\n";
                return 1;
            }
            // Absolute only: a relative path is resolved against the
            // daemon's working directory, not the operator's.
            if (const std::string why = socketley::appended_path_refusal(
                    "--log", pa.args[i + 1]); !why.empty())
            {
                flag_out() << why;
                return 1;
            }
            instance->set_log_file(pa.args[++i]);
            return 0;

        case fnv1a("-w"):
            if (i + 1 >= pa.count)
            {
                flag_out() << "-w requires a file path\n";
                return 1;
            }
            // Absolute only: a relative path is resolved against the
            // daemon's working directory, not the operator's.
            if (const std::string why = socketley::appended_path_refusal(
                    "-w", pa.args[i + 1]); !why.empty())
            {
                flag_out() << why;
                return 1;
            }
            instance->set_write_file(pa.args[++i]);
            return 0;

        case fnv1a("-b"):
            instance->set_bash_output(true);
            return 0;

        case fnv1a("-bp"):
            instance->set_bash_output(true);
            instance->set_bash_prefix(true);
            return 0;

        case fnv1a("-bt"):
            instance->set_bash_output(true);
            instance->set_bash_timestamp(true);
            return 0;

        case fnv1a("-bpt"):
        case fnv1a("-btp"):
            instance->set_bash_output(true);
            instance->set_bash_prefix(true);
            instance->set_bash_timestamp(true);
            return 0;

        case fnv1a("--max-connections"):
        case fnv1a("--max-conn"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--max-connections requires a value\n";
                return 1;
            }
            // <all>[,<per client network>], the second bounding what one /24 or /56 may hold of the first.
            const std::string_view v = pa.args[++i];
            const size_t comma = v.find(',');
            uint32_t max = 0, per_net = 0;
            if (!socketley::parse_whole(v.substr(0, comma), max) ||
                (comma != std::string_view::npos && (!socketley::parse_whole(v.substr(comma + 1), per_net) || per_net == 0)))
            {
                flag_out() << "invalid max-connections value: <all>[,<per client network>], such as 10000 or 10000,200\n";
                return 1;
            }
            if (refuse_inbound_flag_on_client(instance, "--max-connections",
                                              "it opens one connection outward and "
                                              "accepts none"))
                return 1;
            instance->set_max_connections(max);
            instance->set_max_per_network(per_net);
            return 0;
        }

        case fnv1a("--rate-limit"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--rate-limit requires a value\n";
                return 1;
            }
            double rate;
            if (!parse_double(pa.args[++i], rate) || rate < 0)
            {
                flag_out() << "invalid rate-limit value\n";
                return 1;
            }
            if (refuse_inbound_flag_on_client(instance, "--rate-limit",
                                              "it limits what a peer may send to a "
                                              "runtime, and nothing connects to a client"))
                return 1;
            instance->set_rate_limit(rate);
            return 0;
        }

        case fnv1a("--global-rate-limit"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--global-rate-limit requires a value\n";
                return 1;
            }
            double rate;
            if (!parse_double(pa.args[++i], rate) || rate < 0)
            {
                flag_out() << "invalid global-rate-limit value\n";
                return 1;
            }
            // The fourth of them, and the one whose sibling was already
            // refused: check_global_rate_limit() is called by the cache, the
            // server and the proxy and by no client code at all, and "across
            // all connections" means nothing to a runtime that has one.
            if (refuse_inbound_flag_on_client(instance, "--global-rate-limit",
                                              "it caps the total across all "
                                              "inbound connections, and a client "
                                              "has one outbound connection -- "
                                              "--rate-limit is refused here for "
                                              "the same reason"))
                return 1;
            instance->set_global_rate_limit(rate);
            return 0;
        }

        case fnv1a("--idle-timeout"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--idle-timeout requires a value\n";
                return 1;
            }
            uint64_t secs;
            if (!parse_duration_flag("idle-timeout", pa.args[++i],
                                     std::numeric_limits<uint32_t>::max(), secs))
                return 1;
            if (refuse_inbound_flag_on_client(instance, "--idle-timeout",
                                              "it reaps idle inbound connections, and "
                                              "a client's own connection is reconnected "
                                              "the moment it is dropped"))
                return 1;
            instance->set_idle_timeout(static_cast<uint32_t>(secs));
            return 0;
        }

        // The kernel's own name for it, checked by the kernel when the listener is made, since what it has and
        // allows is the host's to say; a server, a proxy, a cache and a storage are the listeners that set it.
        case fnv1a("--congestion"):
        {
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            const bool named = !v.empty() && v.size() < 16 &&
                               std::all_of(v.begin(), v.end(), [](char c) {
                                   return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
                               });
            if (!named)
            {
                flag_out() << "--congestion requires a congestion control's name, such as bbr or cubic\n";
                return 1;
            }
            const runtime_type t = instance->get_type();
            // The runtimes whose listeners or own connections it is set on, which are the ones that send.
            if (t != runtime_server && t != runtime_proxy && t != runtime_cache && t != runtime_storage &&
                t != runtime_tunnel && t != runtime_mqtt && t != runtime_mail && t != runtime_db && t != runtime_idp &&
                t != runtime_web && t != runtime_metrics && t != runtime_mcp && t != runtime_stream &&
                t != runtime_search && t != runtime_mesh && t != runtime_sql)
            {
                flag_out() << "--congestion applies to a runtime that accepts TCP connections and sends on them: a "
                             "client, dns or sync runtime takes none\n";
                return 1;
            }
            instance->set_congestion(std::string(v));
            ++i;
            return 0;
        }

        // The shield it reports failed sign-ins to and whose bans it refuses at accept; live on a running runtime.
        case fnv1a("--shield"):
        case fnv1a("--no-shield"):
        {
            const runtime_type t = instance->get_type();
            const bool off = pa.hashes[i] == fnv1a("--no-shield");
            if (t == runtime_client || t == runtime_sync || t == runtime_shield)
            {
                flag_out() << pa.args[i] << " applies to a runtime others connect to: a client, a sync and a shield take "
                                            "no connections\n";
                return 1;
            }
            if (off)
            {
                instance->set_shield({});
                return 0;
            }
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            if (v.empty() || !socketley::valid_runtime_name(v))
            {
                flag_out() << "--shield requires the name of a shield runtime of this daemon\n";
                return 1;
            }
            instance->set_shield(pa.args[++i]);
            return 0;
        }

        case fnv1a("--read-buffer"):
        {
            size_t bytes;
            if (!take_size(pa, i, "--read-buffer", bytes))
                return 1;
            // Live on a running runtime too: the bound is compared on every read.
            instance->set_read_buffer(bytes);
            return 0;
        }

        case fnv1a("--write-buffer"):
        {
            size_t bytes;
            if (!take_size(pa, i, "--write-buffer", bytes))
                return 1;
            // Every runtime has a write queue, so unlike --idle-timeout there
            // is nothing to refuse this on: the client's queue is the one that
            // fills when its server stops reading.
            instance->set_write_buffer(bytes);
            return 0;
        }

        // Stored for the roles that perform a handshake and refused for a type
        // that would answer cleartext on an endpoint `inspect` calls
        // encrypted, while whether the set is complete is decided once parsing
        // is done.
        case fnv1a("--tls"):
            if (!tls_role_has_handshake(instance->get_type()))
            {
                flag_out() << tls_not_implemented_error("--tls");
                return 1;
            }
            instance->set_tls(true);
            return 0;

        case fnv1a("--acme"):
        case fnv1a("--acme-email"):
            return parse_acme_flag(instance, pa, i);

        case fnv1a("--domain"):
            return parse_domain_flag(instance, pa, i);
        // A stranger naming none of the names, or only the address, is answered too; --name-check takes it back.
        case fnv1a("--no-name-check"):
        case fnv1a("--name-check"):
            instance->set_name_check(pa.hashes[i] == fnv1a("--name-check"));
            return 0;

        case fnv1a("--cert"):
        case fnv1a("--key"):
        case fnv1a("--ca"):
        {
            const uint32_t which = pa.hashes[i];
            const char* flag = which == fnv1a("--cert") ? "--cert"
                             : which == fnv1a("--key")  ? "--key"
                                                        : "--ca";
            if (!tls_role_has_handshake(instance->get_type()))
            {
                flag_out() << tls_not_implemented_error(flag);
                return 1;
            }
            if (i + 1 >= pa.count)
            {
                flag_out() << flag << " requires a file\n";
                return 1;
            }
            const std::string_view path = pa.args[++i];
            if (which == fnv1a("--cert"))     instance->set_cert_path(path);
            else if (which == fnv1a("--key")) instance->set_key_path(path);
            else                              instance->set_ca_path(path);
            return 0;
        }

        case fnv1a("--group"):
        case fnv1a("-g"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--group requires a value\n";
                return 1;
            }
            instance->set_group(pa.args[++i]);
            return 0;
        }

        default:
            return -1;
    }
}

int parse_common_flags(runtime_instance* instance, const parsed_args& pa,
                       size_t& i, bool& autostart, std::string& lua_script)
{
    switch (pa.hashes[i])
    {
        // One flag for where a runtime runs, naming the non-default state,
        // because two names for one bit have to be kept level in four places
        // -- and --listen is here rather than in three per-type parsers for
        // the same reason.
        case fnv1a("--listen"):
            return parse_listen_flag(instance, pa, i);

        case fnv1a("-s"):
            autostart = true;
            return 0;

        case fnv1a("--test"):
            instance->set_test_mode(true);
            return 0;

        // Recorded here and loaded by the caller, because loading snapshots
        // the `self` table as the instance is at that moment, so `--lua x.lua
        // -p 9000` and `-p 9000 --lua x.lua` gave one runtime two different
        // self.port values.
        case fnv1a("--lua"):
            if (i + 1 >= pa.count)
            {
                flag_out() << "--lua requires a Lua script path\n";
                return 1;
            }
            lua_script = pa.args[++i];
            return 0;

        // A switch beside --lua, because what it changes is what a mistake in the script costs: a wrong pointer ends
        // the runtime's worker where a Lua error is raised and caught.
        case fnv1a("--lua-ffi"):
            instance->set_lua_ffi(true);
            return 0;

        case fnv1a("--drain"):
            // The fifth of them.  get_drain() is read by the server, the proxy
            // and the cache and by no client code, so a client stored it,
            // persisted it and reported it in `show` while its teardown did the
            // opposite of what the flag promises: m_write_queue.clear(), under
            // a comment reading "Drain write queue".
            //
            // Refused rather than implemented, and that is a judgement worth
            // stating.  Half the documented meaning -- "closes its listener" --
            // has nothing to say about a runtime with no listener, and the
            // other half is a feature to design: what a client owes its peer on
            // the way down, and for how long, is not answered by copying the
            // server's loop.  This helper's own rule is what decides it.
            if (refuse_inbound_flag_on_client(instance, "--drain",
                                              "it flushes the write queues of "
                                              "inbound connections before closing "
                                              "them, and a client has none -- what "
                                              "it owes its peer on the way down is "
                                              "a separate question"))
                return 1;
            instance->set_drain(true);
            return 0;

        case fnv1a("--reconnect"):
        {
            if (refuse_client_flag_elsewhere(
                    instance, "--reconnect",
                    "it re-dials a connection this runtime made, and a server, "
                    "a proxy and a cache take connections rather than make them"))
                return 1;
            int max_attempts = 0; // default: infinite
            if (i + 1 < pa.count)
            {
                // The value is optional, so only a token that is entirely a
                // number is one: `--reconnect -s` is this flag with no value
                // followed by the autostart flag, and has to stay that way.
                int val = 0;
                auto sv = std::string_view(pa.args[i + 1]);
                auto [p, e] = std::from_chars(sv.data(), sv.data() + sv.size(), val);
                const bool numeric = p == sv.data() + sv.size() &&
                                     (e == std::errc{} || e == std::errc::result_out_of_range);
                if (numeric)
                {
                    // ─── -1 IS THE STORED "OFF" ─────────────────────────────
                    // m_reconnect defaults to -1 = disabled, so a negative
                    // count switched off the one thing this flag exists to
                    // switch on -- silently, at exit 0, and `show` then printed
                    // no reconnect line at all, because a field at its default
                    // is not printed.
                    if (e == std::errc::result_out_of_range)
                    {
                        flag_out() << "--reconnect value out of range: " << sv << "\n"
                                     "  Give it no value or 0 for unlimited attempts, "
                                     "which is what a number that large was asking "
                                     "for.\n";
                        return 1;
                    }
                    if (val < 0)
                    {
                        flag_out() << "--reconnect does not take " << sv << "\n"
                                     "  It is the flag that turns reconnection ON: "
                                     "give it no value or 0 for unlimited attempts, "
                                     "or a positive count to stop after that many.\n"
                                     "  Reconnection is off until the flag is given, "
                                     "so leaving it out is how it stays off.\n";
                        return 1;
                    }
                    max_attempts = val;
                    i++;
                }
            }
            instance->set_reconnect(max_attempts);
            return 0;
        }

        // ── Where this runtime's I/O runs ────────────────────────────────────
        // --cpus takes max, a range or a list, refusing a set this machine
        // cannot satisfy rather than rounding up to "all" -- and there is
        // deliberately no --rings, because a count of rings is a count of I/O
        // threads in disguise.
        case fnv1a("--cpus"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--cpus requires a CPU set: max | 0-3 | 0,1,2,3\n";
                return 1;
            }
            cpu_set_spec cpus;
            std::string err;
            if (!parse_cpu_set(pa.args[++i], cpus, err))
            {
                flag_out() << "invalid --cpus value: " << err << "\n";
                return 1;
            }
            instance->set_cpus(cpus);
            return 0;
        }

        default:
            return parse_shared_flags(instance, pa, i);
    }
}

bool parse_server_mode(uint32_t hash, server_mode& mode)
{
    switch (hash)
    {
        case fnv1a("inout"):  mode = mode_inout;  return true;
        case fnv1a("in"):     mode = mode_in;     return true;
        case fnv1a("out"):    mode = mode_out;     return true;
        case fnv1a("master"): mode = mode_master;  return true;
        default: return false;
    }
}

// A comma separated set, because the recipients are disjoint and a message can
// reach more than one of them: `sender,master` is an answer to whoever spoke
// and a copy to the master, which had no spelling at all before.
bool parse_server_send_to(std::string_view value, uint8_t& mask, std::string& bad)
{
    mask = 0;
    size_t start = 0;
    while (start <= value.size())
    {
        size_t comma = value.find(',', start);
        if (comma == std::string_view::npos)
            comma = value.size();
        std::string_view one = value.substr(start, comma - start);
        // A trailing or doubled comma is a typo, not an empty recipient.
        if (one.empty())
        {
            bad = "<empty>";
            return false;
        }
        switch (fnv1a(one))
        {
            case fnv1a("sender"): mask |= send_to_sender; break;
            case fnv1a("others"): mask |= send_to_others; break;
            case fnv1a("master"): mask |= send_to_master; break;
            default:
                bad = std::string(one);
                return false;
        }
        if (comma == value.size())
            break;
        start = comma + 1;
    }
    return mask != 0;
}

bool parse_client_mode(uint32_t hash, client_mode& mode)
{
    switch (hash)
    {
        case fnv1a("inout"): mode = client_mode_inout; return true;
        case fnv1a("in"):    mode = client_mode_in;    return true;
        case fnv1a("out"):   mode = client_mode_out;   return true;
        default: return false;
    }
}

bool parse_cache_mode(uint32_t hash, cache_mode& mode)
{
    switch (hash)
    {
        case fnv1a("readonly"):  mode = cache_mode_readonly;  return true;
        case fnv1a("readwrite"): mode = cache_mode_readwrite; return true;
        case fnv1a("admin"):     mode = cache_mode_admin;     return true;
        default: return false;
    }
}

// `--listen unix:/path`, shared by create and edit so the two cannot disagree,
// refusing at configuration time because the kernel truncates a path of 108
// bytes without saying so and a trimmed path names a different socket.
std::string validate_listen_value(std::string_view value, std::string& out)
{
    if (!value.starts_with("unix:"))
        return "takes unix:/path/to.sock; a TCP port is -p";

    const std::string_view path = value.substr(5);
    if (path.empty())
        return "no socket path after the unix: prefix";

    // The path rules themselves — absolute, under sun_path, no NUL — are
    // shared/net/unix_listener.h's, the same ones every setup() re-asks on the
    // restore and import paths this parser never sees.
    if (std::string why = socketley::unix_sock::path_refusal(path); !why.empty())
        return why;

    out.assign(path);
    return {};
}

static int parse_listen_flag(runtime_instance* rt, const parsed_args& pa, size_t& i)
{
    // A client dials out and listens on nothing, so the flag cannot mean
    // anything on one — but the thing the operator probably wants exists, and
    // the refusal says where it is rather than "unknown flag".
    if (rt->get_type() == runtime_client)
    {
        flag_out() << "--listen does not apply to a client: a client dials out"
                     " and has no listener.  The connect side of a unix socket"
                     " is -t unix:/path/to.sock\n";
        return 1;
    }
    if (i + 1 >= pa.count)
    {
        flag_out() << "--listen requires an address (unix:/path/to.sock)\n";
        return 1;
    }
    std::string path;
    const std::string why = validate_listen_value(pa.args[++i], path);
    if (!why.empty())
    {
        flag_out() << "--listen: " << why << "\n";
        return 1;
    }
    rt->set_listen_path(path);
    return 0;
}

// Spellings that were removed, answered by name instead of as "unknown flag":
// each one worked yesterday and what it named still exists under another name.
//
// Ahead of the switch and not a case in it, because a case IS the flag surface
// -- test_edit_flag_surface reads the parsers' `case fnv1a("-...")` labels and
// requires every one of them to be documented, which a removed flag cannot be.
// One copy for both server parsers, for the reason the style file gives.
static int refuse_removed_server_flag(uint32_t which)
{
    if (which == fnv1a("--master-forward"))
    {
        flag_out() << "--master-forward is now --send-to master: it was one "
                     "recipient carrying its own flag, and the recipients are "
                     "a set\n";
        return 1;
    }
    return -1;
}

// A -u list of host:port separated by ';', refused whole at the first that cannot be, because one of two requested
// targets is a silent half-configuration.
static int add_upstream_list(server_instance* srv, std::string_view list)
{
    for (size_t start = 0; start <= list.size();)
    {
        const size_t semi = std::min(list.find(';', start), list.size());
        const std::string_view addr = list.substr(start, semi - start);
        if (!addr.empty() && !srv->add_upstream_target(addr))
        {
            flag_out() << server_instance::upstream_refusal(addr);
            return 1;
        }
        start = semi + 1;
    }
    return 0;
}

// The server flags create and edit take alike, after each has answered its own.
static int parse_server_shared_flags(server_instance* srv, const parsed_args& pa, size_t& i, runtime_manager* mgr)
{
    switch (pa.hashes[i])
    {
        case fnv1a("--mode"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--mode requires a value\n";
                return 1;
            }
            ++i;
            server_mode mode;
            if (!parse_server_mode(pa.hashes[i], mode))
            {
                flag_out() << "unknown mode: " << pa.args[i] << "\n";
                return 1;
            }
            srv->set_mode(mode);
            return 0;
        }
        case fnv1a("--send-to"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--send-to requires sender, others or master, "
                             "comma separated\n";
                return 1;
            }
            ++i;
            uint8_t mask = 0;
            std::string bad;
            if (!parse_server_send_to(pa.args[i], mask, bad))
            {
                flag_out() << "unknown --send-to: " << (bad.empty() ? pa.args[i] : bad)
                          << " (sender, others, master; comma separated)\n";
                return 1;
            }
            srv->set_send_to(mask);
            return 0;
        }
        case fnv1a("--cache"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--cache requires a cache name\n";
                return 1;
            }
            srv->set_cache_name(pa.args[++i]);
            srv->set_runtime_manager(mgr);
            return 0;
        }
        case fnv1a("--master-pw"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--master-pw requires a password\n";
                return 1;
            }
            srv->set_master_pw(pa.args[++i]);
            return 0;
        }
        case fnv1a("--http"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--http requires a directory path\n";
                return 1;
            }
            srv->set_http_dir(pa.args[++i]);
            return 0;
        }
        case fnv1a("--http-cache"):
            srv->set_http_cache(true);
            return 0;
        // The .br and .gz copies a site's build put beside its files, sent instead of them (serve_http).
        case fnv1a("--compress"):
            srv->set_compress(true);
            return 0;
        // A page goes out as the file holds it, without the script that opens a WebSocket here.
        case fnv1a("--no-inject"):
            srv->set_inject(false);
            return 0;
        case fnv1a("--inject"):
            srv->set_inject(true);
            return 0;
        // The web origins besides its own whose pages may open a WebSocket here.
        case fnv1a("--origins"):
        {
            const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            if (!origins_ok(next))
            {
                flag_out() << origins_usage;
                return 1;
            }
            srv->set_origins(pa.args[++i]);
            return 0;
        }
        default:
            return -1;
    }
}

int parse_server_flags(server_instance* srv, const parsed_args& pa, size_t& i,
                       runtime_manager* mgr, std::string_view /*name*/)
{
    if (const int removed = refuse_removed_server_flag(pa.hashes[i]); removed >= 0)
        return removed;

    switch (pa.hashes[i])
    {
        case fnv1a("--udp"):
            srv->set_udp(true);
            return 0;
        case fnv1a("-u"):
        case fnv1a("--upstream"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "-u requires host:port\n";
                return 1;
            }
            return add_upstream_list(srv, pa.args[++i]);
        }
        default:
            return parse_server_shared_flags(srv, pa, i, mgr);
    }
}

// The client flags create and edit take alike, after each has answered its own.
static int parse_client_shared_flags(client_instance* cli, const parsed_args& pa, size_t& i)
{
    switch (pa.hashes[i])
    {
        case fnv1a("--mode"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--mode requires a value\n";
                return 1;
            }
            ++i;
            client_mode mode;
            if (!parse_client_mode(pa.hashes[i], mode))
            {
                flag_out() << "unknown mode: " << pa.args[i] << "\n";
                return 1;
            }
            cli->set_mode(mode);
            return 0;
        }
        // Taken while running too, where the connections are opened or closed to match.
        case fnv1a("--connections"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--connections requires a count\n";
                return 1;
            }
            uint32_t n = 0;
            if (!socketley::parse_whole(pa.args[++i], n) || n < 1
                || n > client_instance::max_connections_held)
            {
                flag_out() << "invalid connection count\n";
                return 1;
            }
            cli->set_connections(n);
            return 0;
        }
        default:
            return -1;
    }
}

int parse_client_flags(client_instance* cli, const parsed_args& pa, size_t& i,
                       std::string_view /*name*/)
{
    switch (pa.hashes[i])
    {
        case fnv1a("-t"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "-t requires a target address\n";
                return 1;
            }
            // A unix: target is judged now and not at dial time, because this
            // is the last point at which the operator is told which socket
            // they asked for.
            ++i;
            if (std::string_view v = pa.args[i]; v.starts_with("unix:"))
            {
                if (std::string why =
                        socketley::unix_sock::path_refusal(v.substr(5));
                    !why.empty())
                {
                    flag_out() << "-t: " << why << "\n";
                    return 1;
                }
            }
            else if (std::string why = socketley::dial_addr::refusal(v); !why.empty())
            {
                flag_out() << "-t: " << why << "\n";
                return 1;
            }
            cli->set_target(pa.args[i]);
            return 0;
        }
        case fnv1a("--udp"):
            cli->set_udp(true);
            return 0;
        default:
            return parse_client_shared_flags(cli, pa, i);
    }
}

// --challenge's value, on when none follows it: a browser opening a page works a moment for a pass first.
static int take_challenge(const parsed_args& pa, size_t& i, std::string& spec)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    if (next == "no-crawlers" || next == "none" || next == "on")
    {
        spec = next == "none" ? std::string() : std::string(next);
        ++i;
        return 0;
    }
    if (!next.empty() && !next.starts_with('-'))
    {
        flag_out() << "--challenge takes no-crawlers or none, or nothing: " << next << "\n";
        return 1;
    }
    spec = "on";
    return 0;
}

// --auth, --challenge and --redirect-https, which create and edit read alike; -1 for any other flag.
static int parse_proxy_gate_flag(proxy_instance* proxy, const parsed_args& pa, size_t& i)
{
    switch (pa.hashes[i])
    {
        case fnv1a("--challenge"):
        {
            std::string spec;
            if (take_challenge(pa, i, spec) != 0)
                return 1;
            proxy->set_challenge(spec);
            return 0;
        }
        case fnv1a("--auth"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].starts_with('-'))
            {
                flag_out() << "--auth requires bearer:<file> or basic:<file>\n";
                return 1;
            }
            const std::string_view spec = pa.args[++i];
            if (spec == "none")
            {
                proxy->set_auth("");
                return 0;
            }
            if (const std::string why = request_auth::spec_error(spec); !why.empty())
            {
                flag_out() << why << "\n";
                return 1;
            }
            proxy->set_auth(spec);
            return 0;
        }
        // The port HTTPS is reached on, 443 when none is given.
        case fnv1a("--redirect-https"):
        {
            uint16_t port = 443;
            if (i + 1 < pa.count && !pa.args[i + 1].starts_with('-'))
            {
                const std::string_view v = pa.args[++i];
                if (v == "none")
                    port = 0;
                else
                {
                    unsigned long n = 0;
                    const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
                    if (ec != std::errc{} || end != v.data() + v.size() || n == 0 || n > 65535)
                    {
                        flag_out() << "--redirect-https takes the port HTTPS is reached on, or none\n";
                        return 1;
                    }
                    port = static_cast<uint16_t>(n);
                }
            }
            proxy->set_https_redirect(port);
            return 0;
        }
        default:
            return -1;
    }
}

// The proxy flags create and edit take alike, after each has answered its own.
static int parse_proxy_shared_flags(proxy_instance* proxy, const parsed_args& pa, size_t& i)
{
    switch (pa.hashes[i])
    {
        // A FastCGI proxy's directories, absolute because the daemon reads them and not the shell that named them.
        case fnv1a("--root"):
        case fnv1a("--fastcgi-root"):
        {
            const bool remote = pa.hashes[i] == fnv1a("--fastcgi-root");
            if (i + 1 >= pa.count || pa.args[i + 1].empty() || pa.args[i + 1].front() != '/')
            {
                flag_out() << (remote ? "--fastcgi-root" : "--root") << " requires an absolute directory\n";
                return 1;
            }
            if (remote)
                proxy->set_fastcgi_root(pa.args[++i]);
            else
                proxy->set_root(pa.args[++i]);
            return 0;
        }
        // The .br and .gz copies a site's build put beside its files, sent instead of them (proxy_fastcgi.cpp).
        case fnv1a("--compress"):
            proxy->set_compress(true);
            return 0;
        case fnv1a("--index"):
        {
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            if (!field_rule::index_name(v))
            {
                flag_out() << "--index requires a file name, as index.php\n";
                return 1;
            }
            proxy->set_index(pa.args[++i]);
            return 0;
        }
        case fnv1a("--strategy"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--strategy requires a value\n";
                return 1;
            }
            ++i;
            switch (pa.hashes[i])
            {
                case fnv1a("round-robin"):
                    proxy->set_strategy(strategy_round_robin);
                    break;
                case fnv1a("random"):
                    proxy->set_strategy(strategy_random);
                    break;
                case fnv1a("lua"):
                    proxy->set_strategy(strategy_lua);
                    break;
                default:
                    flag_out() << "unknown strategy: " << pa.args[i] << "\n";
                    return 1;
            }
            return 0;
        }
        case fnv1a("--health-check"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--health-check requires tcp or http\n";
                return 1;
            }
            ++i;
            switch (pa.hashes[i])
            {
                case fnv1a("tcp"):
                    proxy->set_health_check(mesh_config::health_tcp);
                    break;
                case fnv1a("http"):
                    proxy->set_health_check(mesh_config::health_http);
                    break;
                default:
                    flag_out() << "unknown health-check type: " << pa.args[i] << "\n";
                    return 1;
            }
            return 0;
        }
        case fnv1a("--health-interval"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--health-interval requires a value\n";
                return 1;
            }
            uint64_t secs;
            if (!parse_duration_flag("health-interval", pa.args[++i],
                                     std::numeric_limits<int>::max(), secs))
                return 1;
            if (secs == 0)
            {
                flag_out() << "invalid health-interval value\n";
                return 1;
            }
            proxy->set_health_interval(static_cast<int>(secs));
            return 0;
        }
        case fnv1a("--health-path"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--health-path requires a value\n";
                return 1;
            }
            {
                // It is written into the request line of every check, which a space ends; control characters are cmd_create's and cmd_edit's to refuse.
                const std::string_view hp = pa.args[i + 1];
                if (!field_rule::health_path(hp))
                {
                    flag_out() << "--health-path must begin with '/' and hold no space\n";
                    return 1;
                }
            }
            proxy->set_health_path(pa.args[++i]);
            return 0;
        }
        case fnv1a("--health-threshold"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--health-threshold requires a value\n";
                return 1;
            }
            int val;
            if (!parse_count_flag("health-threshold", pa.args[++i], 1, val))
                return 1;
            proxy->set_health_threshold(val);
            return 0;
        }
        case fnv1a("--circuit-threshold"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--circuit-threshold requires a value\n";
                return 1;
            }
            int val;
            if (!parse_count_flag("circuit-threshold", pa.args[++i], 1, val))
                return 1;
            proxy->set_circuit_threshold(val);
            return 0;
        }
        case fnv1a("--circuit-timeout"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--circuit-timeout requires a value\n";
                return 1;
            }
            uint64_t secs;
            if (!parse_duration_flag("circuit-timeout", pa.args[++i],
                                     std::numeric_limits<int>::max(), secs))
                return 1;
            if (secs == 0)
            {
                flag_out() << "invalid circuit-timeout value\n";
                return 1;
            }
            proxy->set_circuit_timeout(static_cast<int>(secs));
            return 0;
        }
        // How long a backend may take to produce the first byte, defaulted
        // rather than opt-in because an operator who has never heard of this
        // flag is the one it has to protect.
        case fnv1a("--backend-timeout"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--backend-timeout requires a value\n";
                return 1;
            }
            uint64_t secs;
            if (!parse_duration_flag("backend-timeout", pa.args[++i],
                                     std::numeric_limits<int>::max(), secs))
                return 1;
            proxy->set_backend_timeout(static_cast<int>(secs));
            return 0;
        }
        case fnv1a("--retry"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--retry requires a value\n";
                return 1;
            }
            int val;
            if (!parse_count_flag("retry", pa.args[++i], 0, val))
                return 1;
            proxy->set_retry_count(val);
            return 0;
        }
        case fnv1a("--retry-all"):
            proxy->set_retry_all(true);
            return 0;
        // --client-ca is the listener's and --client-cert/--client-key are the
        // backend leg's, with completeness decided once parsing is done
        // because the flag that completes a pair may be further along.
        case fnv1a("--client-ca"):
        case fnv1a("--client-cert"):
        case fnv1a("--client-key"):
        {
            const uint32_t which = pa.hashes[i];
            const char* flag = which == fnv1a("--client-ca")   ? "--client-ca"
                             : which == fnv1a("--client-cert") ? "--client-cert"
                                                               : "--client-key";
            if (i + 1 >= pa.count)
            {
                flag_out() << flag << " requires a file\n";
                return 1;
            }
            const std::string_view path = pa.args[++i];
            if (which == fnv1a("--client-ca"))        proxy->set_mesh_client_ca(path);
            else if (which == fnv1a("--client-cert")) proxy->set_mesh_client_cert(path);
            else                                      proxy->set_mesh_client_key(path);
            return 0;
        }
        default:
            return -1;
    }
}

int parse_proxy_flags(proxy_instance* proxy, const parsed_args& pa, size_t& i,
                      std::string_view /*name*/)
{
    if (const int rc = parse_proxy_gate_flag(proxy, pa, i); rc >= 0)
        return rc;
    switch (pa.hashes[i])
    {
        case fnv1a("--backend"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--backend requires a value\n";
                return 1;
            }
            std::string_view backend_str = pa.args[++i];
            while (!backend_str.empty())
            {
                // An empty component is a doubled comma and not a backend,
                // which is the rule --upstream's own loop already applies.
                if (const std::string_view one = socketley::take_item(backend_str); !one.empty())
                    proxy->add_backend(one);
            }
            return 0;
        }
        case fnv1a("--protocol"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--protocol requires a value\n";
                return 1;
            }
            ++i;
            switch (pa.hashes[i])
            {
                case fnv1a("http"):
                    proxy->set_protocol(protocol_http);
                    break;
                case fnv1a("tcp"):
                    proxy->set_protocol(protocol_tcp);
                    break;
                default:
                    flag_out() << "unknown protocol: " << pa.args[i] << "\n";
                    return 1;
            }
            return 0;
        }
        case fnv1a("--sidecar"):
            // Sidecar mode: shorthand for health-check tcp + circuit + retry + drain
            proxy->set_health_check(mesh_config::health_tcp);
            proxy->set_circuit_threshold(5);
            proxy->set_circuit_timeout(30);
            proxy->set_retry_count(2);
            proxy->set_drain(true);
            return 0;
        default:
            return parse_proxy_shared_flags(proxy, pa, i);
    }
}

int parse_cache_flags(cache_instance* cache, const parsed_args& pa, size_t& i,
                      std::string_view /*name*/)
{
    switch (pa.hashes[i])
    {
        case fnv1a("--persistent"):
        {
            // The next flag is no path, which the CLI now passes as typed after a --persistent (a broker's is bare).
            if (i + 1 >= pa.count || pa.args[i + 1].starts_with('-'))
            {
                flag_out() << "--persistent requires a file path\n";
                return 1;
            }
            cache->set_persistent(pa.args[++i]);
            return 0;
        }
        // How far behind the disk may run: writes are journaled beside the
        // dump and flushed at this cadence, and whether --persistent was
        // typed at all is judged once every flag has been seen.
        case fnv1a("--persistent-interval"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--persistent-interval requires a value\n";
                return 1;
            }
            uint64_t secs;
            if (!parse_duration_flag("persistent-interval", pa.args[++i],
                                     std::numeric_limits<uint32_t>::max(), secs))
                return 1;
            if (secs == 0)
            {
                flag_out() << "invalid persistent-interval value\n";
                return 1;
            }
            cache->set_persist_interval(static_cast<uint32_t>(secs));
            return 0;
        }
        case fnv1a("--mode"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--mode requires a value\n";
                return 1;
            }
            ++i;
            cache_mode mode;
            if (!parse_cache_mode(pa.hashes[i], mode))
            {
                flag_out() << "unknown mode: " << pa.args[i] << "\n";
                return 1;
            }
            cache->set_mode(mode);
            return 0;
        }
        case fnv1a("--maxmemory"):
        {
            size_t bytes;
            if (!take_size(pa, i, "--maxmemory", bytes))
                return 1;
            cache->set_max_memory(bytes);
            return 0;
        }
        case fnv1a("--eviction"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--eviction requires a policy\n";
                return 1;
            }
            ++i;
            switch (pa.hashes[i])
            {
                case fnv1a("noeviction"):
                    cache->set_eviction(evict_none);
                    break;
                case fnv1a("allkeys-lru"):
                    cache->set_eviction(evict_allkeys_lru);
                    break;
                case fnv1a("allkeys-random"):
                    cache->set_eviction(evict_allkeys_random);
                    break;
                default:
                    flag_out() << "unknown eviction policy: " << pa.args[i] << "\n";
                    return 1;
            }
            return 0;
        }
        case fnv1a("--resp"):
            cache->set_resp_forced(true);
            return 0;
        // On by default above one shard on a port, so --cluster is the default
        // said aloud, and --no-cluster gives it up: see
        // cache_instance::set_cluster() for what cluster mode gives up.
        case fnv1a("--cluster"):
            cache->set_cluster(true);
            return 0;
        case fnv1a("--no-cluster"):
            cache->set_no_cluster(true);
            return 0;
        case fnv1a("--public"):
            cache->set_public(true);
            return 0;
        case fnv1a("--replicate"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--replicate requires host:port\n";
                return 1;
            }
            // An empty value means follows nobody, which set_replicate_target
            // documents; anything else has to be an address a follower can
            // dial, port included, because there is no second flag to take one
            // from.
            if (std::string_view v = pa.args[++i]; !v.empty())
            {
                if (std::string why = socketley::dial_addr::refusal(v, true);
                    !why.empty())
                {
                    flag_out() << "--replicate: " << why << "\n";
                    return 1;
                }
            }
            cache->set_replicate_target(pa.args[i]);
            return 0;
        }
        // The cluster's own word for the process it makes of a replica, which it numbers so a restart is told from a survivor.
        case fnv1a("--cluster-replica"):
        {
            if (!cache->is_cluster_owned())
            {
                flag_out() << "--cluster-replica is the cluster's to set: `socketley cluster create cache ...` makes replicas\n";
                return 1;
            }
            uint64_t incarnation = 0;
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), incarnation);
            if (ec != std::errc{} || end != v.data() + v.size() || incarnation == 0)
            {
                flag_out() << "--cluster-replica requires a nonzero number\n";
                return 1;
            }
            ++i;
            cache->set_cluster_replica(incarnation);
            return 0;
        }
        default:
            return -1;
    }
}

int parse_dns_flags(dns_instance* dns, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    switch (pa.hashes[i])
    {
        // A zone file, absolute as the CLI makes it; given again for each further zone.
        case fnv1a("--zone"):
        {
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            if (v.empty() || v.find('\0') != std::string_view::npos)
            {
                flag_out() << "--zone requires the path of a zone file, or several separated by commas\n";
                return 1;
            }
            ++i;
            dns->add_zone(v);
            return 0;
        }
        // The secondaries that may copy a zone whole: addresses and blocks.
        case fnv1a("--transfer"):
        {
            std::vector<socketley::ip_block> blocks;
            std::string bad;
            if (i + 1 >= pa.count || !socketley::ip_block::parse_list(pa.args[i + 1], blocks, bad))
            {
                flag_out() << "--transfer requires addresses or blocks such as 192.0.2.7 or 2001:db8::/32"
                          << (bad.empty() ? std::string{} : ", not '" + bad + "'") << "\n";
                return 1;
            }
            dns->set_transfer(pa.args[++i]);
            return 0;
        }
        // The secondaries told of a new serial, checked whole when the runtime is created.
        case fnv1a("--notify"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << "--notify requires addresses, with :port where it is not 53\n";
                return 1;
            }
            dns->set_notify(pa.args[++i]);
            return 0;
        }
        // The entrance the names of runtimes are reached through: made by `create` when it does not exist yet,
        // named <dns>-proxy when not given, and none at all with `--proxy none`.
        case fnv1a("--proxy"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty() || pa.args[i + 1].starts_with('-'))
            {
                flag_out() << "--proxy requires the name of the entrance (a proxy without --backend), or none\n";
                return 1;
            }
            dns->set_proxy(pa.args[++i]);
            return 0;
        }
        case fnv1a("--proxy-port"):
        {
            uint32_t port = 0;
            if (i + 1 >= pa.count || !socketley::parse_whole(pa.args[i + 1], port) || port == 0 || port > 65535)
            {
                flag_out() << "--proxy-port requires the port the entrance listens on, 1 to 65535\n";
                return 1;
            }
            ++i;
            dns->set_proxy_port(static_cast<uint16_t>(port));
            return 0;
        }
        // The addresses the names runtimes are reached by are published with, checked whole at create.
        case fnv1a("--publish"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << "--publish requires this machine's public addresses, IPv4 and IPv6, comma-separated\n";
                return 1;
            }
            dns->set_publish(pa.args[++i]);
            return 0;
        }
        case fnv1a("--rrl"):
        {
            uint32_t n = 0;
            if (i + 1 >= pa.count || !socketley::parse_whole(pa.args[i + 1], n) || n > 1000000)
            {
                flag_out() << "--rrl requires responses a second per client network, 0 for no limit\n";
                return 1;
            }
            ++i;
            dns->set_rrl(n);
            return 0;
        }
        case fnv1a("--dnssec"):
            dns->set_dnssec(true);
            return 0;
        // Who may have names outside the zones resolved; checked whole when the runtime is made.
        case fnv1a("--recursion"):
        {
            socketley::dns::recursion_access access;
            std::string why;
            if (i + 1 >= pa.count || !socketley::dns::parse_recursion(pa.args[i + 1], access, why))
            {
                flag_out() << (why.empty() ? std::string("--recursion requires local, lan, or addresses and blocks "
                                                         "such as 192.168.1.0/24")
                                           : why)
                           << "\n";
                return 1;
            }
            dns->set_recursion(pa.args[++i]);
            return 0;
        }
        case fnv1a("--forward"):
        {
            std::vector<socketley::dns::forward_rule> rules;
            std::string why;
            if (i + 1 >= pa.count || !socketley::dns::parse_forward(pa.args[i + 1], 53, rules, why))
            {
                flag_out() << (why.empty() ? std::string("--forward requires [zone=]host[:port], comma-separated") : why)
                           << "\n";
                return 1;
            }
            dns->set_forward(pa.args[++i]);
            return 0;
        }
        case fnv1a("--blocklist"):
        case fnv1a("--allowlist"):
        {
            const bool block = pa.hashes[i] == fnv1a("--blocklist");
            const char* flag = block ? "--blocklist" : "--allowlist";
            if (i + 1 >= pa.count || pa.args[i + 1].empty() || pa.args[i + 1].starts_with('-'))
            {
                flag_out() << flag << " requires lists of names, as files, https:// addresses or rpz:// feeds, comma-separated\n";
                return 1;
            }
            // A list fetched in the clear is anyone's on the path to rewrite, and an allow rule wins over every block.
            for (std::string_view rest = pa.args[i + 1]; !rest.empty();)
            {
                const size_t comma = rest.find(',');
                std::string_view item = rest.substr(0, comma);
                rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
                while (!item.empty() && item.front() == ' ')
                    item.remove_prefix(1);
                if (item.size() >= 7 && std::string_view(item.data(), 7) == "http://")
                {
                    flag_out() << flag << " fetches a list over https:// or reads a file, not http:// (" << item
                               << "): a list fetched in the clear is anyone's on the path to rewrite\n";
                    return 1;
                }
            }
            if (block)
                dns->set_blocklist(pa.args[++i]);
            else
                dns->set_allowlist(pa.args[++i]);
            return 0;
        }
        case fnv1a("--block-answer"):
        {
            socketley::dns::block_answer b;
            if (i + 1 >= pa.count || !socketley::dns::parse_block_answer(pa.args[i + 1], b))
            {
                flag_out() << "--block-answer requires null, nxdomain, nodata, refused or an address\n";
                return 1;
            }
            dns->set_block_answer(pa.args[++i]);
            return 0;
        }
        case fnv1a("--maxmemory"):
        {
            size_t bytes;
            if (!take_size(pa, i, "--maxmemory", bytes))
                return 1;
            dns->set_max_memory(bytes);
            return 0;
        }
        case fnv1a("--logs"):
            dns->set_logs(true);
            return 0;
        case fnv1a("--no-logs"):
            dns->set_logs(false);
            return 0;
        case fnv1a("--logs-keep"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 3600, 100ull * 365 * 86400,
                               "--logs-keep requires how long log lines are kept, at least 1h, as 14d\n", secs))
                return 1;
            dns->set_logs_keep(secs);
            return 0;
        }
        // DNS64 (RFC 6147): the prefix given, or the well-known one (RFC 6052) when the next word is no prefix.
        case fnv1a("--dns64"):
        {
            std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            if (v.empty() || v.starts_with('-'))
            {
                dns->set_dns64("64:ff9b::/96");
                return 0;
            }
            socketley::ip_block b;
            if (!socketley::ip_block::parse(v, b) || b.family != AF_INET6 ||
                (b.bits != 32 && b.bits != 40 && b.bits != 48 && b.bits != 56 && b.bits != 64 && b.bits != 96) ||
                v.find('/') == std::string_view::npos)
            {
                flag_out() << "--dns64 requires an IPv6 prefix of 32, 40, 48, 56, 64 or 96 bits, such as 64:ff9b::/96\n";
                return 1;
            }
            ++i;
            dns->set_dns64(v);
            return 0;
        }
        // dnstap to a file or a collector's socket.
        case fnv1a("--dnstap"):
        {
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            if (v.empty() || (v.front() != '/' && !v.starts_with("unix:/")))
            {
                flag_out() << "--dnstap requires the absolute path of a file, or unix:<socket> such as "
                              "unix:/run/dnstap.sock\n";
                return 1;
            }
            ++i;
            dns->set_dnstap(v);
            return 0;
        }
        // mDNS and DNS-SD on the LAN.
        case fnv1a("--mdns"):
            dns->set_mdns(true);
            return 0;
        // A copy of the root zone of its own (RFC 8806).
        case fnv1a("--local-root"):
            dns->set_local_root(true);
            return 0;
        // Opportunistic DNS over TLS to authoritative servers (RFC 9539).
        case fnv1a("--dot-probe"):
            dns->set_dot_probe(true);
            return 0;
        // Health for anycast: a question to the root every ten seconds, its verdict in a file and a series.
        case fnv1a("--health"):
            dns->set_health(true);
            return 0;
        // Trust anchors of its own: DS or DNSKEY lines.
        case fnv1a("--trust-anchor"):
        {
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            if (v.empty() || v.front() != '/')
            {
                flag_out() << "--trust-anchor requires the absolute path of a file of DS or DNSKEY lines, such as "
                              "/etc/socketley/anchors\n";
                return 1;
            }
            ++i;
            dns->set_trust_anchor(v);
            return 0;
        }
        // TSIG keys for its rpz:// feeds, `name secret` a line, as every --keys file is written.
        case fnv1a("--keys"):
        {
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            if (v.empty() || v.front() != '/')
            {
                flag_out() << "--keys requires the absolute path of a file with one key a line: name secret\n";
                return 1;
            }
            ++i;
            dns->set_keys_path(v);
            return 0;
        }
        // The resolver's policy file: groups, clients and the names it answers itself.
        case fnv1a("--policy"):
        {
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            if (v.empty() || v.front() == '-' || v.find('\0') != std::string_view::npos)
            {
                flag_out() << "--policy requires the path of a policy file, such as /etc/socketley/home.policy\n";
                return 1;
            }
            ++i;
            dns->set_policy(v);
            return 0;
        }
        // DNS over TLS on a port of its own (853), under --tls's certificate.
        case fnv1a("--dot"):
        {
            uint32_t port = 0;
            if (i + 1 >= pa.count || !socketley::parse_whole(pa.args[i + 1], port) || port == 0 || port > 65535)
            {
                flag_out() << "--dot requires a port from 1 to 65535, such as 853\n";
                return 1;
            }
            ++i;
            dns->set_dot_port(static_cast<uint16_t>(port));
            return 0;
        }
        // DNS over QUIC, on a UDP port of its own, under --tls's certificate.
        case fnv1a("--doq"):
        {
            uint32_t port = 0;
            if (i + 1 >= pa.count || !socketley::parse_whole(pa.args[i + 1], port) || port == 0 || port > 65535)
            {
                flag_out() << "--doq requires a port from 1 to 65535, such as 853\n";
                return 1;
            }
            ++i;
            dns->set_doq_port(static_cast<uint16_t>(port));
            return 0;
        }
        // DNS over HTTPS behind the entrance: its HTTP/1.1 listener on loopback.
        case fnv1a("--doh"):
        {
            uint32_t port = 0;
            if (i + 1 < pa.count && pa.args[i + 1] == "unix")
            {
                ++i;
                dns->set_doh_port(0);
                dns->set_doh_unix(true);
                return 0;
            }
            if (i + 1 >= pa.count || !socketley::parse_whole(pa.args[i + 1], port) || port == 0 || port > 65535)
            {
                flag_out() << "--doh requires a port from 1 to 65535 on 127.0.0.1, which the entrance reaches, such as "
                              "8053, or unix for a socket beside the daemon's\n";
                return 1;
            }
            ++i;
            dns->set_doh_port(static_cast<uint16_t>(port));
            dns->set_doh_unix(false);
            return 0;
        }
        default:
            return -1;
    }
}

int parse_sync_flags(sync_instance* sy, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    switch (pa.hashes[i])
    {
        // The directory whose files are carried, which must be there when the runtime starts.
        case fnv1a("--dir"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty() || pa.args[i + 1].front() != '/')
            {
                flag_out() << "--dir requires the absolute path of the directory whose files are carried\n";
                return 1;
            }
            sy->set_dir(pa.args[++i]);
            return 0;
        }
        // Where they go: a runtime of this daemon and a bucket, or a URL and a bucket; more than one, comma-separated.
        case fnv1a("--storage"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << "--storage requires a runtime and a bucket (ui/photos), or a URL and one "
                             "(https://storage.example/photos)\n";
                return 1;
            }
            // Each target read by the one --storage grammar (S18).
            for (const auto& one : socketley::storage::split_storage_targets(pa.args[i + 1]))
            {
                socketley::storage::storage_target t;
                if (std::string why; !socketley::storage::parse_storage_target(one, t, why, true, false))
                {
                    flag_out() << "--storage: " << why << "\n";
                    return 1;
                }
            }
            sy->set_storage(pa.args[++i]);
            return 0;
        }
        // The key everything is written under, beneath the bucket.
        case fnv1a("--prefix"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty() || pa.args[i + 1].front() == '/')
            {
                flag_out() << "--prefix requires a key below the bucket, without a leading slash\n";
                return 1;
            }
            sy->set_prefix(pa.args[++i]);
            return 0;
        }
        // The file access_key and secret_key are read from.
        case fnv1a("--credentials"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << "--credentials requires the path of a file holding access_key and secret_key\n";
                return 1;
            }
            sy->set_credentials(pa.args[++i]);
            return 0;
        }
        case fnv1a("--mode"):
        {
            sync_mode m{};
            if (i + 1 >= pa.count || !parse_sync_runtime_mode(pa.args[i + 1], m))
            {
                flag_out() << "--mode requires out (the directory to the storage), in (the storage to the "
                             "directory) or inout (both)\n";
                return 1;
            }
            ++i;
            sy->set_mode(m);
            return 0;
        }
        // How often the whole directory is walked; `never` walks it once at a start and then only when told.
        case fnv1a("--every"):
        {
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            uint64_t secs = 0;
            if (v != "never" && (v.empty() || parse_duration_seconds(v, 365ull * 24 * 3600, secs) != duration_parse::ok))
            {
                flag_out() << "--every requires how often the whole directory is walked, as 30s, 10m, 1h or 1d, "
                             "or never\n";
                return 1;
            }
            ++i;
            sy->set_every(static_cast<uint32_t>(secs));
            return 0;
        }
        // Shell patterns matched against the path below --dir.
        case fnv1a("--exclude"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << "--exclude requires patterns such as '*.tmp, .git, node_modules', comma-separated\n";
                return 1;
            }
            sy->set_exclude(pa.args[++i]);
            return 0;
        }
        case fnv1a("--repositories"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << "--repositories requires the file a storage runtime writes for a user's sync runtime\n";
                return 1;
            }
            sy->set_repositories(pa.args[++i]);
            return 0;
        }
        default:
            return -1;
    }
}

// --search-builtin and --search <runtime>, the same pair on mail, storage and idp: the index of the runtime's own
// data in its process, or the search runtime its change stream goes to (resting while the built-in one is on);
// neither, no index.  0 taken, 1 refused, -1 for any other flag.  `on` and `off` are refused rather than taken as
// names: a setup written for the old --search on|off would otherwise start with no index and say nothing.
template <class Builtin, class Runtime>
int take_search_pair(const parsed_args& pa, size_t& i, Builtin set_builtin, Runtime set_runtime)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    switch (pa.hashes[i])
    {
        case fnv1a("--search-builtin"):
            set_builtin(true);
            return 0;
        case fnv1a("--search"):
            if (next.empty() || next.starts_with('-') || next.find_first_of("/ ") != std::string_view::npos)
            {
                flag_out() << "--search requires the name of a search runtime of this daemon (--search-builtin keeps "
                              "the index in this runtime's own process)\n";
                return 1;
            }
            if (next == "on" || next == "off")
            {
                flag_out() << "--search takes no on or off any more: --search-builtin keeps the index in this runtime's "
                              "own process, and none is kept without it\n";
                return 1;
            }
            set_runtime(pa.args[++i]);
            return 0;
        default:
            return -1;
    }
}

int parse_idp_flags(idp_instance* ip, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    if (const int taken = take_search_pair(
            pa, i, [&](bool on) { ip->set_search_builtin(on); }, [&](std::string_view v) { ip->set_search_runtime(v); });
        taken >= 0)
        return taken;
    switch (pa.hashes[i])
    {
        // The relying parties: `id secret redirect...` a line, `-` as the secret of a public client.
        case fnv1a("--clients"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty() || pa.args[i + 1].front() != '/')
            {
                flag_out() << "--clients requires the absolute path of a file with one client a line: "
                             "id secret redirect...\n";
                return 1;
            }
            ip->set_clients(pa.args[++i]);
            return 0;
        }
        // The https address the provider is reached at, which every token names as its issuer.
        case fnv1a("--issuer"):
        {
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            if (v.empty() || socketley::idp::url_host(v).empty() || v.find_first_of("?#") != std::string_view::npos ||
                (!v.starts_with("https://") && !socketley::idp::local_host(socketley::idp::url_host(v))))
            {
                flag_out() << "--issuer requires the https address the provider is reached at, "
                             "such as https://auth.example.com\n";
                return 1;
            }
            ip->set_issuer(pa.args[++i]);
            return 0;
        }
        // The domain the sign-in cookie is set for, so a proxy on any name below it shares the sign-in.
        case fnv1a("--cookie-domain"):
        {
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            if (v.empty() || v.find_first_of("/:; ,") != std::string_view::npos || v.find('.') == std::string_view::npos)
            {
                flag_out() << "--cookie-domain requires a domain such as example.com, whose names share the sign-in\n";
                return 1;
            }
            ip->set_cookie_domain(pa.args[++i]);
            return 0;
        }
        // The resource servers an access token may be given for, as each names itself.
        case fnv1a("--resources"):
        {
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            std::string canonical;
            for (std::string_view rest = v; !rest.empty();)
            {
                const std::string_view one = socketley::take_item(rest, ',');
                const std::string c = socketley::idp::canonical_resource(one);
                if (c.empty())
                {
                    canonical.clear();
                    break;
                }
                canonical += (canonical.empty() ? "" : ",") + c;
            }
            if (canonical.empty())
            {
                flag_out() << "--resources requires the https addresses of the servers tokens are given for, "
                             "comma-separated, such as https://mcp.example.com/mcp\n";
                return 1;
            }
            ip->set_resources(canonical);
            ++i;
            return 0;
        }
        // A certificate authority for SSH, its user certificates holding this many hours.
        case fnv1a("--ssh-ca"):
        {
            uint32_t h = 0;
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), h);
            if (v.empty() || ec != std::errc{} || end != v.data() + v.size() || h < 1 || h > 168)
            {
                flag_out() << "--ssh-ca requires the hours a user certificate holds, 1 to 168, such as 8\n";
                return 1;
            }
            ip->set_ssh_ca_hours(h);
            ++i;
            return 0;
        }
        // The providers a person may sign in through, each set up by `socketley <idp> provider add`; none for none.
        case fnv1a("--providers"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--providers requires the providers to sign in through, comma-separated, such as "
                             "google,github,email, or none\n";
                return 1;
            }
            const std::string_view v = pa.args[i + 1];
            std::string list;
            if (v != "none")
                for (std::string_view rest = v; !rest.empty();)
                {
                    const std::string_view one = socketley::take_item(rest, ',');
                    if (!socketley::idp::valid_provider_name(one))
                    {
                        flag_out() << "--providers: '" << one << "' is none of google, outlook, apple, github, discord, "
                                     "steam, email or oidc:<name> (a-z, 0-9 and -)\n";
                        return 1;
                    }
                    if (("," + list + ",").find("," + std::string(one) + ",") == std::string::npos)
                        list += (list.empty() ? "" : ",") + std::string(one);
                }
            ip->set_providers(list);
            ++i;
            return 0;
        }
        // Every passkey ceremony verifies the user (a PIN, a fingerprint), not only that someone is there.
        case fnv1a("--user-verification"):
            ip->set_user_verification(true);
            return 0;
        // A Kerberos KDC of the realm of the first --domain, over UDP and TCP on this port.
        case fnv1a("--kerberos"):
        {
            uint32_t p = 0;
            const std::string_view v = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
            const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), p);
            if (v.empty() || ec != std::errc{} || end != v.data() + v.size() || p < 1 || p > 65535)
            {
                flag_out() << "--kerberos requires a port from 1 to 65535, such as 88\n";
                return 1;
            }
            ip->set_kerberos_port(static_cast<uint16_t>(p));
            ++i;
            return 0;
        }
        default:
            return -1;
    }
}

// --notify-targets, the one flag and text of every runtime whose events go to webhooks (mesh_P85 14.3 L14): the
// absolute path of a file of `name url` lines, as the CLI makes a relative one. 0 taken, 1 refused, -1 for any other
// flag.
template <class Set>
int take_notify_targets(const parsed_args& pa, size_t& i, Set set)
{
    if (pa.hashes[i] != fnv1a("--notify-targets"))
        return -1;
    if (i + 1 >= pa.count || pa.args[i + 1].empty() || pa.args[i + 1].front() != '/')
    {
        flag_out() << "--notify-targets requires the absolute path of a file of `name url` lines\n";
        return 1;
    }
    set(pa.args[++i]);
    return 0;
}

// --idp and --idp-audience, the same pair on every runtime that takes an idp's sign-ins: 0 taken, 1 refused, -1
// for any other flag.
template <class Idp, class Audience>
int take_idp_pair(const parsed_args& pa, size_t& i, Idp set_idp, Audience set_audience)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    switch (pa.hashes[i])
    {
        case fnv1a("--idp"):
            if (next.empty() || next.starts_with("--") || next.find_first_of("/ ") != std::string_view::npos)
            {
                flag_out() << "--idp requires the name of an idp runtime of this daemon\n";
                return 1;
            }
            set_idp(pa.args[++i]);
            return 0;
        // The clients of the idp whose access tokens it takes, as a token is the application's it was given to.
        case fnv1a("--idp-audience"):
            if constexpr (std::is_null_pointer_v<Audience>)
                return -1;
            if (next.empty() || next.starts_with("--") || next.find_first_of(" ;/") != std::string_view::npos)
            {
                flag_out() << "--idp-audience requires the ids of the idp's clients whose tokens are taken, comma-separated\n";
                return 1;
            }
            if constexpr (!std::is_null_pointer_v<Audience>)
                set_audience(pa.args[++i]);
            return 0;
        default:
            return -1;
    }
}

int parse_db_flags(db_instance* db, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    if (const int taken = take_idp_pair(
            pa, i, [&](std::string_view v) { db->set_idp(v); }, [&](std::string_view v) { db->set_idp_audience(v); });
        taken >= 0)
        return taken;
    switch (pa.hashes[i])
    {
        // The collections, their access and their indexes, a line each.
        case fnv1a("--schema"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--schema requires the absolute path of a file with one collection a line: "
                             "name access index...\n";
                return 1;
            }
            db->set_schema_path(pa.args[++i]);
            return 0;
        // The service keys, `name secret` a line.
        case fnv1a("--keys"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--keys requires the absolute path of a file with one key a line: name secret\n";
                return 1;
            }
            db->set_keys_path(pa.args[++i]);
            return 0;
        // The web origins a browser may call it from.
        case fnv1a("--origins"):
            if (!origins_ok(next))
            {
                flag_out() << origins_usage;
                return 1;
            }
            db->set_origins(pa.args[++i]);
            return 0;
        case fnv1a("--max-bytes"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(pa.args[++i], bytes))
            {
                flag_out() << "--max-bytes requires a size such as 2G\n";
                return 1;
            }
            db->set_max_bytes(bytes);
            return 0;
        }
        // The memory the documents last read are kept in; the rest come from the disk.
        case fnv1a("--cache"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(pa.args[++i], bytes))
            {
                flag_out() << "--cache requires a size such as 256M\n";
                return 1;
            }
            db->set_cache_bytes(bytes);
            return 0;
        }
        // The database this one copies, and the file holding the key it asks with.
        case fnv1a("--replicate"):
            if (!next.starts_with("http://") && !next.starts_with("https://"))
            {
                flag_out() << "--replicate requires the http or https address of the database to copy\n";
                return 1;
            }
            db->set_replicate(pa.args[++i]);
            return 0;
        case fnv1a("--replicate-key"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--replicate-key requires the absolute path of a file holding a key's secret\n";
                return 1;
            }
            db->set_replicate_key(pa.args[++i]);
            return 0;
        // Backups into a directory, how often, and how many are kept.
        case fnv1a("--backup-dir"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--backup-dir requires the absolute path of a directory\n";
                return 1;
            }
            db->set_backup_dir(pa.args[++i]);
            return 0;
        case fnv1a("--backup-every"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 1, 365ull * 24 * 3600, "--backup-every requires how often, as 6h or 1d\n", secs))
                return 1;
            db->set_backup_every(static_cast<uint32_t>(secs));
            return 0;
        }
        case fnv1a("--backup-keep"):
        {
            uint32_t n = 0;
            const auto r = std::from_chars(next.data(), next.data() + next.size(), n);
            if (next.empty() || r.ec != std::errc() || r.ptr != next.data() + next.size() || n < 1 || n > 10000)
            {
                flag_out() << "--backup-keep requires how many backups are kept, from 1\n";
                return 1;
            }
            ++i;
            db->set_backup_keep(n);
            return 0;
        }
        default:
            return -1;
    }
}

int parse_tunnel_flags(tunnel_instance* tn, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    const auto text = [&](const char* flag, const char* what, auto set) {
        if (next.empty() || next.starts_with("--"))
        {
            flag_out() << flag << " requires " << what << "\n";
            return 1;
        }
        set(next);
        ++i;
        return 0;
    };
    if (const int taken = take_idp_pair(
            pa, i, [&](std::string_view v) { tn->set_idp(v); }, [&](std::string_view v) { tn->set_idp_audience(v); });
        taken >= 0)
        return taken;
    switch (pa.hashes[i])
    {
        // An edge that agents dial out to, or an agent that dials one.
        case fnv1a("--mode"):
            if (next != "edge" && next != "agent")
            {
                flag_out() << "--mode requires edge or agent\n";
                return 1;
            }
            tn->set_mode(next == "edge" ? tunnel_instance::mode::edge : tunnel_instance::mode::agent);
            ++i;
            return 0;
        case fnv1a("--to"):
            if (!next.starts_with("https://") && !next.starts_with("http://"))
            {
                flag_out() << "--to requires the edge's address, such as https://t.example.com\n";
                return 1;
            }
            tn->set_to(next);
            ++i;
            return 0;
        case fnv1a("--join"):
            return text("--join", "the invitation `socketley tunnel <edge> invite` printed",
                        [&](std::string_view v) { tn->set_join(v); });
        case fnv1a("--offer"):
            return text("--offer", "<service>=<host>:<port>, a comma between each",
                        [&](std::string_view v) { tn->set_offers(v); });
        case fnv1a("--forward"):
            return text("--forward", "<host>:<port>, a comma between each, where signed-in people may be carried",
                        [&](std::string_view v) { tn->set_forward(v); });
        default:
            return -1;
    }
}

int parse_mesh_flags(mesh_instance* ms, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    if (const int taken = take_idp_pair(
            pa, i, [&](std::string_view v) { ms->set_idp(v); }, [&](std::string_view v) { ms->set_idp_audience(v); });
        taken >= 0)
        return taken;
    const auto text = [&](const char* flag, const char* what, auto set) {
        if (next.empty() || next.starts_with("--"))
        {
            flag_out() << flag << " requires " << what << "\n";
            return 1;
        }
        set(next);
        ++i;
        return 0;
    };
    switch (pa.hashes[i])
    {
        // The coordination nodes join, or a node: a Linux machine in the network.
        case fnv1a("--mode"):
            if (next != "control" && next != "node" && next != "relay")
            {
                flag_out() << "--mode requires control, node or relay\n";
                return 1;
            }
            ms->set_mode(next == "control" ? mesh_instance::mode::control
                         : next == "relay" ? mesh_instance::mode::relay
                                           : mesh_instance::mode::node);
            ++i;
            return 0;
        case fnv1a("--to"):
            if (!next.starts_with("https://") && !next.starts_with("http://"))
            {
                flag_out() << "--to requires the coordination's address, such as https://mesh.example.com\n";
                return 1;
            }
            ms->set_to(next);
            ++i;
            return 0;
        case fnv1a("--join"):
            return text("--join", "the token `socketley mesh join` asked for or a key `socketley <mesh> key create` printed",
                        [&](std::string_view v) { ms->set_join(v); });
        case fnv1a("--prefixes"):
        {
            // One range of 100.64.0.0/10 and one unique local IPv6 range, each with no bit set past its length.
            std::vector<socketley::ip_block> blocks;
            std::string bad;
            if (next.empty() || !socketley::ip_block::parse_list(next, blocks, bad))
            {
                flag_out() << "--prefixes requires ranges such as 100.71.0.0/16,fd7a:115c:a1e0:ab12::/64\n";
                return 1;
            }
            ms->set_prefixes(next);
            ++i;
            return 0;
        }
        case fnv1a("--key-expiry"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 0, 100ull * 365 * 86400,
                               "--key-expiry requires how long a node's key holds, as 90d, or 0 for ever\n", secs))
                return 1;
            ms->set_key_expiry(secs);
            return 0;
        }
        case fnv1a("--device-approval"):
            ms->set_device_approval(true);
            return 0;
        case fnv1a("--hostname"):
            return text("--hostname", "the node's name in the network", [&](std::string_view v) { ms->set_hostname(v); });
        case fnv1a("--interface"):
            return text("--interface", "the name of the node's WireGuard interface",
                        [&](std::string_view v) { ms->set_interface(v); });
        case fnv1a("--no-dns"):
            ms->set_no_dns(true);
            return 0;
        case fnv1a("--notify-targets"):
            return take_notify_targets(pa, i, [&](std::string_view v) { ms->set_notify_targets(v); });
        case fnv1a("--advertise-routes"):
            return text("--advertise-routes", "the prefixes behind this node, such as 192.168.10.0/24",
                        [&](std::string_view v) { ms->set_advertise_routes(v); });
        case fnv1a("--accept-routes"):
            ms->set_accept_routes(true);
            return 0;
        case fnv1a("--no-snat"):
            ms->set_no_snat(true);
            return 0;
        case fnv1a("--udp-relay"):
            return text("--udp-relay", "the UDP ports sessions are given on, as 41700-41899",
                        [&](std::string_view v) { ms->set_udp_relay(v); });
        case fnv1a("--region"):
            return text("--region", "where the relay stands, such as fra", [&](std::string_view v) { ms->set_region(v); });
        case fnv1a("--kernel-wireguard"):
            ms->set_kernel_wireguard(true);
            return 0;
        case fnv1a("--flow-logs"):
            ms->set_flow_logs(true);
            return 0;
        case fnv1a("--exit-node-lan"):
            ms->set_exit_node_lan(true);
            return 0;
        case fnv1a("--dns"):
            return text("--dns", "the name of a dns runtime of this daemon, whose resolver the members are told (none for no one)",
                        [&](std::string_view v) { ms->set_dns(v == "none" ? std::string_view{} : v); });
        case fnv1a("--anycast"):
            return text("--anycast", "the runtimes of this daemon whose address the node offers while their --health is up",
                        [&](std::string_view v) { ms->set_anycast(v); });
        case fnv1a("--advertise-exit-node"):
            ms->set_advertise_exit_node(true);
            return 0;
        case fnv1a("--exit-node"):
            return text("--exit-node", "the name of the node everything is sent through, or none",
                        [&](std::string_view v) { ms->set_exit_node(v == "none" ? std::string_view{} : v); });
        case fnv1a("--stun"):
        {
            uint32_t port = 0;
            const auto [end, ec] = std::from_chars(next.data(), next.data() + next.size(), port);
            if (next.empty() || ec != std::errc{} || end != next.data() + next.size() || port > 65535)
            {
                flag_out() << "--stun requires the UDP port STUN is answered on, such as 3478, or 0 for none\n";
                return 1;
            }
            ms->set_stun(static_cast<int32_t>(port));
            ++i;
            return 0;
        }
        case fnv1a("--mtu"):
        {
            uint32_t mtu = 0;
            const auto [end, ec] = std::from_chars(next.data(), next.data() + next.size(), mtu);
            if (next.empty() || ec != std::errc{} || end != next.data() + next.size() || mtu < 1280 || mtu > 65535)
            {
                flag_out() << "--mtu requires a size from 1280 to 65535\n";
                return 1;
            }
            ms->set_mtu(mtu);
            ++i;
            return 0;
        }
        case fnv1a("--tags"):
            return text("--tags", "tag:<name>, a comma between each", [&](std::string_view v) { ms->set_tags(v); });
        case fnv1a("--hub"):
            return text("--hub", "the host:port static members reach this node at",
                        [&](std::string_view v) { ms->set_hub(v); });
        // Where the nodes' stubs send names that are not the network's: the resolver's own value format.
        case fnv1a("--forward"):
        {
            std::vector<socketley::dns::forward_rule> rules;
            std::string why;
            if (next.empty() || !socketley::dns::parse_forward(next, 53, rules, why))
            {
                flag_out() << (why.empty() ? std::string("--forward requires [zone=]host[:port], comma-separated") : why) << "\n";
                return 1;
            }
            ms->set_forward(pa.args[++i]);
            return 0;
        }
        // Who may reach which device, a Tailscale policy file read again when it changes.
        case fnv1a("--acl"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--acl requires the absolute path of a policy file (HuJSON, Tailscale's format)\n";
                return 1;
            }
            ms->set_acl(pa.args[++i]);
            return 0;
        default:
            return -1;
    }
}

int parse_mcp_flags(mcp_instance* mc, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    if (const int taken = take_idp_pair(
            pa, i, [&](std::string_view v) { mc->set_idp(v); }, [&](std::string_view v) { mc->set_idp_audience(v); });
        taken >= 0)
        return taken;
    switch (pa.hashes[i])
    {
        // The keys that may ask, `name secret [admin]` a line.
        case fnv1a("--keys"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--keys requires the absolute path of a file with one key a line: name secret [admin]\n";
                return 1;
            }
            mc->set_keys_path(pa.args[++i]);
            return 0;
        case fnv1a("--anonymous"):
            mc->set_anonymous(true);
            return 0;
        case fnv1a("--origins"):
            if (!origins_ok(next))
            {
                flag_out() << origins_usage;
                return 1;
            }
            mc->set_origins(pa.args[++i]);
            return 0;
        // The daemon's runtimes as tools: listing and reading them for every key, starting and stopping them for an
        // admin's.
        case fnv1a("--tools"):
            if (next != "none" && next != "daemon")
            {
                flag_out() << "--tools is none or daemon\n";
                return 1;
            }
            mc->set_tools(pa.args[++i]);
            return 0;
        case fnv1a("--instructions"):
            if (next.empty())
            {
                flag_out() << "--instructions requires the text a client is told the server is for\n";
                return 1;
            }
            mc->set_instructions(pa.args[++i]);
            return 0;
        default:
            return -1;
    }
}

int parse_search_flags(search_instance* se, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    // An idp's tokens as tenant tokens, read by the helper db and stream read them with.
    if (const int taken = take_idp_pair(
            pa, i, [&](std::string_view v) { se->set_idp(v); }, [&](std::string_view v) { se->set_idp_audience(v); });
        taken >= 0)
        return taken;
    switch (pa.hashes[i])
    {
        // The APIs the port answers in, each request's told apart by its path (plan 7.5).
        case fnv1a("--apis"):
        {
            bool ok = !next.empty();
            for (size_t at = 0; ok && at <= next.size();)
            {
                const size_t comma = std::min(next.find(',', at), next.size());
                const std::string_view w = next.substr(at, comma - at);
                ok = w == "meilisearch" || w == "elasticsearch" || w == "typesense";
                at = comma + 1;
            }
            if (!ok)
            {
                flag_out() << "--apis requires a list of meilisearch, elasticsearch and typesense\n";
                return 1;
            }
            se->set_apis(pa.args[++i]);
            return 0;
        }
        // The documents opened from disk kept in memory, as db's --cache is what it last read.
        case fnv1a("--cache"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(next, bytes) || bytes < (1u << 20) || bytes > (1ull << 40))
            {
                flag_out() << "--cache requires a size from 1M to 1T, such as 256M\n";
                return 1;
            }
            ++i;
            se->set_cache_bytes(bytes);
            return 0;
        }
        case fnv1a("--max-bytes"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(next, bytes) || bytes < (1u << 20))
            {
                flag_out() << "--max-bytes requires a size of 1M or more, such as 10G\n";
                return 1;
            }
            ++i;
            se->set_max_bytes(bytes);
            return 0;
        }
        case fnv1a("--notify-targets"):
            return take_notify_targets(pa, i, [&](std::string_view v) { se->set_notify_targets(v); });
        case fnv1a("--schema"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--schema requires the absolute path of a file with one index a line: name access field...\n";
                return 1;
            }
            se->set_schema_path(pa.args[++i]);
            return 0;
        // The keys that may ask, `name secret [admin]` a line, an admin key Meilisearch's master key.
        case fnv1a("--keys"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--keys requires the absolute path of a file with one key a line: name secret [admin]\n";
                return 1;
            }
            se->set_keys_path(pa.args[++i]);
            return 0;
        case fnv1a("--anonymous"):
            se->set_anonymous(true);
            return 0;
        case fnv1a("--origins"):
            if (!origins_ok(next))
            {
                flag_out() << origins_usage;
                return 1;
            }
            se->set_origins(pa.args[++i]);
            return 0;
        // Where the indexes are kept, as stream keeps its logs under --dir.
        case fnv1a("--dir"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--dir requires the absolute path of the directory the indexes are kept in\n";
                return 1;
            }
            se->set_dir(pa.args[++i]);
            return 0;
        case fnv1a("--fsync"):
            if (socketley::persist::sync_mode m; !socketley::persist::parse_sync_mode(next, m))
            {
                flag_out() << "--fsync requires always, interval or never\n";
                return 1;
            }
            se->set_fsync(pa.args[++i]);
            return 0;
        case fnv1a("--max-packet"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(next, bytes) || bytes < 1024 || bytes > (1ull << 30))
            {
                flag_out() << "--max-packet requires a size from 1K to 1G, such as 100M\n";
                return 1;
            }
            ++i;
            se->set_max_packet(bytes);
            return 0;
        }
        case fnv1a("--query-timeout"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 1, 120, "--query-timeout requires how long a query may run, from 1s to 2m, as 5s\n",
                               secs))
                return 1;
            se->set_query_timeout_ms(static_cast<uint32_t>(secs * 1000));
            return 0;
        }
        // Indexes named by a day go whole once that day is older than this (plan 6.2, instead of ILM).
        case fnv1a("--keep"):
        {
            if (next == "forever")
            {
                ++i;
                se->set_keep_s(0);
                return 0;
            }
            uint64_t secs = 0;
            if (!take_duration(pa, i, 3600, 100ull * 365 * 86400,
                               "--keep requires how long an index named by a day is kept, at least 1h, as 14d, or forever\n",
                               secs))
                return 1;
            se->set_keep_s(static_cast<int64_t>(secs));
            return 0;
        }
        // The search runtime this one copies, and the file holding the key it asks with, as a db's.
        case fnv1a("--replicate"):
            if (i + 1 >= pa.count || (!next.empty() && !next.starts_with("http://") && !next.starts_with("https://")))
            {
                flag_out() << "--replicate requires the http or https address of the search runtime to copy\n";
                return 1;
            }
            se->set_replicate(pa.args[++i]);
            return 0;
        case fnv1a("--replicate-key"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--replicate-key requires the absolute path of a file holding a key's secret\n";
                return 1;
            }
            se->set_replicate_key(pa.args[++i]);
            return 0;
        // The bucket the indexes' files are kept in, a metrics runtime's names and form.
        case fnv1a("--archive"):
        {
            socketley::http_target t;
            std::string why;
            if (next.empty() || !socketley::parse_http_url(next, t, why) || t.path.size() < 2)
            {
                flag_out() << "--archive requires the S3 bucket the indexes' files are copied to, as http[s]://host/bucket[/prefix]"
                          << (why.empty() ? "" : ": " + why) << "\n";
                return 1;
            }
            se->set_archive(next);
            ++i;
            return 0;
        }
        case fnv1a("--archive-credentials"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--archive-credentials requires the absolute path of a file of the bucket's access_key and secret_key\n";
                return 1;
            }
            se->set_archive_credentials(pa.args[++i]);
            return 0;
        // The nodes of a cluster this runtime is one of, a storage cluster's file.
        case fnv1a("--nodes"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--nodes requires the absolute path of a file naming this node, every node and their key\n";
                return 1;
            }
            se->set_nodes_file(pa.args[++i]);
            return 0;
        // Every segment file read back and checked once in this long, as a storage's --scrub.
        case fnv1a("--scrub"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 1, uint64_t{10} * 365 * 86400, "--scrub requires a duration such as 7d or 30d\n", secs))
                return 1;
            se->set_scrub_s(static_cast<int64_t>(secs));
            return 0;
        }
        default:
            return -1;
    }
}

int parse_stream_flags(stream_instance* sm, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    if (const int taken = take_idp_pair(
            pa, i, [&](std::string_view v) { sm->set_idp(v); }, [&](std::string_view v) { sm->set_idp_audience(v); });
        taken >= 0)
        return taken;
    switch (pa.hashes[i])
    {
        // HTTP behind the entrance, as mail's --web: the REST Proxy, /~sse/ and /~in/.
        case fnv1a("--web"):
        {
            uint64_t p = 0;
            const auto r = std::from_chars(next.data(), next.data() + next.size(), p);
            if (next.empty() || r.ec != std::errc() || r.ptr != next.data() + next.size() || p < 1 || p > 65535)
            {
                flag_out() << "--web requires a port from 1 to 65535, such as 8082\n";
                return 1;
            }
            ++i;
            sm->set_web_port(static_cast<uint16_t>(p));
            return 0;
        }
        case fnv1a("--origins"):
            if (!origins_ok(next))
            {
                flag_out() << origins_usage;
                return 1;
            }
            sm->set_origins(pa.args[++i]);
            return 0;
        // Any client that reaches the port produces and consumes, as mqtt's and storage's --anonymous let it.
        case fnv1a("--anonymous"):
            sm->set_anonymous(true);
            return 0;
        // Accounts with a password, the lines mqtt and mail read, whose SCRAM fields SASL signs in with.
        case fnv1a("--users"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--users requires the absolute path of a file socketley mqtt-passwd writes\n";
                return 1;
            }
            sm->set_users(pa.args[++i]);
            return 0;
        // Who may do what, in Kafka's operations and resources, read again when it changes.
        case fnv1a("--acl"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--acl requires the absolute path of a file of allow and deny rules\n";
                return 1;
            }
            sm->set_acl(pa.args[++i]);
            return 0;
        // Keys a client signs in with by PLAIN, `name secret [admin]` a line, as mcp's --keys.
        case fnv1a("--keys"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--keys requires the absolute path of a file with one key a line: name secret [admin]\n";
                return 1;
            }
            sm->set_keys(pa.args[++i]);
            return 0;
        // Where a topic's records go besides their consumers, the rule grammar mqtt's --routes has.
        case fnv1a("--routes"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--routes requires the absolute path of a file of topic rules, `filter -> target` a line\n";
                return 1;
            }
            sm->set_routes(pa.args[++i]);
            return 0;
        // Where the logs are kept, as storage keeps its buckets under --dir.
        case fnv1a("--dir"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--dir requires the absolute path of the directory the logs are kept in\n";
                return 1;
            }
            sm->set_dir(pa.args[++i]);
            return 0;
        // retention.ms of every topic that sets none; forever keeps everything.
        case fnv1a("--keep"):
        {
            if (next == "forever")
            {
                ++i;
                sm->set_keep_ms(-1);
                return 0;
            }
            uint64_t secs = 0;
            if (!take_duration(pa, i, 60, 1000ull * 365 * 86400,
                               "--keep requires how long records are kept, at least 1m, as 30d or 1y, or forever\n", secs))
                return 1;
            sm->set_keep_ms(static_cast<int64_t>(secs) * 1000);
            return 0;
        }
        case fnv1a("--fsync"):
            if (socketley::persist::sync_mode m; !socketley::persist::parse_sync_mode(next, m))
            {
                flag_out() << "--fsync requires always, interval or never\n";
                return 1;
            }
            sm->set_fsync(pa.args[++i]);
            return 0;
        case fnv1a("--fsync-interval"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 1, 3600, "--fsync-interval requires a duration from 1s to 1h\n", secs))
                return 1;
            sm->set_fsync_interval_secs(static_cast<uint32_t>(secs));
            return 0;
        }
        // Kafka's group.initial.rebalance.delay.ms: how long a new group waits for more members.
        case fnv1a("--group-delay"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 0, 300, "--group-delay requires a duration from 0s to 5m\n", secs))
                return 1;
            sm->set_group_delay_secs(static_cast<uint32_t>(secs));
            return 0;
        }
        // Partitions of a topic made without saying how many, Kafka's num.partitions.
        case fnv1a("--partitions"):
        {
            uint64_t n = 0;
            const auto r = std::from_chars(next.data(), next.data() + next.size(), n);
            if (next.empty() || r.ec != std::errc() || r.ptr != next.data() + next.size() || n < 1 || n > 10000)
            {
                flag_out() << "--partitions requires a count from 1 to 10000\n";
                return 1;
            }
            ++i;
            sm->set_partitions(static_cast<uint32_t>(n));
            return 0;
        }
        // The cluster this stream is a node of: self, node, voters and key lines, as storage's --nodes has them.
        case fnv1a("--nodes"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--nodes requires the absolute path of a file of the cluster's nodes\n";
                return 1;
            }
            sm->set_nodes(pa.args[++i]);
            return 0;
        // A pass over every sealed segment, its CRCs checked, in this long.
        case fnv1a("--scrub"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 3600, 1000ull * 365 * 86400,
                               "--scrub requires how long a pass over every sealed segment takes, at least 1h, as 7d\n", secs))
                return 1;
            sm->set_scrub_ms(static_cast<int64_t>(secs) * 1000);
            return 0;
        }
        // KIP-714: the metrics runtime clients' own metrics go to.
        case fnv1a("--client-metrics"):
            if (next.empty() || !socketley::valid_runtime_name(next))
            {
                flag_out() << "--client-metrics requires the name of a metrics runtime (with --receive)\n";
                return 1;
            }
            sm->set_client_metrics(pa.args[++i]);
            return 0;
        // NATS and JetStream on this port.
        case fnv1a("--nats"):
        {
            uint32_t port = 0;
            const auto [p, ec] = std::from_chars(next.data(), next.data() + next.size(), port);
            if (next.empty() || ec != std::errc() || p != next.data() + next.size() || port == 0 || port > 65535)
            {
                flag_out() << "--nats requires a port such as 4222\n";
                return 1;
            }
            ++i;
            sm->set_nats_port(static_cast<uint16_t>(port));
            return 0;
        }
        // AMQP 0-9-1 on this port.
        case fnv1a("--amqp"):
        {
            uint32_t port = 0;
            const auto [p, ec] = std::from_chars(next.data(), next.data() + next.size(), port);
            if (next.empty() || ec != std::errc() || p != next.data() + next.size() || port == 0 || port > 65535)
            {
                flag_out() << "--amqp requires a port such as 5672\n";
                return 1;
            }
            ++i;
            sm->set_amqp_port(static_cast<uint16_t>(port));
            return 0;
        }
        // Mirrors: the sources (<name>=<host:port>, comma-separated) and the file of their credentials.
        case fnv1a("--replicate"):
        {
            std::vector<socketley::stream::mirror_source> sources;
            if (std::string why; next.empty() || !socketley::stream::parse_mirror_sources(next, {}, sources, why))
            {
                flag_out() << "--replicate requires sources such as branch=branch.example.com:9092[,other=…]\n";
                return 1;
            }
            sm->set_replicate(pa.args[++i]);
            return 0;
        }
        case fnv1a("--replicate-key"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--replicate-key requires the absolute path of a file of `<source> mechanism= user= "
                             "password= [tls=true] [ca=]` lines\n";
                return 1;
            }
            sm->set_replicate_key(pa.args[++i]);
            return 0;
        // Tiered storage: the bucket (the one --storage grammar), its credentials, the disk for pieces read back.
        case fnv1a("--storage"):
        {
            socketley::storage::storage_target t;
            if (std::string why; next.empty() || !socketley::storage::parse_storage_target(next, t, why, true, false))
            {
                flag_out() << "--storage requires a runtime and a bucket (files/stream), or a URL and one "
                             "(https://storage.example/stream)\n";
                return 1;
            }
            sm->set_tier_storage(pa.args[++i]);
            return 0;
        }
        case fnv1a("--credentials"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--credentials requires the absolute path of a file holding access_key and secret_key\n";
                return 1;
            }
            sm->set_tier_credentials(pa.args[++i]);
            return 0;
        case fnv1a("--cache"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(pa.args[++i], bytes) || bytes < (64u << 20))
            {
                flag_out() << "--cache requires a size of at least 64M such as 1G\n";
                return 1;
            }
            sm->set_tier_cache(bytes);
            return 0;
        }
        // Kafka's ssl.principal.mapping.rules: RULE:pattern/replacement/[L|U] and DEFAULT, comma-separated.
        case fnv1a("--principal-rules"):
            if (next.empty())
            {
                flag_out() << "--principal-rules requires rules such as RULE:^CN=([^,]+),.*$/$1/L,DEFAULT\n";
                return 1;
            }
            sm->set_principal_rules(pa.args[++i]);
            return 0;
        // Who is told of the stream's own events, `name url` a line, as storage's and mail's --notify-targets.
        case fnv1a("--notify-targets"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--notify-targets requires the absolute path of a file of `name url` lines\n";
                return 1;
            }
            sm->set_notify_targets(pa.args[++i]);
            return 0;
        // The dns runtime whose entrance's certificate --tls presents when no --cert is given, as mail's --dns.
        case fnv1a("--dns"):
            if (next.empty() || next.find(' ') != std::string_view::npos || next.find('/') != std::string_view::npos)
            {
                flag_out() << "--dns requires the name of a dns runtime of this daemon\n";
                return 1;
            }
            sm->set_dns(pa.args[++i]);
            return 0;
        // The replication factor of a topic made without saying, Kafka's default.replication.factor.
        case fnv1a("--replicas"):
        {
            uint64_t n = 0;
            const auto r = std::from_chars(next.data(), next.data() + next.size(), n);
            if (next.empty() || r.ec != std::errc() || r.ptr != next.data() + next.size() || n < 1 || n > 16)
            {
                flag_out() << "--replicas requires a count from 1 to 16\n";
                return 1;
            }
            ++i;
            sm->set_replicas(static_cast<uint32_t>(n));
            return 0;
        }
        // Topics declared in a file, made and changed to match at start and whenever the file changes.
        case fnv1a("--topics"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--topics requires the absolute path of a file of declared topics, `topic <name> [setting=value …]` a line\n";
                return 1;
            }
            sm->set_topics(pa.args[++i]);
            return 0;
        // One broker per shard on ports after -p, the default said aloud; --no-cluster makes them one, as the cache's.
        case fnv1a("--cluster"):
            sm->set_no_cluster(false);
            return 0;
        case fnv1a("--no-cluster"):
            sm->set_no_cluster(true);
            return 0;
        // A topic is made the first time a client names it, Kafka's auto.create.topics.enable.
        case fnv1a("--auto-create"):
            sm->set_auto_create(true);
            return 0;
        case fnv1a("--max-packet"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(next, bytes) || bytes < 1024 || bytes > (1ull << 30))
            {
                flag_out() << "--max-packet requires a size from 1K to 1G, such as 100M\n";
                return 1;
            }
            ++i;
            sm->set_max_packet(static_cast<uint32_t>(bytes));
            return 0;
        }
        case fnv1a("--max-bytes"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(pa.args[++i], bytes))
            {
                flag_out() << "--max-bytes requires a size such as 2G\n";
                return 1;
            }
            sm->set_max_bytes(bytes);
            return 0;
        }
        default:
            return -1;
    }
}

int parse_web_flags(web_instance* wb, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    switch (pa.hashes[i])
    {
        case fnv1a("--challenge"):
        {
            std::string spec;
            if (take_challenge(pa, i, spec) != 0)
                return 1;
            wb->set_challenge(spec);
            return 0;
        }
        // The directory whose files are the site, as a FastCGI proxy's --root is its scripts'.
        case fnv1a("--root"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--root requires an absolute directory\n";
                return 1;
            }
            wb->set_root(pa.args[++i]);
            return 0;
        // The file a directory's address is answered with.
        case fnv1a("--index"):
            if (!field_rule::index_name(next))
            {
                flag_out() << "--index requires a file name, as index.html\n";
                return 1;
            }
            wb->set_index(pa.args[++i]);
            return 0;
        // The page an address nothing answers is given, as a single-page app routes its own.
        case fnv1a("--fallback"):
            if (!field_rule::fallback_page(next))
            {
                flag_out() << "--fallback requires a page under --root, as index.html\n";
                return 1;
            }
            wb->set_fallback(pa.args[++i]);
            return 0;
        // A .lua file under --root is run rather than sent, which a site of files did not ask for, so it is a switch.
        case fnv1a("--lua-pages"):
            wb->set_lua_pages(true);
            return 0;
        // The application server a .php file is run by, as a FastCGI proxy's backend names it.
        case fnv1a("--backend"):
            if (!next.starts_with("fastcgi://"))
            {
                flag_out() << "--backend on a web runtime requires a FastCGI server: fastcgi://unix:/path or "
                             "fastcgi://a.b.c.d:port\n";
                return 1;
            }
            wb->set_backend(pa.args[++i]);
            return 0;
        case fnv1a("--fastcgi-root"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--fastcgi-root requires an absolute directory\n";
                return 1;
            }
            wb->set_fastcgi_root(pa.args[++i]);
            return 0;
        default:
            return -1;
    }
}

int parse_metrics_flags(metrics_instance* mt, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    const auto path = [&](const char* flag, const char* what, auto set) {
        if (next.empty() || next.front() != '/')
        {
            flag_out() << flag << " requires the absolute path of " << what << "\n";
            return 1;
        }
        set(next);
        ++i;
        return 0;
    };
    // A Prometheus duration, as 10s, 30d or 1y, whole seconds from `min` to `max`.
    const auto duration = [&](const char* usage, int64_t min, int64_t max, auto set) {
        int64_t ms = 0;
        // A bare number is seconds, as show and an export write these settings.
        uint64_t secs = 0;
        const auto r = std::from_chars(next.data(), next.data() + next.size(), secs);
        const bool bare = !next.empty() && r.ec == std::errc() && r.ptr == next.data() + next.size() &&
                          secs <= static_cast<uint64_t>(max);
        if (bare)
            ms = static_cast<int64_t>(secs) * 1000;
        if (next.empty() || (!bare && !socketley::metrics::parse_duration(next, ms)) || ms % 1000 != 0 ||
            ms / 1000 < min || ms / 1000 > max)
        {
            flag_out() << usage;
            return 1;
        }
        set(ms / 1000);
        ++i;
        return 0;
    };
    if (const int taken = take_idp_pair(
            pa, i, [&](std::string_view v) { mt->set_idp(v); }, [&](std::string_view v) { mt->set_idp_audience(v); });
        taken >= 0)
        return taken;
    switch (pa.hashes[i])
    {
        // The service keys, `name secret` a line, as a db's.
        case fnv1a("--keys"):
            return path("--keys", "a file with one key a line: name secret",
                        [&](std::string_view v) { mt->set_keys_path(v); });
        case fnv1a("--local"):
            mt->set_local(true);
            return 0;
        case fnv1a("--no-local"):
            mt->set_local(false);
            return 0;
        case fnv1a("--scrape"):
        {
            if (const int rc = path("--scrape", "a file with one target a line: name url [every=10s] [label=value ...]",
                                    [&](std::string_view v) { mt->set_scrape_path(v); });
                rc != 0)
                return rc;
            // The file is read now too, so a broken line or an open credentials file refuses the create, not the start.
            std::string text, why;
            std::vector<socketley::metrics::target_config> cfgs;
            std::vector<socketley::metrics::log_source_config> logs;
            if (!socketley::read_file(std::string(next), text, {.missing_ok = false, .max_bytes = 1u << 20}, &why) ||
                !socketley::metrics::parse_targets(text, 10000, cfgs, why, nullptr, &logs))
            {
                flag_out() << "--scrape " << next << ": " << why << "\n";
                return 1;
            }
            return 0;
        }
        case fnv1a("--every"):
            return duration("--every requires how often a sample is taken, from 1s to 1h, as 10s\n", 1, 3600,
                            [&](int64_t s) { mt->set_every(static_cast<uint32_t>(s)); });
        case fnv1a("--keep"):
            return duration("--keep requires how long raw samples are kept, at least 1h, as 30d\n", 3600,
                            100ll * 365 * 86400, [&](int64_t s) { mt->set_keep(static_cast<uint64_t>(s)); });
        case fnv1a("--downsample"):
        {
            std::vector<std::pair<int64_t, int64_t>> tiers;
            std::string why;
            if (next.empty() || !socketley::metrics::parse_downsample(next, tiers, why))
            {
                flag_out() << "--downsample requires the tiers as step:keep, a comma between each, such as 5m:1y,1h:5y, "
                             "or none" << (why.empty() ? "" : ": " + why) << "\n";
                return 1;
            }
            mt->set_downsample(next);
            ++i;
            return 0;
        }
        case fnv1a("--max-series"):
        {
            uint32_t n = 0;
            const auto r = std::from_chars(next.data(), next.data() + next.size(), n);
            if (next.empty() || r.ec != std::errc() || r.ptr != next.data() + next.size() || n < 1)
            {
                flag_out() << "--max-series requires how many series the store takes, from 1\n";
                return 1;
            }
            mt->set_max_series(n);
            ++i;
            return 0;
        }
        case fnv1a("--query-timeout"):
            return duration("--query-timeout requires how long a query may run, from 1s to 2m, as 5s\n", 1, 120,
                            [&](int64_t s) { mt->set_query_timeout(static_cast<uint32_t>(s)); });
        case fnv1a("--durable"):
            mt->set_durable(true);
            return 0;
        case fnv1a("--logs"):
            mt->set_logs(true);
            return 0;
        case fnv1a("--no-logs"):
            mt->set_logs(false);
            return 0;
        case fnv1a("--logs-keep"):
            return duration("--logs-keep requires how long log lines are kept, at least 1h, as 14d\n", 3600,
                            100ll * 365 * 86400, [&](int64_t s) { mt->set_logs_keep(static_cast<uint64_t>(s)); });
        case fnv1a("--rules"):
            return path("--rules", "a file of recording and alerting rules",
                        [&](std::string_view v) { mt->set_rules_path(v); });
        case fnv1a("--notify"):
        {
            if (uint8_t m = 0; next.empty() || !socketley::metrics::parse_notify(next, m))
            {
                flag_out() << "--notify requires where alerts go of the daemon's own: webhook, mail and events, a comma "
                             "between, or none\n";
                return 1;
            }
            mt->set_notify(next);
            ++i;
            return 0;
        }
        case fnv1a("--receive"):
            mt->set_receive(true);
            return 0;
        // StatsD and DogStatsD on this UDP port, as statsd_exporter and Telegraf take them.
        case fnv1a("--statsd"):
        {
            uint32_t port = 0;
            if (next.empty() || !socketley::parse_whole(next, port) || port == 0 || port > 65535)
            {
                flag_out() << "--statsd requires a port from 1 to 65535, such as 8125\n";
                return 1;
            }
            ++i;
            mt->set_statsd(static_cast<uint16_t>(port));
            return 0;
        }
        case fnv1a("--archive"):
        {
            socketley::http_target t;
            std::string why;
            if (next.empty() || !socketley::parse_http_url(next, t, why) || t.path.size() < 2)
            {
                flag_out() << "--archive requires the S3 bucket blocks are copied to, as http[s]://host/bucket[/prefix]"
                          << (why.empty() ? "" : ": " + why) << "\n";
                return 1;
            }
            mt->set_archive(next);
            ++i;
            return 0;
        }
        case fnv1a("--archive-credentials"):
            return path("--archive-credentials", "a file of the bucket's access_key and secret_key, as sync reads",
                        [&](std::string_view v) { mt->set_archive_credentials(v); });
        default:
            return -1;
    }
}

int parse_mail_flags(mail_instance* ml, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    const auto port = [&](const char* usage, void (mail_instance::*set)(uint16_t)) {
        uint64_t p = 0;
        const auto r = std::from_chars(next.data(), next.data() + next.size(), p);
        if (next.empty() || r.ec != std::errc() || r.ptr != next.data() + next.size() || p < 1 || p > 65535)
        {
            flag_out() << usage;
            return 1;
        }
        ++i;
        (ml->*set)(static_cast<uint16_t>(p));
        return 0;
    };
    const auto file = [&](const char* usage, void (mail_instance::*set)(std::string_view)) {
        if (next.empty() || next.front() != '/')
        {
            flag_out() << usage;
            return 1;
        }
        (ml->*set)(pa.args[++i]);
        return 0;
    };
    const auto runtime = [&](const char* usage, void (mail_instance::*set)(std::string_view), bool slash_ok) {
        if (next.empty() || next.find(' ') != std::string_view::npos ||
            (!slash_ok && next.find('/') != std::string_view::npos))
        {
            flag_out() << usage;
            return 1;
        }
        (ml->*set)(pa.args[++i]);
        return 0;
    };
    if (const int taken = take_idp_pair(
            pa, i, [&](std::string_view v) { ml->set_idp(v); }, [&](std::string_view v) { ml->set_idp_audience(v); });
        taken >= 0)
        return taken;
    if (const int taken = take_search_pair(
            pa, i, [&](bool on) { ml->set_search_builtin(on); }, [&](std::string_view v) { ml->set_search_runtime(v); });
        taken >= 0)
        return taken;
    switch (pa.hashes[i])
    {
        // Mail from users who sign in, with STARTTLS (587) and over TLS from the first byte (465).
        case fnv1a("--submission"):
            return port("--submission requires a port from 1 to 65535, such as 587\n", &mail_instance::set_submission_port);
        case fnv1a("--submissions"):
            return port("--submissions requires a port from 1 to 65535, such as 465\n",
                        &mail_instance::set_submissions_port);
        case fnv1a("--imap"):
            return port("--imap requires a port from 1 to 65535, such as 143\n", &mail_instance::set_imap_port);
        case fnv1a("--imaps"):
            return port("--imaps requires a port from 1 to 65535, such as 993\n", &mail_instance::set_imaps_port);
        case fnv1a("--sieve"):
            return port("--sieve requires a port from 1 to 65535, such as 4190\n", &mail_instance::set_sieve_port);
        case fnv1a("--dnsbl"):
            if (next.empty() || next.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-,") != std::string_view::npos ||
                next.front() == '.' || next.find("..") != std::string_view::npos)
            {
                flag_out() << "--dnsbl requires a blocklist's zone, or a comma list of them, such as zen.spamhaus.org\n";
                return 1;
            }
            ml->set_dnsbl(pa.args[++i]);
            return 0;
        case fnv1a("--pop3"):
            return port("--pop3 requires a port from 1 to 65535, such as 110\n", &mail_instance::set_pop3_port);
        case fnv1a("--pop3s"):
            return port("--pop3s requires a port from 1 to 65535, such as 995\n", &mail_instance::set_pop3s_port);
        case fnv1a("--jmap"):
            return port("--jmap requires a port from 1 to 65535, such as 8443\n", &mail_instance::set_jmap_port);
        case fnv1a("--web"):
            return port("--web requires a port from 1 to 65535, such as 9480\n", &mail_instance::set_web_port);
        case fnv1a("--lmtp"):
            return port("--lmtp requires a port from 1 to 65535, such as 24\n", &mail_instance::set_lmtp_port);
        case fnv1a("--mta-sts-port"):
            return port("--mta-sts-port requires a port from 1 to 65535, such as 443\n", &mail_instance::set_mta_sts_port);
        case fnv1a("--greylist"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 0, 86400, "--greylist requires a duration up to 1d, such as 5m, or 0 for none\n", secs))
                return 1;
            ml->set_greylist(static_cast<uint32_t>(secs));
            return 0;
        }
        case fnv1a("--rspamd"):
            if (!(next.starts_with("http://") || next.starts_with("https://")) || next.find(' ') != std::string_view::npos)
            {
                flag_out() << "--rspamd requires an http:// or https:// URL, such as http://127.0.0.1:11333\n";
                return 1;
            }
            ml->set_rspamd(pa.args[++i]);
            return 0;
        case fnv1a("--recipient-delimiter"):
            if (next.empty() || (next != "none" && (next.size() > 4 || next.find_first_of(" @\"") != std::string_view::npos)))
            {
                flag_out() << "--recipient-delimiter requires the characters that divide a user from a tag, such as +, or none\n";
                return 1;
            }
            ml->set_recipient_delimiter(next == "none" ? std::string_view{} : next);
            ++i;
            return 0;
        case fnv1a("--reports"):
            ml->set_reports(true);
            return 0;
        case fnv1a("--refuse-attachments"):
            if (next.empty() || next.find_first_of(" ;\"/") != std::string_view::npos)
            {
                flag_out() << "--refuse-attachments requires the extensions refused, such as exe,js,vbs, default, or none\n";
                return 1;
            }
            ml->set_refused_attachments(pa.args[++i]);
            return 0;
        case fnv1a("--clamav"):
            if (next.empty() || (next.front() != '/' && next.rfind(':') == std::string_view::npos))
            {
                flag_out() << "--clamav requires clamd's host:port, such as 127.0.0.1:3310, or its socket's path\n";
                return 1;
            }
            ml->set_clamav(pa.args[++i]);
            return 0;
        case fnv1a("--dmarc-policy"):
            if (next != "none" && next != "quarantine" && next != "reject")
            {
                flag_out() << "--dmarc-policy requires none, quarantine or reject\n";
                return 1;
            }
            ml->set_dmarc_policy(pa.args[++i]);
            return 0;
        case fnv1a("--bimi"):
        {
            // https://<logo>.svg, and after a comma the https URL of its mark certificate where it has one.
            const std::string_view logo = next.substr(0, next.find(','));
            const std::string_view vmc = next.find(',') == std::string_view::npos ? std::string_view{} : next.substr(next.find(',') + 1);
            if (!logo.starts_with("https://") || !logo.ends_with(".svg") || (!vmc.empty() && !vmc.starts_with("https://")) ||
                next.find_first_of(" ;\"") != std::string_view::npos)
            {
                flag_out() << "--bimi requires the https URL of an SVG logo, and a comma and its certificate's where it has "
                             "one, such as https://example.com/logo.svg\n";
                return 1;
            }
            ml->set_bimi(pa.args[++i]);
            return 0;
        }
        case fnv1a("--dmarc-rua"):
            if (next.empty() || next.find('@') == std::string_view::npos || next.find_first_of(" ,;\"") != std::string_view::npos)
            {
                flag_out() << "--dmarc-rua requires the address reports are mailed to, such as dmarc@example.com\n";
                return 1;
            }
            ml->set_dmarc_rua(pa.args[++i]);
            return 0;
        case fnv1a("--tls-rpt"):
            if (next.empty() || next.find('@') == std::string_view::npos || next.find_first_of(" ,;\"") != std::string_view::npos)
            {
                flag_out() << "--tls-rpt requires the address reports are mailed to, such as tlsrpt@example.com\n";
                return 1;
            }
            ml->set_tls_rpt(pa.args[++i]);
            return 0;
        case fnv1a("--mta-sts"):
            if (next != "enforce" && next != "testing")
            {
                flag_out() << "--mta-sts requires enforce or testing\n";
                return 1;
            }
            ml->set_mta_sts(pa.args[++i]);
            return 0;
        case fnv1a("--default-quota"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(next, bytes))
            {
                flag_out() << "--default-quota requires a size, such as 1G, or 0 for no bound\n";
                return 1;
            }
            ++i;
            ml->set_default_quota(bytes);
            return 0;
        }
        case fnv1a("--quota-warn"):
        {
            uint64_t n = 0;
            const auto r = std::from_chars(next.data(), next.data() + next.size(), n);
            if (next.empty() || r.ec != std::errc() || r.ptr != next.data() + next.size() || n > 100)
            {
                flag_out() << "--quota-warn requires a percent from 0 to 100, such as 90\n";
                return 1;
            }
            ++i;
            ml->set_quota_warn(static_cast<uint32_t>(n));
            return 0;
        }
        case fnv1a("--arc-trust"):
            if (next.empty() || next.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789.-,") != std::string_view::npos ||
                next.front() == '.' || next.find("..") != std::string_view::npos)
            {
                flag_out() << "--arc-trust requires a forwarder's domain, or a comma list of them, such as lists.example.org\n";
                return 1;
            }
            ml->set_arc_trust(pa.args[++i]);
            return 0;
        case fnv1a("--dkim-next"):
            if (next.empty() || next.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") != std::string_view::npos)
            {
                flag_out() << "--dkim-next requires a name of lower-case letters, digits and hyphens\n";
                return 1;
            }
            ml->set_dkim_next(pa.args[++i]);
            return 0;
        // The dns runtime whose zones are the mail domains.
        case fnv1a("--dns"):
            return runtime("--dns requires the name of a dns runtime of this daemon\n", &mail_instance::set_dns, false);
        case fnv1a("--mail-domain"):
        case fnv1a("--hostname"):
        {
            // Each a DNS name, as it goes into MX and HELO; one past ASCII is kept as its A-labels.
            const bool host = pa.hashes[i] == fnv1a("--hostname");
            std::string names, why;
            bool good = !next.empty();
            for (std::string_view rest = next; good && !rest.empty();)
            {
                const size_t comma = rest.find(',');
                const std::string one = socketley::idna::to_ascii(rest.substr(0, comma));
                rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
                good = !one.empty() && (!host || comma == std::string_view::npos) &&
                       dns_feed::valid_name(one, why);
                names += (names.empty() ? "" : ",") + one;
            }
            if (!good)
            {
                flag_out() << (host ? "--hostname requires the name the runtime greets with, such as mail.example.com"
                                   : "--mail-domain requires a domain, or a comma list of them, such as example.com")
                          << (why.empty() ? "" : ": " + why) << "\n";
                return 1;
            }
            ++i;
            if (host)
                ml->set_hostname(names);
            else
                ml->set_mail_domains(names);
            return 0;
        }
        case fnv1a("--spool-shared"):
            ml->set_spool_shared(true);
            return 0;
        case fnv1a("--no-reply"):
            ml->set_no_reply(true);
            return 0;
        // The storage runtime and bucket the mailboxes are kept in.
        case fnv1a("--storage"):
        {
            socketley::storage::storage_target t;
            if (std::string why; next.empty() || !socketley::storage::parse_storage_target(next, t, why, false, true))
            {
                flag_out() << "--storage requires a storage runtime of this daemon, as name or name/bucket\n";
                return 1;
            }
            ml->set_storage(pa.args[++i]);
            return 0;
        }
        case fnv1a("--users"):
            return file("--users requires the absolute path of a file socketley mqtt-passwd writes\n",
                        &mail_instance::set_users);
        case fnv1a("--aliases"):
            return file("--aliases requires the absolute path of a file of `address target` lines\n",
                        &mail_instance::set_aliases);
        case fnv1a("--notify-targets"):
            return take_notify_targets(pa, i, [&](std::string_view v) { ml->set_notify_targets(v); });
        case fnv1a("--relay"):
            if (!next.starts_with("smtp://") && !next.starts_with("smtps://"))
            {
                flag_out() << "--relay requires smtp://[user:password@]host[:port] or smtps://...\n";
                return 1;
            }
            ml->set_relay(pa.args[++i]);
            return 0;
        case fnv1a("--max-size"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(next, bytes) || bytes < 1024 || bytes > (1ull << 30))
            {
                flag_out() << "--max-size requires a size from 1K to 1G, such as 25M\n";
                return 1;
            }
            ++i;
            ml->set_max_size(bytes);
            return 0;
        }
        case fnv1a("--max-recipients"):
        {
            uint64_t n = 0;
            const auto r = std::from_chars(next.data(), next.data() + next.size(), n);
            if (next.empty() || r.ec != std::errc() || r.ptr != next.data() + next.size() || n < 1 || n > 100000)
            {
                flag_out() << "--max-recipients requires how many, from 1\n";
                return 1;
            }
            ++i;
            ml->set_max_recipients(static_cast<uint32_t>(n));
            return 0;
        }
        case fnv1a("--autoexpunge"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 3600, 3650ull * 86400,
                               "--autoexpunge requires how long Junk and Trash keep a message, from 1h to 3650d, such as 30d\n",
                               secs))
                return 1;
            ml->set_autoexpunge(static_cast<uint32_t>(secs));
            return 0;
        }
        case fnv1a("--queue-lifetime"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 60, 30 * 86400, "--queue-lifetime requires a duration from 1m to 30d, such as 5d\n",
                               secs))
                return 1;
            ml->set_queue_lifetime(static_cast<uint32_t>(secs));
            return 0;
        }
        case fnv1a("--dkim-selector"):
            if (!field_rule::dkim_selector(next))
            {
                flag_out() << "--dkim-selector requires a name of lower-case letters, digits and hyphens\n";
                return 1;
            }
            ml->set_dkim_selector(pa.args[++i]);
            return 0;
        default:
            return -1;
    }
}

int parse_mqtt_flags(mqtt_instance* mq, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    // A whole number from `lo` to `hi`, said wrong as `usage`.
    const auto count = [&](uint64_t lo, uint64_t hi, const char* usage, uint64_t& out) {
        const auto r = std::from_chars(next.data(), next.data() + next.size(), out);
        if (next.empty() || r.ec != std::errc() || r.ptr != next.data() + next.size() || out < lo || out > hi)
        {
            flag_out() << usage;
            return false;
        }
        ++i;
        return true;
    };
    const auto file = [&](const char* usage, void (mqtt_instance::*set)(std::string_view)) {
        if (next.empty() || next.front() != '/')
        {
            flag_out() << usage;
            return 1;
        }
        (mq->*set)(pa.args[++i]);
        return 0;
    };
    if (const int taken = take_idp_pair(
            pa, i, [&](std::string_view v) { mq->set_idp(v); }, [&](std::string_view v) { mq->set_idp_audience(v); });
        taken >= 0)
        return taken;
    switch (pa.hashes[i])
    {
        // Accounts with a password, `user:hash` a line.
        case fnv1a("--users"):
            return file("--users requires the absolute path of a file socketley mqtt-passwd writes\n",
                        &mqtt_instance::set_users);
        // Who may publish and subscribe to what.
        case fnv1a("--acl"):
            return file("--acl requires the absolute path of a file of user, topic and pattern lines\n",
                        &mqtt_instance::set_acl);
        // Where messages go besides their subscribers.
        case fnv1a("--routes"):
            return file("--routes requires the absolute path of a file of topic rules, `filter -> target` a line\n",
                        &mqtt_instance::set_routes);
        case fnv1a("--anonymous"):
            mq->set_anonymous(true);
            return 0;
        // Who a client's address is in a mesh node's network, taken as its user.
        case fnv1a("--auth"):
            if (next.empty() || next.starts_with("--"))
            {
                flag_out() << "--auth requires mesh:<node>[/<selector>]\n";
                return 1;
            }
            mq->set_auth(pa.args[++i]);
            return 0;
        // A second port, for browsers, speaking MQTT inside WebSocket.
        case fnv1a("--ws"):
        {
            uint64_t port = 0;
            if (!count(1, 65535, "--ws requires a port from 1 to 65535\n", port))
                return 1;
            mq->set_ws_port(static_cast<uint16_t>(port));
            return 0;
        }
        // The web origins besides its own whose pages may open a WebSocket here.
        case fnv1a("--origins"):
            if (!origins_ok(next))
            {
                flag_out() << origins_usage;
                return 1;
            }
            mq->set_origins(pa.args[++i]);
            return 0;
        // The snapshot file: alone, the one under the state directory; with a value that begins with a slash,
        // that file. Any other word after it is the next argument, as the value of a bare switch would be; `on`,
        // the word this was once asked for with, is refused rather than taken for one.
        case fnv1a("--persistent"):
            if (next == "on")
            {
                flag_out() << "--persistent takes no on: write --persistent without a value for the file under the "
                             "state directory, or --persistent /path for a file of its own\n";
                return 1;
            }
            if (!next.empty() && next.front() == '/')
                mq->set_persistent(pa.args[++i]);
            else
                mq->set_persistent(mqtt_default_snapshot(mq->get_name()));
            return 0;
        case fnv1a("--persistent-interval"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 1, 3600, "--persistent-interval requires how often, from 1s to 1h\n", secs))
                return 1;
            mq->set_persist_interval(static_cast<uint32_t>(secs));
            return 0;
        }
        case fnv1a("--max-packet"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(next, bytes) || bytes < 64 || bytes > 268435455)
            {
                flag_out() << "--max-packet requires a size from 64 bytes to 256M, such as 1M\n";
                return 1;
            }
            ++i;
            mq->set_max_packet(static_cast<uint32_t>(bytes));
            return 0;
        }
        case fnv1a("--session-expiry"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 0, 0xFFFFFFFEull, "--session-expiry requires a duration such as 1d, or 0\n",
                               secs))
                return 1;
            mq->set_session_expiry(static_cast<uint32_t>(secs));
            return 0;
        }
        case fnv1a("--session-queue"):
        {
            uint64_t n = 0;
            if (!count(1, 10000000, "--session-queue requires how many messages, from 1\n", n))
                return 1;
            mq->set_session_queue(static_cast<uint32_t>(n));
            return 0;
        }
        case fnv1a("--retained-max"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(next, bytes))
            {
                flag_out() << "--retained-max requires a size such as 64M\n";
                return 1;
            }
            ++i;
            mq->set_retained_max(bytes);
            return 0;
        }
        case fnv1a("--queue-max"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(next, bytes) || bytes == 0)
            {
                flag_out() << "--queue-max requires a size such as 64M\n";
                return 1;
            }
            ++i;
            mq->set_queue_max(bytes);
            return 0;
        }
        case fnv1a("--max-sessions"):
        {
            uint64_t n = 0;
            if (!count(1, 100000000, "--max-sessions requires how many, from 1\n", n))
                return 1;
            mq->set_max_sessions(static_cast<uint32_t>(n));
            return 0;
        }
        case fnv1a("--keepalive-max"):
        {
            uint64_t n = 0;
            if (!count(1, 65535, "--keepalive-max requires seconds from 1 to 65535\n", n))
                return 1;
            mq->set_keepalive_max(static_cast<uint16_t>(n));
            return 0;
        }
        default:
            return -1;
    }
}

int parse_storage_flags(storage_instance* stg, const parsed_args& pa, size_t& i,
                        std::string_view /*name*/)
{
    // The idp runtime whose sign-in the web interface takes; it takes sessions alone, no access tokens.
    if (const int taken = take_idp_pair(pa, i, [&](std::string_view v) { stg->set_idp(v); }, nullptr); taken >= 0)
        return taken;
    if (const int taken = take_search_pair(
            pa, i, [&](bool on) { stg->set_search_builtin(on); }, [&](std::string_view v) { stg->set_search_runtime(v); });
        taken >= 0)
        return taken;
    switch (pa.hashes[i])
    {
        // Where the buckets live.  Made absolute by the CLI against the
        // caller's directory, because the worker resolves it against its own.
        case fnv1a("--dir"):
        {
            if (i + 1 >= pa.count)
            {
                flag_out() << "--dir requires a directory path\n";
                return 1;
            }
            const std::string_view dir = pa.args[++i];
            if (dir.empty() || dir.find('\0') != std::string_view::npos)
            {
                flag_out() << "--dir requires a directory path\n";
                return 1;
            }
            stg->set_dir(dir);
            return 0;
        }
        // Off by default: an endpoint that answers anybody has to be asked to.
        case fnv1a("--anonymous"):
            stg->set_anonymous(true);
            return 0;
        // Off by default, as S3 has ACLs: a bucket given no ownership controls takes them.
        case fnv1a("--acls"):
            stg->set_acls(true);
            return 0;
        // The one pair every request is signed with.
        case fnv1a("--access-key"):
        case fnv1a("--secret-key"):
        {
            const bool access = pa.hashes[i] == fnv1a("--access-key");
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << (access ? "--access-key" : "--secret-key") << " requires a value\n";
                return 1;
            }
            const std::string_view v = pa.args[++i];
            if (access)
                stg->set_access_key(v);
            else
                stg->set_secret_key(v);
            return 0;
        }
        // Several pairs, one access:secret per line, re-read when the file changes.
        case fnv1a("--credentials"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << "--credentials requires a file path\n";
                return 1;
            }
            stg->set_credentials_file(pa.args[++i]);
            return 0;
        }
        // The master key of SSE-S3, a file only its owner may read, so the key itself is never on a command line.
        case fnv1a("--sse-key-file"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << "--sse-key-file requires a file path\n";
                return 1;
            }
            stg->set_sse_key_file(pa.args[++i]);
            return 0;
        }
        // The endpoint's own names, under which a Host of `<bucket>.<domain>` is virtual-hosted style.
        case fnv1a("--domain"):
        {
            std::vector<std::string> domains;
            std::string why;
            // Without a value, the runtime's own name, as on every other runtime.
            const bool own = i + 1 >= pa.count || pa.args[i + 1].starts_with('-');
            const std::string_view v = own ? stg->get_name() : pa.args[i + 1];
            if (!socketley::storage::parse_domains(v, domains, why))
            {
                flag_out() << (own ? "--domain: the runtime's name is no domain name; give one: " : "") << why << "\n";
                return 1;
            }
            if (!own)
                ++i;
            stg->set_domain(v);
            return 0;
        }
        // When an answered write reaches the disk: before its answer, within --fsync-interval after it, or at a stop.
        case fnv1a("--fsync"):
        {
            socketley::persist::sync_mode m;
            if (i + 1 >= pa.count || !socketley::persist::parse_sync_mode(pa.args[i + 1], m))
            {
                flag_out() << "--fsync requires always, interval or never\n";
                return 1;
            }
            stg->set_fsync(pa.args[++i]);
            return 0;
        }
        // Which sync runtimes pull the users' git repositories: none, one for the storage, or one per user.
        case fnv1a("--sync"):
        {
            socketley::storage::sync_runners r;
            if (i + 1 >= pa.count || !socketley::storage::parse_sync_runners(pa.args[i + 1], r))
            {
                flag_out() << "--sync requires never, active or per-user\n";
                return 1;
            }
            stg->set_sync(pa.args[++i]);
            return 0;
        }
        case fnv1a("--fsync-interval"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 1, 3600, "--fsync-interval requires a duration from 1s to 1h\n", secs))
                return 1;
            stg->set_fsync_interval_secs(static_cast<uint32_t>(secs));
            return 0;
        }
        // The domains under which a Host of `<bucket>.<domain>` is that bucket's website rather than the S3 API.
        case fnv1a("--website-domain"):
        {
            std::vector<std::string> domains;
            std::string why;
            if (i + 1 >= pa.count || !socketley::storage::parse_domains(pa.args[i + 1], domains, why))
            {
                flag_out() << (why.empty() ? "--website-domain requires a domain name, or several separated by commas"
                                          : "--website-domain: " + why)
                          << "\n";
                return 1;
            }
            stg->set_website_domain(pa.args[++i]);
            return 0;
        }
        // The webhooks event notifications go to, a file of `name url` lines read at every start.
        case fnv1a("--notify-targets"):
            return take_notify_targets(pa, i, [&](std::string_view v) { stg->set_notify_targets(v); });
        // The network drives' shares, a file of [name] sections read at every start and again whenever it changes.
        case fnv1a("--shares"):
        {
            if (i + 1 >= pa.count || !field_rule::share_file(pa.args[i + 1]))
            {
                flag_out() << "--shares requires the absolute path of a share file, such as /etc/socketley/shares\n";
                return 1;
            }
            stg->set_shares(pa.args[++i]);
            return 0;
        }
        // The clamd every object written is streamed to, as mail's --clamav.
        case fnv1a("--clamav"):
        {
            if (i + 1 >= pa.count || !field_rule::clamd(pa.args[i + 1]))
            {
                flag_out() << "--clamav requires clamd's host:port, such as 127.0.0.1:3310, or its socket's path\n";
                return 1;
            }
            stg->set_clamav(pa.args[++i]);
            return 0;
        }
        // The endpoints buckets replicate to, a file of `name url region access_key secret` lines read at every start.
        case fnv1a("--replication-targets"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << "--replication-targets requires a file path\n";
                return 1;
            }
            stg->set_replication_targets(pa.args[++i]);
            return 0;
        }
        // SMB 2 and 3 for network drives: a port, or an IPv4 address or a bracketed IPv6 one and a port, `quic` for SMB
        // on the runtime's QUIC endpoint, and `seal` for every session sealed (storage/smb/smb_flag.h).
        case fnv1a("--smb"):
        {
            if (i + 1 >= pa.count || !field_rule::smb_port(pa.args[i + 1]))
            {
                flag_out() << "--smb requires a port from 1 to 65535, an address:port, mesh:<node>:port or quic, such as 445, "
                              "192.168.1.10:445, [fd00::10]:445, mesh:home:445 or 445,quic, and takes ,seal to seal every "
                              "session\n";
                return 1;
            }
            stg->set_smb(pa.args[++i]);
            return 0;
        }
        // NFSv4.1 for network drives: a port, or an address and a port, as --smb's (storage/nfs/nfs_listener.h).
        case fnv1a("--nfs"):
        {
            if (i + 1 >= pa.count || !field_rule::drive_port(pa.args[i + 1]))
            {
                flag_out() << "--nfs requires a port from 1 to 65535 or an address:port, such as 2049, "
                              "192.168.1.10:2049 or [fd00::10]:2049\n";
                return 1;
            }
            stg->set_nfs(pa.args[++i]);
            return 0;
        }
        // SFTP and SCP for network drives: a port, or an address and a port, as --nfs's (storage/sftp/).
        case fnv1a("--sftp"):
        {
            if (i + 1 >= pa.count || !field_rule::drive_port(pa.args[i + 1]))
            {
                flag_out() << "--sftp requires a port from 1 to 65535 or an address:port, such as 2222, "
                              "192.168.1.10:22 or [fd00::10]:22\n";
                return 1;
            }
            stg->set_sftp(pa.args[++i]);
            return 0;
        }
        // FTP for network drives (storage/ftp/ftp_listener.h): --ftp takes AUTH TLS with --tls, --ftps speaks TLS from
        // the first byte; each a port, or an address and a port, as --nfs's.
        case fnv1a("--ftp"):
        case fnv1a("--ftps"):
        {
            const bool implicit = pa.hashes[i] == fnv1a("--ftps");
            if (i + 1 >= pa.count || !field_rule::drive_port(pa.args[i + 1]))
            {
                flag_out() << (implicit ? "--ftps" : "--ftp") << " requires a port from 1 to 65535 or an address:port, such as "
                           << (implicit ? "990, 192.168.1.10:990 or [fd00::10]:990\n" : "21, 192.168.1.10:21 or [fd00::10]:21\n");
                return 1;
            }
            if (implicit)
                stg->set_ftps(pa.args[++i]);
            else
                stg->set_ftp(pa.args[++i]);
            return 0;
        }
        // The tiers a lifecycle moves versions to, a file of `name url region access_key secret` lines read at every start.
        case fnv1a("--tiers"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << "--tiers requires a file path\n";
                return 1;
            }
            stg->set_tiers_file(pa.args[++i]);
            return 0;
        }
        // The OIDC provider and LDAP directory STS takes identities from, a file of lines read at every start.
        case fnv1a("--federation"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << "--federation requires a file path\n";
                return 1;
            }
            stg->set_federation_file(pa.args[++i]);
            return 0;
        }
        // The proxies that terminate TLS before the runtime, whose connections count as secure ones.
        case fnv1a("--tls-offloaded"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << "--tls-offloaded requires addresses such as 10.0.0.5 or 10.0.0.0/24\n";
                return 1;
            }
            stg->set_tls_offloaded(pa.args[++i]);
            return 0;
        }
        // The nodes that each keep every bucket, a file of `self`, `node` and `key` lines read at every start.
        case fnv1a("--nodes"):
        {
            if (i + 1 >= pa.count || pa.args[i + 1].empty())
            {
                flag_out() << "--nodes requires a file path\n";
                return 1;
            }
            stg->set_nodes_file(pa.args[++i]);
            return 0;
        }
        // Open multipart uploads are aborted after this long, and never when it is absent.
        case fnv1a("--mpu-expire"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 1, uint64_t{10} * 365 * 86400, "--mpu-expire requires a duration such as 24h or 7d\n", secs))
                return 1;
            stg->set_mpu_expire_secs(static_cast<uint32_t>(secs));
            return 0;
        }
        // Every object read back and checked once in this long, at a pace that spreads the reads over it.
        case fnv1a("--scrub"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 1, uint64_t{10} * 365 * 86400, "--scrub requires a duration such as 7d or 30d\n", secs))
                return 1;
            stg->set_scrub_secs(static_cast<uint32_t>(secs));
            return 0;
        }
        // Versions left unwritten this long are compressed where they lie.
        case fnv1a("--compress"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 1, uint64_t{10} * 365 * 86400, "--compress requires a duration such as 1h or 7d\n", secs))
                return 1;
            stg->set_compress_secs(static_cast<uint32_t>(secs));
            return 0;
        }
        case fnv1a("--max-bytes"):
        {
            size_t bytes;
            if (!take_size(pa, i, "--max-bytes", bytes))
                return 1;
            stg->set_max_bytes(bytes);
            return 0;
        }
        default:
            return -1;
    }
}

// A TLS flag a running runtime would store and not handshake with, refused with the way to have it taken.
static int refuse_running_trust(std::string_view flag)
{
    flag_out() << "cannot change " << flag << " while running: its handshakes use what it started with; edit it with "
                 "--restart\n";
    return 1;
}

// A duration that may be below a second: "<n>ms", or any of parse_duration_seconds' forms, at most a day.
static bool parse_millis(std::string_view v, uint32_t& out)
{
    if (v.size() > 2 && v.ends_with("ms"))
    {
        uint32_t n = 0;
        if (!socketley::parse_whole(v.substr(0, v.size() - 2), n) || n > 86400000u)
            return false;
        out = n;
        return true;
    }
    uint64_t secs = 0;
    if (v.empty() || parse_duration_seconds(v, 86400, secs) != duration_parse::ok)
        return false;
    out = static_cast<uint32_t>(secs * 1000);
    return true;
}

int parse_shield_flags(shield_instance* sh, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    switch (pa.hashes[i])
    {
        // The interfaces its XDP program drops on, comma-separated.
        case fnv1a("--interface"):
        {
            const auto names = socketley::net::lists::split(next);
            if (next.empty() || next.starts_with("--") || names.empty() ||
                std::any_of(names.begin(), names.end(), [](const std::string& n) {
                    return n.size() > 15 || n == "." || n == ".." ||
                           std::any_of(n.begin(), n.end(), [](char c) { return c == '/' || c == ':' || c <= ' '; });
                }))
            {
                flag_out() << "--interface requires interface names, comma-separated, such as eth0 or eth0,eth1\n";
                return 1;
            }
            sh->set_interfaces(pa.args[++i]);
            return 0;
        }
        case fnv1a("--nodes"):
            if (next.empty() || next.front() != '/')
            {
                flag_out() << "--nodes requires the absolute path of a nodes file: self, node and key lines\n";
                return 1;
            }
            sh->set_nodes(pa.args[++i]);
            return 0;
        // Files and https:// addresses, comma-separated: networks it bans, and networks it never bans.
        case fnv1a("--blocklist"):
        case fnv1a("--allowlist"):
        {
            const bool allow = pa.hashes[i] == fnv1a("--allowlist");
            const auto sources = socketley::net::lists::split(next);
            const bool ok = !next.empty() && !next.starts_with("--") && !sources.empty() &&
                            std::all_of(sources.begin(), sources.end(), [](const std::string& s) {
                                return socketley::net::lists::fetched(s) || (!s.empty() && s.front() == '/');
                            });
            if (!ok || (!allow && sources.size() > 64))
            {
                flag_out() << pa.args[i] << " requires absolute paths and https:// addresses, comma-separated"
                           << (allow ? "" : ", at most 64") << "\n";
                return 1;
            }
            if (allow)
                sh->set_allowlist(pa.args[++i]);
            else
                sh->set_blocklist(pa.args[++i]);
            return 0;
        }
        default:
            return -1;
    }
}

int parse_sql_flags(sql_instance* sq, const parsed_args& pa, size_t& i, std::string_view /*name*/)
{
    const std::string_view next = i + 1 < pa.count ? pa.args[i + 1] : std::string_view{};
    if (const int taken = take_idp_pair(
            pa, i, [&](std::string_view v) { sq->set_idp(v); }, [&](std::string_view v) { sq->set_idp_audience(v); });
        taken >= 0)
        return taken;
    // A file flag's value, which must be absolute because the worker reads it from another directory.
    auto path = [&](const char* usage, auto set) {
        if (next.empty() || next.front() != '/')
        {
            flag_out() << usage;
            return 1;
        }
        set(pa.args[++i]);
        return 0;
    };
    switch (pa.hashes[i])
    {
        case fnv1a("--protocol"):
        {
            sql_instance::protocol p{};
            if (!sql_instance::protocol_of(next, p))
            {
                flag_out() << "--protocol on a sql runtime requires postgres or mysql\n";
                return 1;
            }
            ++i;
            sq->set_protocol(p);
            return 0;
        }
        case fnv1a("--users"):
            return path("--users requires the absolute path of a file socketley sql passwd writes\n",
                        [&](std::string_view v) { sq->set_users_path(v); });
        case fnv1a("--rules"):
            return path("--rules requires the absolute path of a file with one rule a line: selection actions\n",
                        [&](std::string_view v) { sq->set_rules_path(v); });
        case fnv1a("--query-timeout"):
        {
            uint64_t secs = 0;
            if (!take_duration(pa, i, 0, 86400,
                               "--query-timeout requires how long a statement may run, up to 24h, as 30s; 0 for no bound\n",
                               secs))
                return 1;
            sq->set_query_timeout(static_cast<uint32_t>(secs));
            return 0;
        }
        case fnv1a("--slow"):
        {
            uint32_t ms = 0;
            if (!parse_millis(next, ms))
            {
                flag_out() << "--slow requires how long a statement takes before it is logged, as 250ms or 1s; 0 for none\n";
                return 1;
            }
            ++i;
            sq->set_slow_ms(ms);
            return 0;
        }
        // Statements as audit records to --notify-targets: every one, or those --rules or on_query refused.
        case fnv1a("--audit"):
            if (next != "all" && next != "refused")
            {
                flag_out() << "--audit requires which statements go to --notify-targets: all or refused\n";
                return 1;
            }
            sq->set_audit(pa.args[++i] == "all" ? sql_instance::audit::all : sql_instance::audit::refused);
            return 0;
        case fnv1a("--notify-targets"):
            return take_notify_targets(pa, i, [&](std::string_view v) { sq->set_notify_targets(v); });
        case fnv1a("--dir"):
            return path("--dir requires the absolute path of the directory the database's files are kept in\n",
                        [&](std::string_view v) { sq->set_dir(v); });
        case fnv1a("--fsync"):
            if (socketley::persist::sync_mode m; !socketley::persist::parse_sync_mode(next, m))
            {
                flag_out() << "--fsync requires always, interval or never\n";
                return 1;
            }
            sq->set_fsync(pa.args[++i]);
            return 0;
        case fnv1a("--cache"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(pa.args[++i], bytes) || bytes < (1u << 20))
            {
                flag_out() << "--cache requires a size of at least 1M, such as 256M\n";
                return 1;
            }
            sq->set_cache_bytes(bytes);
            return 0;
        }
        case fnv1a("--max-tx-bytes"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(pa.args[++i], bytes) || bytes < (1u << 20))
            {
                flag_out() << "--max-tx-bytes requires a size of at least 1M, such as 1G\n";
                return 1;
            }
            sq->set_max_tx_bytes(bytes);
            return 0;
        }
        // Postgres' max_prepared_transactions, which a server takes at its start.
        case fnv1a("--max-prepared-transactions"):
        {
            uint32_t n = 0;
            if (next.empty() || !socketley::parse_whole(next, n) || n > 262143)
            {
                flag_out() << "--max-prepared-transactions requires a count from 0 to 262143\n";
                return 1;
            }
            ++i;
            sq->set_max_prepared(n);
            return 0;
        }
        // The disk the database may take, as stream's and search's --max-bytes bound theirs.
        case fnv1a("--max-bytes"):
        {
            size_t bytes = 0;
            if (next.empty() || !parse_size_suffix(next, bytes) || bytes < (1u << 20))
            {
                flag_out() << "--max-bytes requires a size of 1M or more, such as 10G\n";
                return 1;
            }
            ++i;
            sq->set_max_bytes(bytes);
            return 0;
        }
        case fnv1a("--anonymous"):
            sq->set_anonymous(true);
            return 0;
        // The bucket each database's log and base backups go to, a metrics runtime's names and form.
        case fnv1a("--archive"):
        {
            socketley::http_target t;
            std::string why;
            if (next.empty() || !socketley::parse_http_url(next, t, why) || t.path.size() < 2)
            {
                flag_out() << "--archive requires the S3 bucket the databases' logs and base backups are copied to, as "
                              "http[s]://host/bucket[/prefix]"
                           << (why.empty() ? "" : ": " + why) << "\n";
                return 1;
            }
            sq->set_archive(next);
            ++i;
            return 0;
        }
        case fnv1a("--archive-credentials"):
            return path("--archive-credentials requires the absolute path of a file of the bucket's access_key and secret_key\n",
                        [&](std::string_view v) { sq->set_archive_credentials(v); });
        // The cluster this runtime is a node of, a stream's file form: each database a Raft group over the nodes.
        case fnv1a("--nodes"):
            return path("--nodes requires the absolute path of a file of the cluster's nodes\n",
                        [&](std::string_view v) { sq->set_nodes(v); });
        // /_changes on HTTP behind the entrance, as stream's and mail's --web.
        case fnv1a("--web"):
        {
            uint64_t p = 0;
            const auto r = std::from_chars(next.data(), next.data() + next.size(), p);
            if (next.empty() || r.ec != std::errc() || r.ptr != next.data() + next.size() || p < 1 || p > 65535)
            {
                flag_out() << "--web requires a port from 1 to 65535, such as 5480\n";
                return 1;
            }
            ++i;
            sq->set_web_port(static_cast<uint16_t>(p));
            return 0;
        }
        // The keys a reader of /_changes shows, db's format.
        case fnv1a("--keys"):
            return path("--keys requires the absolute path of a file with one key a line: name secret\n",
                        [&](std::string_view v) { sq->set_keys_path(v); });
    }
    return -1;
}

int parse_create_flag(runtime_instance* instance, runtime_type type, const parsed_args& pa, size_t& i, bool& autostart,
                      std::string& lua_script, runtime_manager* manager, std::string_view name)
{
    if (const int common = parse_common_flags(instance, pa, i, autostart, lua_script); common != -1)
        return common;
    switch (type)
    {
        case runtime_server:  return parse_server_flags(static_cast<server_instance*>(instance), pa, i, manager, name);
        case runtime_client:  return parse_client_flags(static_cast<client_instance*>(instance), pa, i, name);
        case runtime_proxy:   return parse_proxy_flags(static_cast<proxy_instance*>(instance), pa, i, name);
        case runtime_cache:   return parse_cache_flags(static_cast<cache_instance*>(instance), pa, i, name);
        case runtime_storage: return parse_storage_flags(static_cast<storage_instance*>(instance), pa, i, name);
        case runtime_dns:     return parse_dns_flags(static_cast<dns_instance*>(instance), pa, i, name);
        case runtime_sync:    return parse_sync_flags(static_cast<sync_instance*>(instance), pa, i, name);
        case runtime_idp:     return parse_idp_flags(static_cast<idp_instance*>(instance), pa, i, name);
        case runtime_db:      return parse_db_flags(static_cast<db_instance*>(instance), pa, i, name);
        case runtime_mqtt:    return parse_mqtt_flags(static_cast<mqtt_instance*>(instance), pa, i, name);
        case runtime_mail:    return parse_mail_flags(static_cast<mail_instance*>(instance), pa, i, name);
        case runtime_tunnel:  return parse_tunnel_flags(static_cast<tunnel_instance*>(instance), pa, i, name);
        case runtime_metrics: return parse_metrics_flags(static_cast<metrics_instance*>(instance), pa, i, name);
        case runtime_mcp:     return parse_mcp_flags(static_cast<mcp_instance*>(instance), pa, i, name);
        case runtime_web:     return parse_web_flags(static_cast<web_instance*>(instance), pa, i, name);
        case runtime_stream:  return parse_stream_flags(static_cast<stream_instance*>(instance), pa, i, name);
        case runtime_search:  return parse_search_flags(static_cast<search_instance*>(instance), pa, i, name);
        case runtime_mesh:    return parse_mesh_flags(static_cast<mesh_instance*>(instance), pa, i, name);
        case runtime_sql:     return parse_sql_flags(static_cast<sql_instance*>(instance), pa, i, name);
        case runtime_shield:  return parse_shield_flags(static_cast<shield_instance*>(instance), pa, i, name);
        // A registered type's flags come from its manifest schema.
        default:              return type_manifest::parse_registered_flag(instance, pa, i);
    }
}

bool apply_create_flags(runtime_instance* instance, runtime_manager& manager, std::string_view line)
{
    parsed_args pa;
    pa.parse(line);
    if (pa.overflowed)
    {
        flag_out() << "too many flags on one line\n";
        return false;
    }
    bool autostart = false;
    std::string lua_script;
    const runtime_type type = instance->get_type();
    const std::string name(instance->get_name());
    for (size_t i = 0; i < pa.count; ++i)
    {
        const int result = parse_create_flag(instance, type, pa, i, autostart, lua_script, &manager, name);
        if (result == -1)
            flag_out() << "unknown flag: " << pa.args[i] << "\n";
        if (result != 0)
            return false;
    }
    if (instance->get_shards() > 1)
    {
        flag_out() << "--shards: shards are forked by the daemon, and an embedded runtime is this one process\n";
        return false;
    }
    if (lua_script.empty())
        return true;
    if (type == runtime_web)
    {
        flag_out() << "web: --lua is not run; a .lua file under --root is a page with --lua-pages\n";
        return false;
    }
    // web alone: a stream's script (on_auth, on_topic, ...) and a mesh's (on_mesh_register, ...) run here as they do
    // under the daemon, whose create stopped refusing them when each gained its callbacks.
    if (!instance->load_lua_script(lua_script))
    {
        flag_out() << "could not load Lua script: " << lua_script << "\n";
        return false;
    }
    return true;
}

int parse_common_edit_flags(runtime_instance* instance, const parsed_args& pa,
                            size_t& i, bool is_running)
{
    switch (pa.hashes[i])
    {
        // Taken by the script when it is loaded, so a running runtime has it after a restart and is told so.
        case fnv1a("--lua-ffi"):
            if (is_running)
            {
                flag_out() << "--lua-ffi is given to the script when it starts: socketley restart "
                          << instance->get_name() << " --lua-ffi\n";
                return 1;
            }
            instance->set_lua_ffi(true);
            return 0;

        // Refused rather than ignored, because a running runtime is bound to
        // the socket node it has and moving it would leave the first node for
        // a teardown that never comes.
        case fnv1a("--listen"):
            if (is_running)
            {
                flag_out() << "cannot change the listen socket while running\n";
                return 1;
            }
            return parse_listen_flag(instance, pa, i);

        // Not editable, because io_uring fixes a ring's CPU set at creation
        // and accepting the edit would store a value the next `stats`
        // contradicts.
        case fnv1a("--cpus"):
            flag_out() << "the ring's CPU set is fixed when the ring is created; "
                         "recreate the runtime to change it\n";
            return 1;

        // Bound to what the workers already hold, so a running runtime keeps them until it is stopped.
        case fnv1a("--shards"):
            if (is_running)
            {
                flag_out() << "cannot change the shard count while running\n";
                return 1;
            }
            return parse_shared_flags(instance, pa, i);
        case fnv1a("-p"):
            if (is_running)
            {
                flag_out() << "cannot change port while running\n";
                return 1;
            }
            return parse_shared_flags(instance, pa, i);
        case fnv1a("--bind"):
            if (is_running)
            {
                flag_out() << "cannot change the bind address while running\n";
                return 1;
            }
            return parse_shared_flags(instance, pa, i);
        // The TLS context and what it trusts are built before the first handshake, so a running runtime would show
        // the change and go on handshaking without it.
        case fnv1a("--tls"):
            if (is_running && !instance->get_tls())
                return refuse_running_trust(pa.args[i]);
            return parse_shared_flags(instance, pa, i);
        case fnv1a("--ca"):
            if (is_running && i + 1 < pa.count && pa.args[i + 1] != instance->get_ca_path())
                return refuse_running_trust(pa.args[i]);
            return parse_shared_flags(instance, pa, i);
        // A certificate for a runtime serving in cleartext turns TLS on, as --tls does: the daemon said TLS and the
        // worker went on answering in cleartext.
        case fnv1a("--acme"):
            if (is_running && !instance->get_tls())
                return refuse_running_trust(pa.args[i]);
            return parse_shared_flags(instance, pa, i);
        // Not a setting of the runtime: it says the caller wants the change carried across a stop and a start, and
        // the command has already acted on it by the time the flags are read.
        case fnv1a("--restart"):
            return 0;

        default:
            return parse_shared_flags(instance, pa, i);
    }
}

int parse_server_edit_flags(server_instance* srv, const parsed_args& pa, size_t& i,
                            bool is_running, runtime_manager* mgr)
{
    if (const int removed = refuse_removed_server_flag(pa.hashes[i]); removed >= 0)
        return removed;

    switch (pa.hashes[i])
    {
        case fnv1a("--udp"):
        {
            if (is_running)
            {
                flag_out() << "cannot change protocol while running\n";
                return 1;
            }
            srv->set_udp(true);
            return 0;
        }
        // The way back out of master mode.  `--master-pw ""` cannot express
        // this: the daemon receives one line and splits it on whitespace, so an
        // empty argument does not survive the wire and arrives as the flag with
        // nothing after it.  Without a spelling of its own, a server that once
        // had a password could never be edited to another mode again, because
        // the pair is refused as a set and only one half was removable.
        case fnv1a("--no-master-pw"):
            srv->set_master_pw("");
            return 0;
        case fnv1a("-u"):
        case fnv1a("--upstream"):
        {
            if (is_running)
            {
                flag_out() << "cannot change upstreams while running\n";
                return 1;
            }
            if (i + 1 >= pa.count)
            {
                flag_out() << "-u requires host:port\n";
                return 1;
            }
            // The list is cleared already on edit, so a refusal leaves fewer upstreams and names the one it read.
            return add_upstream_list(srv, pa.args[++i]);
        }
        default:
            return parse_server_shared_flags(srv, pa, i, mgr);
    }
}

int parse_client_edit_flags(client_instance* cli, const parsed_args& pa, size_t& i,
                            bool is_running)
{
    switch (pa.hashes[i])
    {
        case fnv1a("-t"):
        {
            if (is_running)
            {
                flag_out() << "cannot change target while running\n";
                return 1;
            }
            if (i + 1 >= pa.count)
            {
                flag_out() << "-t requires a target address\n";
                return 1;
            }
            // The same judgment as create's -t, for the same reason.
            ++i;
            if (std::string_view v = pa.args[i]; v.starts_with("unix:"))
            {
                if (std::string why =
                        socketley::unix_sock::path_refusal(v.substr(5));
                    !why.empty())
                {
                    flag_out() << "-t: " << why << "\n";
                    return 1;
                }
            }
            else if (std::string why = socketley::dial_addr::refusal(v); !why.empty())
            {
                flag_out() << "-t: " << why << "\n";
                return 1;
            }
            cli->set_target(pa.args[i]);
            return 0;
        }
        case fnv1a("--udp"):
        {
            if (is_running)
            {
                flag_out() << "cannot change protocol while running\n";
                return 1;
            }
            cli->set_udp(true);
            return 0;
        }
        default:
            return parse_client_shared_flags(cli, pa, i);
    }
}

int parse_proxy_edit_flags(proxy_instance* proxy, const parsed_args& pa, size_t& i, bool is_running)
{
    // They are taken up when the proxy starts, so a running one is not told it has them.
    if (pa.hashes[i] == fnv1a("--auth") || pa.hashes[i] == fnv1a("--redirect-https") ||
        pa.hashes[i] == fnv1a("--challenge"))
    {
        if (is_running)
        {
            flag_out() << "cannot change " << pa.args[i] << " while running; stop it first\n";
            return 1;
        }
        return parse_proxy_gate_flag(proxy, pa, i);
    }
    // The listener's client CA and the backend leg's certificate are contexts built at start, as --ca is.
    if (pa.hashes[i] == fnv1a("--client-ca") || pa.hashes[i] == fnv1a("--client-cert") ||
        pa.hashes[i] == fnv1a("--client-key"))
    {
        std::string_view ca, cert, key;
        proxy->get_mesh_tls_paths(ca, cert, key);
        const std::string_view now = pa.hashes[i] == fnv1a("--client-ca")   ? ca
                                   : pa.hashes[i] == fnv1a("--client-cert") ? cert
                                                                            : key;
        if (is_running && i + 1 < pa.count && pa.args[i + 1] != now)
            return refuse_running_trust(pa.args[i]);
    }
    return parse_proxy_shared_flags(proxy, pa, i);
}

namespace field_rule
{

bool health_path(std::string_view v)
{
    return !v.empty() && v.front() == '/' && v.find(' ') == std::string_view::npos;
}

bool index_name(std::string_view v)
{
    return !v.empty() && v.find('/') == std::string_view::npos && !v.starts_with('.');
}

bool fallback_page(std::string_view v)
{
    return !v.empty() && !v.starts_with('.') && v.find("..") == std::string_view::npos && !v.starts_with('-');
}

bool dkim_selector(std::string_view v)
{
    return !v.empty() && v.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") == std::string_view::npos;
}

bool smb_port(std::string_view v)
{
    socketley::storage::smb::smb_flag f;
    return socketley::storage::smb::parse_smb_flag(v, f);
}

bool drive_port(std::string_view v)
{
    socketley::storage::smb::smb_flag f;
    return socketley::storage::smb::parse_nfs_flag(v, f);
}

bool clamd(std::string_view v)
{
    return !v.empty() && (v.front() == '/' || v.rfind(':') != std::string_view::npos);
}

bool share_file(std::string_view v)
{
    return !v.empty() && v.front() == '/';
}

}   // namespace field_rule
