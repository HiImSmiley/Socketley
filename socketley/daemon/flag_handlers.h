#pragma once
#include <cmath>
#include <string>
#include <string_view>
#include <cstdint>
#include <charconv>
#include <limits>

#include <ostream>

#include "../cli/arg_parser.h"
#include "../cli/command_hashing.h"
#include "../shared/runtime/runtime_definitions.h"
#include "../shared/util/size_suffix.h"
#include "../shared/util/number_parse.h"

// Where a create line's refusals go: stdout, unless this thread has asked for them as text.
std::ostream& flag_out();
class flag_out_capture
{
public:
    explicit flag_out_capture(std::ostream& to);
    ~flag_out_capture();
    flag_out_capture(const flag_out_capture&) = delete;
    flag_out_capture& operator=(const flag_out_capture&) = delete;

private:
    std::ostream* m_before;
};

// parse_double is the one number not read by parse_whole, because std::stod
// takes a std::string and from_chars for double is not available everywhere.
// The whole string or nothing, because std::stod reports success for a prefix
// and accepted `5abc` as 5, and the position it reports is what closes the
// gap.
inline bool parse_double(std::string_view sv, double& out)
{
    if (sv.empty()) return false;
    // Simple manual parse for doubles (from_chars for double is not always available)
    try {
        std::string s(sv);
        size_t consumed = 0;
        const double v = std::stod(s, &consumed);
        if (consumed != s.size()) return false;
        // "nan" parses, and NaN is false against every comparison a caller then
        // makes: `rate < 0` does not reject it and `rate > 0` does not accept
        // it, so --rate-limit nan was taken and meant no rate limit at all --
        // measured at 40 of 40 commands served where a limit of 5 served 5.
        // An infinity is left alone: for a rate that is a thing to mean.
        if (std::isnan(v)) return false;
        out = v;
        return true;
    } catch (...) {
        return false;
    }
}

class runtime_instance;
class runtime_manager;
class server_instance;
class client_instance;
class proxy_instance;
class cache_instance;
class storage_instance;
class dns_instance;
class sync_instance;
class idp_instance;
class tunnel_instance;
class db_instance;
class mqtt_instance;
class mail_instance;
class metrics_instance;
class mcp_instance;
class web_instance;
class stream_instance;
class search_instance;
class mesh_instance;
class sql_instance;
class shield_instance;

enum server_mode : uint8_t;
enum client_mode : uint8_t;
enum cache_mode : uint8_t;

// 0 = handled, 1 = error, -1 = not handled, with `lua_script` an out-parameter
// so the caller loads it once every flag has been seen rather than mid-loop.
int parse_common_flags(runtime_instance* instance, const parsed_args& pa,
                       size_t& i, bool& autostart, std::string& lua_script);

int parse_server_flags(server_instance* srv, const parsed_args& pa, size_t& i,
                       runtime_manager* mgr, std::string_view name);

int parse_client_flags(client_instance* cli, const parsed_args& pa, size_t& i,
                       std::string_view name);

int parse_proxy_flags(proxy_instance* proxy, const parsed_args& pa, size_t& i,
                      std::string_view name);

int parse_cache_flags(cache_instance* cache, const parsed_args& pa, size_t& i,
                      std::string_view name);

int parse_storage_flags(storage_instance* stg, const parsed_args& pa, size_t& i,
                        std::string_view name);

int parse_dns_flags(dns_instance* dns, const parsed_args& pa, size_t& i, std::string_view name);
int parse_sync_flags(sync_instance* sy, const parsed_args& pa, size_t& i, std::string_view name);
int parse_idp_flags(idp_instance* ip, const parsed_args& pa, size_t& i, std::string_view name);
int parse_tunnel_flags(tunnel_instance* tn, const parsed_args& pa, size_t& i, std::string_view name);
int parse_db_flags(db_instance* db, const parsed_args& pa, size_t& i, std::string_view name);
int parse_mqtt_flags(mqtt_instance* mq, const parsed_args& pa, size_t& i, std::string_view name);
int parse_mail_flags(mail_instance* ml, const parsed_args& pa, size_t& i, std::string_view name);
int parse_metrics_flags(metrics_instance* mt, const parsed_args& pa, size_t& i, std::string_view name);
int parse_mcp_flags(mcp_instance* mc, const parsed_args& pa, size_t& i, std::string_view name);
int parse_web_flags(web_instance* wb, const parsed_args& pa, size_t& i, std::string_view name);
int parse_stream_flags(stream_instance* sm, const parsed_args& pa, size_t& i, std::string_view name);
int parse_search_flags(search_instance* se, const parsed_args& pa, size_t& i, std::string_view name);
int parse_mesh_flags(mesh_instance* ms, const parsed_args& pa, size_t& i, std::string_view name);
int parse_sql_flags(sql_instance* sq, const parsed_args& pa, size_t& i, std::string_view name);
int parse_shield_flags(shield_instance* sh, const parsed_args& pa, size_t& i, std::string_view name);

// One flag of a create line for a runtime of `type`, answered as parse_common_flags answers: -1 for one no parser knows.
int parse_create_flag(runtime_instance* instance, runtime_type type, const parsed_args& pa, size_t& i, bool& autostart,
                      std::string& lua_script, runtime_manager* manager, std::string_view name);

// A whole line of create flags for an embedded runtime; false once a refusal is printed, as the CLI prints one.
bool apply_create_flags(runtime_instance* instance, runtime_manager& manager, std::string_view line);

// A `--listen` value, one function because the flag and an `import` document's
// "listen" field must judge it the same way, returning an empty string on
// success with the bare path in `out` and the reason otherwise.
std::string validate_listen_value(std::string_view value, std::string& out);
// --acme or --acme-email's value checked and applied, for a flag and an imported document alike: "" or the refusal.
// The check alone, so `import` can refuse a document before it has applied any of it.
std::string acme_refusal(runtime_type type, std::string_view value, bool email);
// `--bind address`, the IPv4 or IPv6 address the port is bound on alone (an IPv6 one in brackets or not), 0.0.0.0 or ::
// for every address again, or mesh:<node>, the address a mesh node of this machine has in its network; one decision for
// the flag, -p address:port and an import. `kept` is what the runtime keeps, "" returned when it is taken.
std::string bind_address_refusal(runtime_type type, std::string_view address, std::string& kept);
std::string apply_acme(runtime_instance* instance, std::string_view value, bool email);

// What a value must be, said once for the flag and for the field of an `import` document that means the same.
namespace field_rule
{
// A proxy's health check path: begins with '/' and holds no space, since it is written into a request line.
bool health_path(std::string_view v);
// The file a directory is answered with: a file name, no path and no dot file.
bool index_name(std::string_view v);
// A site's page for an address nothing answers: under the root, so no "..", and no dot file.
bool fallback_page(std::string_view v);
// A DKIM selector: a DNS label of lower-case letters, digits and hyphens.
bool dkim_selector(std::string_view v);
// A network drive's port (--smb, which also takes quic and seal; --nfs, --sftp, --ftp, --ftps): a port or address:port.
bool smb_port(std::string_view v);
bool drive_port(std::string_view v);
// A clamd: host:port, or its socket's absolute path (--clamav).
bool clamd(std::string_view v);
// A share file: an absolute path (--shares).
bool share_file(std::string_view v);
}   // namespace field_rule

// Mode parsing helpers
bool parse_server_mode(uint32_t hash, server_mode& mode);
bool parse_server_send_to(std::string_view value, uint8_t& mask, std::string& bad);
bool parse_client_mode(uint32_t hash, client_mode& mode);
bool parse_cache_mode(uint32_t hash, cache_mode& mode);

// Edit command flag parsers (with running state check)
int parse_common_edit_flags(runtime_instance* instance, const parsed_args& pa,
                            size_t& i, bool is_running);

int parse_server_edit_flags(server_instance* srv, const parsed_args& pa, size_t& i,
                            bool is_running, runtime_manager* mgr);

int parse_client_edit_flags(client_instance* cli, const parsed_args& pa, size_t& i,
                            bool is_running);

int parse_proxy_edit_flags(proxy_instance* proxy, const parsed_args& pa, size_t& i, bool is_running);
