#include "runtime_config_apply.h"

#include <algorithm>

#include "../util/logging.h"
#include "../persist/state_persistence.h"
#include "runtime_instance.h"
#include "../../runtime/server/server_instance.h"
#include "../../runtime/client/client_instance.h"
#include "../../runtime/proxy/proxy_instance.h"
#include "../../runtime/cache/cache_instance.h"
#include "../../runtime/storage/storage_instance.h"
#include "../../runtime/dns/dns_instance.h"
#include "../../runtime/sync/sync_instance.h"
#include "../../runtime/idp/idp_instance.h"
#include "../../runtime/tunnel/tunnel_instance.h"
#include "../../runtime/db/db_instance.h"
#include "../../runtime/metrics/metrics_instance.h"
#include "../../runtime/mcp/mcp_instance.h"
#include "../../runtime/web/web_instance.h"
#include "../../runtime/stream/stream_instance.h"
#include "../../runtime/search/search_instance.h"
#include "../../runtime/mesh/mesh_instance.h"
#include "../../runtime/sql/sql_instance.h"
#include "../../runtime/shield/shield_instance.h"
#include "../net/service_mesh_defaults.h"
#include "../../runtime/mqtt/mqtt_instance.h"
#include "../../runtime/mail/mail_instance.h"

void apply_proxy_config(proxy_instance& prx, const runtime_config& cfg,
                        bool by_presence)
{
    // See the header for why there are two questions and only one list.  The
    // "!= default" arms are kept exactly as the restore path had them, which
    // matters for backend_timeout, where 0 means no deadline rather than not
    // configured.
    const auto want = [&](const char* key, bool differs) {
        return by_presence ? cfg.has(key) : differs;
    };
    static const runtime_config defaults;

    if (want("protocol", true))
        prx.set_protocol(static_cast<proxy_protocol>(cfg.protocol));
    if (want("strategy", true))
        prx.set_strategy(static_cast<proxy_strategy>(cfg.strategy));
    if (want("backends", true))
    {
        // Replaced and not added to, but only on the document door: the
        // restore builds a fresh instance with an empty list, and clearing on
        // a document that never mentioned backends is a proxy with nowhere to
        // forward.
        if (by_presence)
            prx.clear_backends();
        for (const auto& b : cfg.backends)
            prx.add_backend(b);
    }

    if (want("health_check", cfg.health_check > 0))
        prx.set_health_check(static_cast<mesh_config::health_type>(cfg.health_check));
    if (want("health_interval", cfg.health_interval != defaults.health_interval))
        prx.set_health_interval(cfg.health_interval);
    if (want("health_path", !cfg.health_path.empty()))
        prx.set_health_path(cfg.health_path);
    if (want("root", !cfg.fcgi_root.empty()))
        prx.set_root(cfg.fcgi_root);
    if (want("fastcgi_root", !cfg.fcgi_remote_root.empty()))
        prx.set_fastcgi_root(cfg.fcgi_remote_root);
    if (want("index", !cfg.fcgi_index.empty()))
        prx.set_index(cfg.fcgi_index);
    if (want("compress", cfg.compress))
        prx.set_compress(cfg.compress);
    if (want("health_threshold", cfg.health_threshold != defaults.health_threshold))
        prx.set_health_threshold(cfg.health_threshold);
    if (want("circuit_threshold", cfg.circuit_threshold != defaults.circuit_threshold))
        prx.set_circuit_threshold(cfg.circuit_threshold);
    if (want("circuit_timeout", cfg.circuit_timeout != defaults.circuit_timeout))
        prx.set_circuit_timeout(cfg.circuit_timeout);
    if (want("backend_timeout", cfg.backend_timeout != defaults.backend_timeout))
        prx.set_backend_timeout(cfg.backend_timeout);
    if (want("retry_count", cfg.retry_count > 0))
        prx.set_retry_count(cfg.retry_count);
    if (want("retry_all", cfg.retry_all))
        prx.set_retry_all(cfg.retry_all);
    if (want("mesh_client_ca", !cfg.mesh_client_ca.empty()))
        prx.set_mesh_client_ca(cfg.mesh_client_ca);
    if (want("mesh_client_cert", !cfg.mesh_client_cert.empty()))
        prx.set_mesh_client_cert(cfg.mesh_client_cert);
    if (want("mesh_client_key", !cfg.mesh_client_key.empty()))
        prx.set_mesh_client_key(cfg.mesh_client_key);
    if (want("auth", !cfg.proxy_auth.empty()))
        prx.set_auth(cfg.proxy_auth);
    if (want("challenge", !cfg.challenge.empty()))
        prx.set_challenge(cfg.challenge);
    if (want("redirect_https", cfg.https_redirect != 0))
        prx.set_https_redirect(cfg.https_redirect);
}

void apply_cache_config(cache_instance& cache, const runtime_config& cfg, bool by_presence)
{
    // By value a zero or an empty field is the default, which a fresh object
    // already holds; by presence the document's own key set decides.
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("persistent_path", !cfg.persistent_path.empty()))
        cache.set_persistent(cfg.persistent_path);
    if (asked("persistent_interval", cfg.persistent_interval > 0))
        cache.set_persist_interval(cfg.persistent_interval);
    if (asked("cache_mode", true))
        cache.set_mode(static_cast<cache_mode>(cfg.cache_mode));
    if (asked("resp_forced", cfg.resp_forced))
        cache.set_resp_forced(cfg.resp_forced);
    if (asked("cluster", cfg.cluster))
        cache.set_cluster(cfg.cluster);
    if (asked("no_cluster", cfg.no_cluster))
        cache.set_no_cluster(cfg.no_cluster);
    if (asked("replicate_target", !cfg.replicate_target.empty()))
        cache.set_replicate_target(cfg.replicate_target);
    if (asked("cluster_replica", cfg.cluster_replica != 0))
        cache.set_cluster_replica(cfg.cluster_replica);
    if (asked("max_memory", cfg.max_memory > 0))
        cache.set_max_memory(cfg.max_memory);
    if (asked("eviction", true))
        cache.set_eviction(static_cast<eviction_policy>(cfg.eviction));
    if (asked("public", cfg.cache_public))
        cache.set_public(cfg.cache_public);
}

void apply_dns_config(dns_instance& dns, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("zones", !cfg.dns_zones.empty()))
        dns.set_zones(cfg.dns_zones);
    if (asked("transfer", !cfg.dns_transfer.empty()))
        dns.set_transfer(cfg.dns_transfer);
    if (asked("notify", !cfg.dns_notify.empty()))
        dns.set_notify(cfg.dns_notify);
    if (asked("publish", !cfg.dns_publish.empty()))
        dns.set_publish(cfg.dns_publish);
    if (asked("proxy", !cfg.dns_proxy.empty()))
        dns.set_proxy(cfg.dns_proxy);
    if (asked("rrl", true))
        dns.set_rrl(cfg.dns_rrl);
    if (asked("dnssec", cfg.dns_dnssec))
        dns.set_dnssec(cfg.dns_dnssec);
    if (asked("recursion", !cfg.dns_recursion.empty()))
        dns.set_recursion(cfg.dns_recursion);
    if (asked("forward", !cfg.dns_forward.empty()))
        dns.set_forward(cfg.dns_forward);
    if (asked("blocklist", !cfg.dns_blocklist.empty()))
        dns.set_blocklist(cfg.dns_blocklist);
    if (asked("allowlist", !cfg.dns_allowlist.empty()))
        dns.set_allowlist(cfg.dns_allowlist);
    if (asked("block_answer", !cfg.dns_block_answer.empty()))
        dns.set_block_answer(cfg.dns_block_answer.empty() ? std::string_view("null") : std::string_view(cfg.dns_block_answer));
    if (asked("max_memory", cfg.max_memory > 0))
        dns.set_max_memory(cfg.max_memory > 0 ? cfg.max_memory : dns_default_max_memory);
    if (asked("logs", !cfg.dns_logs))
        dns.set_logs(cfg.dns_logs);
    if (asked("logs_keep", cfg.dns_logs_keep != 7ull * 86400))
        dns.set_logs_keep(cfg.dns_logs_keep);
    if (asked("dot", cfg.dns_dot != 0))
        dns.set_dot_port(cfg.dns_dot);
    if (asked("doq", cfg.dns_doq != 0))
        dns.set_doq_port(cfg.dns_doq);
    if (asked("doh", cfg.dns_doh != 0))
        dns.set_doh_port(cfg.dns_doh);
    if (asked("doh_unix", cfg.dns_doh_unix))
        dns.set_doh_unix(cfg.dns_doh_unix);
    if (asked("policy", !cfg.dns_policy.empty()))
        dns.set_policy(cfg.dns_policy);
    if (asked("keys", !cfg.dns_keys.empty()))
        dns.set_keys_path(cfg.dns_keys);
    if (asked("trust_anchor", !cfg.dns_trust_anchor.empty()))
        dns.set_trust_anchor(cfg.dns_trust_anchor);
    if (asked("local_root", cfg.dns_local_root))
        dns.set_local_root(cfg.dns_local_root);
    if (asked("dot_probe", cfg.dns_dot_probe))
        dns.set_dot_probe(cfg.dns_dot_probe);
    if (asked("health", cfg.dns_health))
        dns.set_health(cfg.dns_health);
    if (asked("mdns", cfg.dns_mdns))
        dns.set_mdns(cfg.dns_mdns);
    if (asked("dnstap", !cfg.dns_dnstap.empty()))
        dns.set_dnstap(cfg.dns_dnstap);
    if (asked("dns64", !cfg.dns_dns64.empty()))
        dns.set_dns64(cfg.dns_dns64);
}

void apply_sync_config(sync_instance& sy, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("dir", !cfg.sync_dir.empty()))
        sy.set_dir(cfg.sync_dir);
    if (asked("storage", !cfg.sync_storage.empty()))
        sy.set_storage(cfg.sync_storage);
    if (asked("prefix", !cfg.sync_prefix.empty()))
        sy.set_prefix(cfg.sync_prefix);
    if (asked("credentials", !cfg.sync_credentials.empty()))
        sy.set_credentials(cfg.sync_credentials);
    if (asked("exclude", !cfg.sync_exclude.empty()))
        sy.set_exclude(cfg.sync_exclude);
    if (asked("repositories", !cfg.sync_repositories.empty()))
        sy.set_repositories(cfg.sync_repositories);
    if (asked("mode", cfg.mode != 0))
        sy.set_mode(static_cast<sync_mode>(cfg.mode));
    if (asked("every", true))
        sy.set_every(cfg.sync_every);
}

void apply_idp_config(idp_instance& ip, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("clients", !cfg.idp_clients.empty()))
        ip.set_clients(cfg.idp_clients);
    if (asked("issuer", !cfg.idp_issuer.empty()))
        ip.set_issuer(cfg.idp_issuer);
    if (asked("cookie_domain", !cfg.idp_cookie_domain.empty()))
        ip.set_cookie_domain(cfg.idp_cookie_domain);
    if (asked("resources", !cfg.idp_resources.empty()))
        ip.set_resources(cfg.idp_resources);
    if (asked("ssh_ca", cfg.idp_ssh_ca_hours != 0))
        ip.set_ssh_ca_hours(cfg.idp_ssh_ca_hours);
    if (asked("search_builtin", cfg.idp_search_builtin))
        ip.set_search_builtin(cfg.idp_search_builtin);
    if (asked("search_runtime", !cfg.idp_search_runtime.empty()))
        ip.set_search_runtime(cfg.idp_search_runtime);
    if (asked("kerberos", cfg.idp_kerberos != 0))
        ip.set_kerberos_port(cfg.idp_kerberos);
    if (asked("user_verification", cfg.idp_user_verification))
        ip.set_user_verification(cfg.idp_user_verification);
    if (asked("providers", !cfg.idp_providers.empty()))
        ip.set_providers(cfg.idp_providers);
}

void apply_tunnel_config(tunnel_instance& tn, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("mode", cfg.tunnel_mode != 0))
        tn.set_mode(cfg.tunnel_mode ? tunnel_instance::mode::agent : tunnel_instance::mode::edge);
    if (asked("to", !cfg.tunnel_to.empty()))
        tn.set_to(cfg.tunnel_to);
    if (asked("join", !cfg.tunnel_join.empty()))
        tn.set_join(cfg.tunnel_join);
    if (asked("offer", !cfg.tunnel_offers.empty()))
        tn.set_offers(cfg.tunnel_offers);
    if (asked("forward", !cfg.tunnel_forward.empty()))
        tn.set_forward(cfg.tunnel_forward);
    if (asked("idp", !cfg.idp.empty()))
        tn.set_idp(cfg.idp);
    if (asked("idp_audience", !cfg.idp_audience.empty()))
        tn.set_idp_audience(cfg.idp_audience);
}

void apply_metrics_config(metrics_instance& mt, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("keys", !cfg.metrics_keys.empty()))
        mt.set_keys_path(cfg.metrics_keys);
    if (asked("idp", !cfg.idp.empty()))
        mt.set_idp(cfg.idp);
    if (asked("idp_audience", !cfg.idp_audience.empty()))
        mt.set_idp_audience(cfg.idp_audience);
    if (asked("no_local", true))
        mt.set_local(!cfg.metrics_no_local);
    if (asked("scrape", !cfg.metrics_scrape.empty()))
        mt.set_scrape_path(cfg.metrics_scrape);
    if (asked("archive", !cfg.metrics_archive.empty()))
        mt.set_archive(cfg.metrics_archive);
    if (asked("archive_credentials", !cfg.metrics_archive_credentials.empty()))
        mt.set_archive_credentials(cfg.metrics_archive_credentials);
    if (asked("every", true))
        mt.set_every(cfg.metrics_every);
    if (asked("keep", true))
        mt.set_keep(cfg.metrics_keep);
    if (asked("downsample", true))
        mt.set_downsample(cfg.metrics_downsample);
    if (asked("max_series", true))
        mt.set_max_series(cfg.metrics_max_series);
    if (asked("query_timeout", true))
        mt.set_query_timeout(cfg.metrics_query_timeout);
    if (asked("durable", true))
        mt.set_durable(cfg.metrics_durable);
    if (asked("logs", true))
        mt.set_logs(cfg.metrics_logs);
    if (asked("logs_keep", true))
        mt.set_logs_keep(cfg.metrics_logs_keep);
    if (asked("rules", !cfg.metrics_rules.empty()))
        mt.set_rules_path(cfg.metrics_rules);
    if (asked("notify", !cfg.metrics_notify.empty()))
        mt.set_notify(cfg.metrics_notify);
    if (asked("receive", true))
        mt.set_receive(cfg.metrics_receive);
    if (asked("statsd", cfg.metrics_statsd != 0))
        mt.set_statsd(cfg.metrics_statsd);
}

void apply_mcp_config(mcp_instance& mc, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("keys", !cfg.mcp_keys.empty()))
        mc.set_keys_path(cfg.mcp_keys);
    if (asked("anonymous", cfg.mcp_anonymous))
        mc.set_anonymous(cfg.mcp_anonymous);
    if (asked("origins", !cfg.mcp_origins.empty()))
        mc.set_origins(cfg.mcp_origins);
    if (asked("tools", cfg.mcp_tools != "none"))
        mc.set_tools(cfg.mcp_tools);
    if (asked("instructions", !cfg.mcp_instructions.empty()))
        mc.set_instructions(cfg.mcp_instructions);
    if (asked("idp", !cfg.idp.empty()))
        mc.set_idp(cfg.idp);
    if (asked("idp_audience", !cfg.idp_audience.empty()))
        mc.set_idp_audience(cfg.idp_audience);
}

void apply_web_config(web_instance& wb, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("root", !cfg.web_root.empty()))
        wb.set_root(cfg.web_root);
    if (asked("challenge", !cfg.challenge.empty()))
        wb.set_challenge(cfg.challenge);
    if (asked("index", cfg.web_index != "index.html"))
        wb.set_index(cfg.web_index.empty() ? std::string("index.html") : cfg.web_index);
    if (asked("fallback", !cfg.web_fallback.empty()))
        wb.set_fallback(cfg.web_fallback);
    if (asked("lua_pages", cfg.web_lua_pages))
        wb.set_lua_pages(cfg.web_lua_pages);
    if (asked("backends", !cfg.backends.empty()))
        wb.set_backend(cfg.backends.empty() ? std::string() : cfg.backends.front());
    if (asked("fastcgi_root", !cfg.fcgi_remote_root.empty()))
        wb.set_fastcgi_root(cfg.fcgi_remote_root);
}

void apply_shield_config(shield_instance& sh, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("interface", !cfg.shield_interfaces.empty()))
        sh.set_interfaces(cfg.shield_interfaces);
    if (asked("nodes", !cfg.shield_nodes.empty()))
        sh.set_nodes(cfg.shield_nodes);
    if (asked("blocklist", !cfg.shield_blocklist.empty()))
        sh.set_blocklist(cfg.shield_blocklist);
    if (asked("allowlist", !cfg.shield_allowlist.empty()))
        sh.set_allowlist(cfg.shield_allowlist);
}

void apply_sql_config(sql_instance& sq, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (sql_instance::protocol p{}; asked("protocol", cfg.sql_protocol != "postgres") && sql_instance::protocol_of(cfg.sql_protocol, p))
        sq.set_protocol(p);
    if (asked("users", !cfg.sql_users.empty()))
        sq.set_users_path(cfg.sql_users);
    if (asked("rules", !cfg.sql_rules.empty()))
        sq.set_rules_path(cfg.sql_rules);
    if (asked("query_timeout", cfg.sql_query_timeout_s != 0))
        sq.set_query_timeout(cfg.sql_query_timeout_s);
    if (asked("slow", cfg.sql_slow_ms != 1000))
        sq.set_slow_ms(cfg.sql_slow_ms);
    if (asked("audit", !cfg.sql_audit.empty()))
        sq.set_audit(cfg.sql_audit == "all" ? sql_instance::audit::all
                     : cfg.sql_audit == "refused" ? sql_instance::audit::refused
                                                  : sql_instance::audit::none);
    if (asked("notify_targets", !cfg.sql_notify_targets.empty()))
        sq.set_notify_targets(cfg.sql_notify_targets);
    if (asked("dir", !cfg.sql_dir.empty()))
        sq.set_dir(cfg.sql_dir);
    if (asked("fsync", cfg.sql_fsync != "always"))
        sq.set_fsync(cfg.sql_fsync);
    if (asked("cache", cfg.sql_cache != 0))
        sq.set_cache_bytes(cfg.sql_cache);
    if (asked("max_tx_bytes", cfg.sql_max_tx_bytes != 0))
        sq.set_max_tx_bytes(cfg.sql_max_tx_bytes);
    if (asked("max_bytes", cfg.sql_max_bytes > 0))
        sq.set_max_bytes(cfg.sql_max_bytes);
    if (asked("max_prepared_transactions", cfg.sql_max_prepared > 0))
        sq.set_max_prepared(cfg.sql_max_prepared);
    if (asked("anonymous", cfg.sql_anonymous))
        sq.set_anonymous(cfg.sql_anonymous);
    if (asked("archive", !cfg.sql_archive.empty()))
        sq.set_archive(cfg.sql_archive);
    if (asked("archive_credentials", !cfg.sql_archive_credentials.empty()))
        sq.set_archive_credentials(cfg.sql_archive_credentials);
    if (asked("nodes", !cfg.sql_nodes.empty()))
        sq.set_nodes(cfg.sql_nodes);
    if (asked("web", cfg.sql_web != 0))
        sq.set_web_port(cfg.sql_web);
    if (asked("keys", !cfg.sql_keys.empty()))
        sq.set_keys_path(cfg.sql_keys);
    if (asked("idp", !cfg.idp.empty()))
        sq.set_idp(cfg.idp);
    if (asked("idp_audience", !cfg.idp_audience.empty()))
        sq.set_idp_audience(cfg.idp_audience);
}

void apply_search_config(search_instance& se, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("keys", !cfg.search_keys.empty()))
        se.set_keys_path(cfg.search_keys);
    if (asked("anonymous", cfg.search_anonymous))
        se.set_anonymous(cfg.search_anonymous);
    if (asked("origins", !cfg.search_origins.empty()))
        se.set_origins(cfg.search_origins);
    if (asked("dir", !cfg.search_dir.empty()))
        se.set_dir(cfg.search_dir);
    if (asked("fsync", cfg.search_fsync != "always"))
        se.set_fsync(cfg.search_fsync.empty() ? std::string("always") : cfg.search_fsync);
    if (asked("max_packet", cfg.search_max_packet != 100ull * 1024 * 1024))
        se.set_max_packet(cfg.search_max_packet);
    if (asked("query_timeout", cfg.search_query_timeout_ms != 5000))
        se.set_query_timeout_ms(cfg.search_query_timeout_ms);
    if (asked("apis", cfg.search_apis != "meilisearch,elasticsearch"))
        se.set_apis(cfg.search_apis.empty() ? std::string("meilisearch,elasticsearch") : cfg.search_apis);
    if (asked("keep", cfg.search_keep_s != 0))
        se.set_keep_s(cfg.search_keep_s);
    if (asked("replicate", !cfg.search_replicate.empty()))
        se.set_replicate(cfg.search_replicate);
    if (asked("replicate_key", !cfg.search_replicate_key.empty()))
        se.set_replicate_key(cfg.search_replicate_key);
    if (asked("archive", !cfg.search_archive.empty()))
        se.set_archive(cfg.search_archive);
    if (asked("archive_credentials", !cfg.search_archive_credentials.empty()))
        se.set_archive_credentials(cfg.search_archive_credentials);
    if (asked("scrub", cfg.search_scrub_s != 0))
        se.set_scrub_s(cfg.search_scrub_s);
    if (asked("nodes", !cfg.search_nodes.empty()))
        se.set_nodes_file(cfg.search_nodes);
    if (asked("cache", cfg.search_cache != 0))
        se.set_cache_bytes(cfg.search_cache);
    if (asked("max_bytes", cfg.search_max_bytes > 0))
        se.set_max_bytes(cfg.search_max_bytes);
    if (asked("notify_targets", !cfg.search_notify_targets.empty()))
        se.set_notify_targets(cfg.search_notify_targets);
    if (asked("schema", !cfg.search_schema.empty()))
        se.set_schema_path(cfg.search_schema);
    if (asked("idp", !cfg.idp.empty()))
        se.set_idp(cfg.idp);
    if (asked("idp_audience", !cfg.idp_audience.empty()))
        se.set_idp_audience(cfg.idp_audience);
}

void apply_mesh_config(mesh_instance& ms, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("mode", cfg.mesh_mode != 0))
        ms.set_mode(cfg.mesh_mode == 2 ? mesh_instance::mode::relay
                    : cfg.mesh_mode ? mesh_instance::mode::node
                                    : mesh_instance::mode::control);
    if (asked("to", !cfg.mesh_to.empty()))
        ms.set_to(cfg.mesh_to);
    if (asked("join", !cfg.mesh_join.empty()))
        ms.set_join(cfg.mesh_join);
    if (asked("idp", !cfg.idp.empty()))
        ms.set_idp(cfg.idp);
    if (asked("idp_audience", !cfg.idp_audience.empty()))
        ms.set_idp_audience(cfg.idp_audience);
    if (asked("prefixes", !cfg.mesh_prefixes.empty()))
        ms.set_prefixes(cfg.mesh_prefixes);
    if (asked("key_expiry", cfg.mesh_key_expiry != 180ull * 86400))
        ms.set_key_expiry(cfg.mesh_key_expiry);
    if (asked("device_approval", cfg.mesh_device_approval))
        ms.set_device_approval(cfg.mesh_device_approval);
    if (asked("hostname", !cfg.mesh_hostname.empty()))
        ms.set_hostname(cfg.mesh_hostname);
    if (asked("interface", !cfg.mesh_interface.empty()))
        ms.set_interface(cfg.mesh_interface);
    if (asked("mtu", cfg.mesh_mtu != 1280))
        ms.set_mtu(cfg.mesh_mtu ? cfg.mesh_mtu : 1280);
    if (asked("tags", !cfg.mesh_tags.empty()))
        ms.set_tags(cfg.mesh_tags);
    if (asked("hub", !cfg.mesh_hub.empty()))
        ms.set_hub(cfg.mesh_hub);
    if (asked("acl", !cfg.mesh_acl.empty()))
        ms.set_acl(cfg.mesh_acl);
    if (asked("forward", !cfg.mesh_forward.empty()))
        ms.set_forward(cfg.mesh_forward);
    if (asked("dns", !cfg.mesh_dns.empty()))
        ms.set_dns(cfg.mesh_dns);
    if (asked("stun", cfg.mesh_stun >= 0))
        ms.set_stun(cfg.mesh_stun);
    if (asked("no_dns", cfg.mesh_no_dns))
        ms.set_no_dns(cfg.mesh_no_dns);
    if (asked("notify_targets", !cfg.mesh_notify_targets.empty()))
        ms.set_notify_targets(cfg.mesh_notify_targets);
    if (asked("advertise_routes", !cfg.mesh_advertise_routes.empty()))
        ms.set_advertise_routes(cfg.mesh_advertise_routes);
    if (asked("accept_routes", cfg.mesh_accept_routes))
        ms.set_accept_routes(cfg.mesh_accept_routes);
    if (asked("no_snat", cfg.mesh_no_snat))
        ms.set_no_snat(cfg.mesh_no_snat);
    if (asked("advertise_exit_node", cfg.mesh_advertise_exit_node))
        ms.set_advertise_exit_node(cfg.mesh_advertise_exit_node);
    if (asked("exit_node", !cfg.mesh_exit_node.empty()))
        ms.set_exit_node(cfg.mesh_exit_node);
    if (asked("exit_node_lan", cfg.mesh_exit_node_lan))
        ms.set_exit_node_lan(cfg.mesh_exit_node_lan);
    if (asked("anycast", !cfg.mesh_anycast.empty()))
        ms.set_anycast(cfg.mesh_anycast);
    if (asked("flow_logs", cfg.mesh_flow_logs))
        ms.set_flow_logs(cfg.mesh_flow_logs);
    if (asked("kernel_wireguard", cfg.mesh_kernel_wireguard))
        ms.set_kernel_wireguard(cfg.mesh_kernel_wireguard);
    if (asked("region", !cfg.mesh_region.empty()))
        ms.set_region(cfg.mesh_region);
    if (asked("udp_relay", !cfg.mesh_udp_relay.empty()))
        ms.set_udp_relay(cfg.mesh_udp_relay);
}

void apply_stream_config(stream_instance& sm, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("anonymous", cfg.stream_anonymous))
        sm.set_anonymous(cfg.stream_anonymous);
    if (asked("users", !cfg.stream_users.empty()))
        sm.set_users(cfg.stream_users);
    if (asked("acl", !cfg.stream_acl.empty()))
        sm.set_acl(cfg.stream_acl);
    if (asked("web", cfg.stream_web != 0))
        sm.set_web_port(cfg.stream_web);
    if (asked("origins", !cfg.origins.empty()))
        sm.set_origins(cfg.origins);
    if (asked("routes", !cfg.stream_routes.empty()))
        sm.set_routes(cfg.stream_routes);
    if (asked("keys", !cfg.stream_keys.empty()))
        sm.set_keys(cfg.stream_keys);
    if (asked("idp", !cfg.idp.empty()))
        sm.set_idp(cfg.idp);
    if (asked("idp_audience", !cfg.idp_audience.empty()))
        sm.set_idp_audience(cfg.idp_audience);
    if (asked("dir", !cfg.stream_dir.empty()))
        sm.set_dir(cfg.stream_dir);
    if (asked("keep_forever", cfg.stream_keep_forever) || asked("keep", cfg.stream_keep_secs != 7ull * 86400))
        sm.set_keep_ms(cfg.stream_keep_forever ? -1 : static_cast<int64_t>(cfg.stream_keep_secs) * 1000);
    if (asked("fsync", cfg.stream_fsync != "always"))
        sm.set_fsync(cfg.stream_fsync.empty() ? std::string("always") : cfg.stream_fsync);
    if (asked("fsync_interval", cfg.stream_fsync_interval != 1))
        sm.set_fsync_interval_secs(cfg.stream_fsync_interval);
    if (asked("group_delay", cfg.stream_group_delay != 3))
        sm.set_group_delay_secs(cfg.stream_group_delay);
    if (asked("partitions", cfg.stream_partitions != 1))
        sm.set_partitions(cfg.stream_partitions);
    if (asked("nodes", !cfg.stream_nodes.empty()))
        sm.set_nodes(cfg.stream_nodes);
    if (asked("principal_rules", !cfg.stream_principal_rules.empty()))
        sm.set_principal_rules(cfg.stream_principal_rules);
    if (asked("notify_targets", !cfg.stream_notify.empty()))
        sm.set_notify_targets(cfg.stream_notify);
    if (asked("dns", !cfg.stream_dns.empty()))
        sm.set_dns(cfg.stream_dns);
    if (asked("replicas", cfg.stream_replicas != 1))
        sm.set_replicas(cfg.stream_replicas);
    if (asked("topics", !cfg.stream_topics.empty()))
        sm.set_topics(cfg.stream_topics);
    if (asked("auto_create", cfg.stream_auto_create))
        sm.set_auto_create(cfg.stream_auto_create);
    if (asked("max_packet", cfg.stream_max_packet != (100u << 20)))
        sm.set_max_packet(cfg.stream_max_packet);
    if (asked("max_bytes", cfg.stream_max_bytes != 0))
        sm.set_max_bytes(cfg.stream_max_bytes);
    if (asked("storage", !cfg.stream_tier_storage.empty()))
        sm.set_tier_storage(cfg.stream_tier_storage);
    if (asked("credentials", !cfg.stream_tier_credentials.empty()))
        sm.set_tier_credentials(cfg.stream_tier_credentials);
    if (asked("tier_cache", cfg.stream_tier_cache != (1ull << 30)))
        sm.set_tier_cache(cfg.stream_tier_cache);
    if (asked("replicate", !cfg.stream_replicate.empty()))
        sm.set_replicate(cfg.stream_replicate);
    if (asked("nats", cfg.stream_nats != 0))
        sm.set_nats_port(cfg.stream_nats);
    if (asked("client_metrics", !cfg.stream_client_metrics.empty()))
        sm.set_client_metrics(cfg.stream_client_metrics);
    if (asked("scrub", cfg.stream_scrub_ms != 0))
        sm.set_scrub_ms(cfg.stream_scrub_ms);
    if (asked("amqp", cfg.stream_amqp != 0))
        sm.set_amqp_port(cfg.stream_amqp);
    if (asked("replicate_key", !cfg.stream_replicate_key.empty()))
        sm.set_replicate_key(cfg.stream_replicate_key);
    if (asked("no_cluster", cfg.no_cluster))
        sm.set_no_cluster(cfg.no_cluster);
}

void apply_db_config(db_instance& db, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("schema", !cfg.db_schema.empty()))
        db.set_schema_path(cfg.db_schema);
    if (asked("keys", !cfg.db_keys.empty()))
        db.set_keys_path(cfg.db_keys);
    if (asked("idp", !cfg.idp.empty()))
        db.set_idp(cfg.idp);
    if (asked("idp_audience", !cfg.idp_audience.empty()))
        db.set_idp_audience(cfg.idp_audience);
    if (asked("origins", !cfg.db_origins.empty()))
        db.set_origins(cfg.db_origins);
    if (asked("max_bytes", cfg.db_max_bytes > 0))
        db.set_max_bytes(cfg.db_max_bytes);
    if (asked("cache", true))
        db.set_cache_bytes(cfg.db_cache);
    if (asked("replicate", !cfg.db_replicate.empty()))
        db.set_replicate(cfg.db_replicate);
    if (asked("replicate_key", !cfg.db_replicate_key.empty()))
        db.set_replicate_key(cfg.db_replicate_key);
    if (asked("backup_dir", !cfg.db_backup_dir.empty()))
        db.set_backup_dir(cfg.db_backup_dir);
    if (asked("backup_every", true))
        db.set_backup_every(cfg.db_backup_every);
    if (asked("backup_keep", true))
        db.set_backup_keep(cfg.db_backup_keep);
}

void apply_mail_config(mail_instance& ml, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    static const runtime_config defaults;
    if (asked("submission", cfg.mail_submission != defaults.mail_submission))
        ml.set_submission_port(cfg.mail_submission);
    if (asked("submissions", cfg.mail_submissions != defaults.mail_submissions))
        ml.set_submissions_port(cfg.mail_submissions);
    if (asked("imap", cfg.mail_imap != defaults.mail_imap))
        ml.set_imap_port(cfg.mail_imap);
    if (asked("imaps", cfg.mail_imaps != defaults.mail_imaps))
        ml.set_imaps_port(cfg.mail_imaps);
    if (asked("sieve", cfg.mail_sieve != defaults.mail_sieve))
        ml.set_sieve_port(cfg.mail_sieve);
    if (asked("dnsbl", !cfg.mail_dnsbl.empty()))
        ml.set_dnsbl(cfg.mail_dnsbl);
    if (asked("pop3", cfg.mail_pop3 != defaults.mail_pop3))
        ml.set_pop3_port(cfg.mail_pop3);
    if (asked("pop3s", cfg.mail_pop3s != defaults.mail_pop3s))
        ml.set_pop3s_port(cfg.mail_pop3s);
    if (asked("jmap", cfg.mail_jmap != defaults.mail_jmap))
        ml.set_jmap_port(cfg.mail_jmap);
    if (asked("web", cfg.mail_web != defaults.mail_web))
        ml.set_web_port(cfg.mail_web);
    if (asked("lmtp", cfg.mail_lmtp != defaults.mail_lmtp))
        ml.set_lmtp_port(cfg.mail_lmtp);
    if (asked("mta_sts_port", cfg.mail_sts_port != defaults.mail_sts_port))
        ml.set_mta_sts_port(cfg.mail_sts_port);
    if (asked("greylist", cfg.mail_greylist != defaults.mail_greylist))
        ml.set_greylist(cfg.mail_greylist);
    if (asked("rspamd", cfg.mail_rspamd != defaults.mail_rspamd))
        ml.set_rspamd(cfg.mail_rspamd);
    if (asked("recipient_delimiter", cfg.mail_delimiter != defaults.mail_delimiter))
        ml.set_recipient_delimiter(cfg.mail_delimiter);
    if (asked("reports", cfg.mail_reports != defaults.mail_reports))
        ml.set_reports(cfg.mail_reports);
    if (asked("dmarc_rua", cfg.mail_dmarc_rua != defaults.mail_dmarc_rua))
        ml.set_dmarc_rua(cfg.mail_dmarc_rua);
    if (asked("dmarc_policy", cfg.mail_dmarc_policy != defaults.mail_dmarc_policy))
        ml.set_dmarc_policy(cfg.mail_dmarc_policy);
    if (asked("bimi", cfg.mail_bimi != defaults.mail_bimi))
        ml.set_bimi(cfg.mail_bimi);
    if (asked("refuse_attachments", cfg.mail_refused_attachments != defaults.mail_refused_attachments))
        ml.set_refused_attachments(cfg.mail_refused_attachments);
    if (asked("clamav", cfg.mail_clamav != defaults.mail_clamav))
        ml.set_clamav(cfg.mail_clamav);
    if (asked("tls_rpt", cfg.mail_tls_rpt != defaults.mail_tls_rpt))
        ml.set_tls_rpt(cfg.mail_tls_rpt);
    if (asked("mta_sts", cfg.mail_mta_sts != defaults.mail_mta_sts))
        ml.set_mta_sts(cfg.mail_mta_sts);
    if (asked("default_quota", cfg.mail_default_quota != defaults.mail_default_quota))
        ml.set_default_quota(cfg.mail_default_quota);
    if (asked("quota_warn", cfg.mail_quota_warn != defaults.mail_quota_warn))
        ml.set_quota_warn(cfg.mail_quota_warn);
    if (asked("arc_trust", !cfg.mail_arc_trust.empty()))
        ml.set_arc_trust(cfg.mail_arc_trust);
    if (asked("dkim_next", !cfg.mail_dkim_next.empty()))
        ml.set_dkim_next(cfg.mail_dkim_next);
    if (asked("dns", !cfg.mail_dns.empty()))
        ml.set_dns(cfg.mail_dns);
    if (asked("mail_domain", !cfg.mail_domains.empty()))
        ml.set_mail_domains(cfg.mail_domains);
    if (asked("hostname", !cfg.mail_hostname.empty()))
        ml.set_hostname(cfg.mail_hostname);
    if (asked("no_reply", cfg.mail_no_reply))
        ml.set_no_reply(cfg.mail_no_reply);
    if (asked("spool_shared", cfg.mail_spool_shared))
        ml.set_spool_shared(cfg.mail_spool_shared);
    if (asked("search_builtin", cfg.mail_search_builtin))
        ml.set_search_builtin(cfg.mail_search_builtin);
    if (asked("search_runtime", !cfg.mail_search_runtime.empty()))
        ml.set_search_runtime(cfg.mail_search_runtime);
    if (asked("idp", !cfg.idp.empty()))
        ml.set_idp(cfg.idp);
    if (asked("idp_audience", !cfg.idp_audience.empty()))
        ml.set_idp_audience(cfg.idp_audience);
    if (asked("storage", !cfg.mail_storage.empty()))
        ml.set_storage(cfg.mail_storage);
    if (asked("users", !cfg.mail_users.empty()))
        ml.set_users(cfg.mail_users);
    if (asked("relay", !cfg.mail_relay.empty()))
        ml.set_relay(cfg.mail_relay);
    if (asked("aliases", !cfg.mail_aliases.empty()))
        ml.set_aliases(cfg.mail_aliases);
    if (asked("notify_targets", !cfg.mail_notify.empty()))
        ml.set_notify_targets(cfg.mail_notify);
    if (asked("max_size", cfg.mail_max_size != defaults.mail_max_size))
        ml.set_max_size(cfg.mail_max_size);
    if (asked("max_recipients", cfg.mail_max_rcpt != defaults.mail_max_rcpt))
        ml.set_max_recipients(cfg.mail_max_rcpt);
    if (asked("queue_lifetime", cfg.mail_lifetime != defaults.mail_lifetime))
        ml.set_queue_lifetime(cfg.mail_lifetime);
    if (asked("autoexpunge", cfg.mail_autoexpunge != defaults.mail_autoexpunge))
        ml.set_autoexpunge(cfg.mail_autoexpunge);
    if (asked("dkim_selector", cfg.mail_selector != defaults.mail_selector))
        ml.set_dkim_selector(cfg.mail_selector);
}

void apply_mqtt_config(mqtt_instance& mq, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    static const runtime_config defaults;
    if (asked("users", !cfg.mqtt_users.empty()))
        mq.set_users(cfg.mqtt_users);
    if (asked("idp", !cfg.idp.empty()))
        mq.set_idp(cfg.idp);
    if (asked("idp_audience", !cfg.idp_audience.empty()))
        mq.set_idp_audience(cfg.idp_audience);
    if (asked("acl", !cfg.mqtt_acl.empty()))
        mq.set_acl(cfg.mqtt_acl);
    if (asked("routes", !cfg.mqtt_routes.empty()))
        mq.set_routes(cfg.mqtt_routes);
    if (asked("anonymous", cfg.mqtt_anonymous))
        mq.set_anonymous(cfg.mqtt_anonymous);
    if (asked("auth", !cfg.mqtt_auth.empty()))
        mq.set_auth(cfg.mqtt_auth);
    if (asked("ws_port", cfg.mqtt_ws_port != 0))
        mq.set_ws_port(cfg.mqtt_ws_port);
    if (asked("origins", !cfg.origins.empty()))
        mq.set_origins(cfg.origins);
    if (asked("max_packet", cfg.mqtt_max_packet != defaults.mqtt_max_packet))
        mq.set_max_packet(cfg.mqtt_max_packet);
    if (asked("session_expiry", cfg.mqtt_session_expiry != defaults.mqtt_session_expiry))
        mq.set_session_expiry(cfg.mqtt_session_expiry);
    if (asked("session_queue", cfg.mqtt_session_queue != defaults.mqtt_session_queue))
        mq.set_session_queue(cfg.mqtt_session_queue);
    if (asked("retained_max", cfg.mqtt_retained_max != defaults.mqtt_retained_max))
        mq.set_retained_max(cfg.mqtt_retained_max);
    if (asked("queue_max", cfg.mqtt_queue_max != defaults.mqtt_queue_max))
        mq.set_queue_max(cfg.mqtt_queue_max);
    if (asked("max_sessions", cfg.mqtt_max_sessions != defaults.mqtt_max_sessions))
        mq.set_max_sessions(cfg.mqtt_max_sessions);
    if (asked("keepalive_max", cfg.mqtt_keepalive_max != defaults.mqtt_keepalive_max))
        mq.set_keepalive_max(cfg.mqtt_keepalive_max);
    if (asked("persistent_path", !cfg.persistent_path.empty()))
        mq.set_persistent(cfg.persistent_path);
    if (asked("persistent_interval", cfg.persistent_interval > 0))
        mq.set_persist_interval(cfg.persistent_interval);
}

void apply_storage_config(storage_instance& stg, const runtime_config& cfg, bool by_presence)
{
    auto asked = [&](std::string_view key, bool nondefault) {
        return by_presence ? cfg.has(key) : nondefault;
    };
    if (asked("dir", !cfg.storage_dir.empty()))
        stg.set_dir(cfg.storage_dir);
    if (asked("anonymous", cfg.storage_anonymous))
        stg.set_anonymous(cfg.storage_anonymous);
    if (asked("idp", !cfg.idp.empty()))
        stg.set_idp(cfg.idp);
    if (asked("acls", cfg.storage_acls))
        stg.set_acls(cfg.storage_acls);
    if (asked("search_builtin", cfg.storage_search_builtin))
        stg.set_search_builtin(cfg.storage_search_builtin);
    if (asked("search_runtime", !cfg.storage_search_runtime.empty()))
        stg.set_search_runtime(cfg.storage_search_runtime);
    if (asked("max_bytes", cfg.storage_max_bytes > 0))
        stg.set_max_bytes(cfg.storage_max_bytes);
    if (asked("access_key", !cfg.storage_access_key.empty()))
        stg.set_access_key(cfg.storage_access_key);
    if (asked("secret_key", !cfg.storage_secret_key.empty()))
        stg.set_secret_key(cfg.storage_secret_key);
    if (asked("credentials", !cfg.storage_credentials.empty()))
        stg.set_credentials_file(cfg.storage_credentials);
    if (asked("sse_key_file", !cfg.storage_sse_key_file.empty()))
        stg.set_sse_key_file(cfg.storage_sse_key_file);
    if (asked("domain", !cfg.storage_domain.empty()))
        stg.set_domain(cfg.storage_domain);
    if (asked("website_domain", !cfg.storage_website_domain.empty()))
        stg.set_website_domain(cfg.storage_website_domain);
    if (asked("notify_targets", !cfg.storage_notify_targets.empty()))
        stg.set_notify_targets(cfg.storage_notify_targets);
    if (asked("shares", !cfg.storage_shares.empty()))
        stg.set_shares(cfg.storage_shares);
    if (asked("clamav", !cfg.storage_clamav.empty()))
        stg.set_clamav(cfg.storage_clamav);
    if (asked("replication_targets", !cfg.storage_replication_targets.empty()))
        stg.set_replication_targets(cfg.storage_replication_targets);
    if (asked("tiers", !cfg.storage_tiers.empty()))
        stg.set_tiers_file(cfg.storage_tiers);
    if (asked("smb", !cfg.storage_smb.empty()))
        stg.set_smb(cfg.storage_smb);
    if (asked("nfs", !cfg.storage_nfs.empty()))
        stg.set_nfs(cfg.storage_nfs);
    if (asked("sftp", !cfg.storage_sftp.empty()))
        stg.set_sftp(cfg.storage_sftp);
    if (asked("ftp", !cfg.storage_ftp.empty()))
        stg.set_ftp(cfg.storage_ftp);
    if (asked("ftps", !cfg.storage_ftps.empty()))
        stg.set_ftps(cfg.storage_ftps);
    if (asked("federation", !cfg.storage_federation.empty()))
        stg.set_federation_file(cfg.storage_federation);
    if (asked("tls_offloaded", !cfg.storage_tls_offloaded.empty()))
        stg.set_tls_offloaded(cfg.storage_tls_offloaded);
    if (asked("nodes", !cfg.storage_nodes.empty()))
        stg.set_nodes_file(cfg.storage_nodes);
    if (asked("fsync", !cfg.storage_fsync.empty()))
        stg.set_fsync(cfg.storage_fsync);
    if (asked("sync", !cfg.storage_sync.empty()))
        stg.set_sync(cfg.storage_sync);
    if (asked("fsync_interval", cfg.storage_fsync_interval_secs > 0))
        stg.set_fsync_interval_secs(cfg.storage_fsync_interval_secs);
    if (asked("mpu_expire", cfg.storage_mpu_expire_secs > 0))
        stg.set_mpu_expire_secs(cfg.storage_mpu_expire_secs);
    if (asked("scrub", cfg.storage_scrub_secs > 0))
        stg.set_scrub_secs(cfg.storage_scrub_secs);
    if (asked("compress", cfg.storage_compress_secs > 0))
        stg.set_compress_secs(cfg.storage_compress_secs);
}

void apply_common_config(runtime_instance& rt, const runtime_config& cfg)
{
    // Guarded the way the worker's own list was, because a setter called with
    // an empty value would overwrite a default that means something.
    if (cfg.port > 0)                rt.set_port(cfg.port);
    if (!cfg.listen_path.empty())    rt.set_listen_path(cfg.listen_path);
    if (!cfg.bind_address.empty())   rt.set_bind_address(cfg.bind_address);
    if (!cfg.companion_path.empty()) rt.set_companion_path(cfg.companion_path);
    if (!cfg.group.empty())          rt.set_group(cfg.group);
    if (!cfg.log_file.empty())       rt.set_log_file(cfg.log_file);
    if (!cfg.write_file.empty())     rt.set_write_file(cfg.write_file);
    if (cfg.bash_output)             rt.set_bash_output(true);
    if (cfg.bash_prefix)             rt.set_bash_prefix(true);
    if (cfg.bash_timestamp)          rt.set_bash_timestamp(true);
    if (cfg.max_connections > 0)     rt.set_max_connections(cfg.max_connections);
    if (cfg.rate_limit > 0.0)        rt.set_rate_limit(cfg.rate_limit);
    if (cfg.global_rate_limit > 0.0) rt.set_global_rate_limit(cfg.global_rate_limit);
    if (cfg.idle_timeout > 0)        rt.set_idle_timeout(cfg.idle_timeout);
    if (!cfg.congestion.empty())     rt.set_congestion(cfg.congestion);
    if (!cfg.shield.empty())         rt.set_shield(cfg.shield);
    if (cfg.write_buffer > 0)        rt.set_write_buffer(cfg.write_buffer);
    if (cfg.read_buffer > 0)         rt.set_read_buffer(cfg.read_buffer);
    if (cfg.drain)                   rt.set_drain(true);
    if (cfg.lua_ffi)                 rt.set_lua_ffi(true);
    if (cfg.no_name_check)           rt.set_name_check(false);
    if (cfg.tls)                     rt.set_tls(true);
    if (!cfg.cert_path.empty())      rt.set_cert_path(cfg.cert_path);
    if (!cfg.key_path.empty())       rt.set_key_path(cfg.key_path);
    if (!cfg.acme_domains.empty())   rt.set_acme_domains(cfg.acme_domains);
    if (!cfg.acme_email.empty())     rt.set_acme_email(cfg.acme_email);
    if (!cfg.domains.empty())        rt.set_domains(cfg.domains);
    if (!cfg.ca_path.empty())        rt.set_ca_path(cfg.ca_path);
    if (!cfg.target.empty())         rt.set_target(cfg.target);
    if (!cfg.cache_name.empty())     rt.set_cache_name(cfg.cache_name);
    // Read by the daemon, which forks this many workers, and carried into the
    // worker so `inspect` describes the same runtime whichever side is asked.
    if (cfg.shards > 1)              rt.set_shards(cfg.shards);
    // Unconditional, unlike every other line here, because zero is shard 0 and
    // the guarded form would leave a restarted shard 0 holding whichever index
    // this object last had.
    rt.set_shard_index(cfg.shard_index);

    // The limits, put back to none too when the document names the field, so a refused edit is undone whole.
    if (cfg.memory_limit > 0 || cfg.has("memory"))
        rt.set_memory_limit(cfg.memory_limit);
    if (cfg.max_per_network > 0 || cfg.has("max_per_network"))
        rt.set_max_per_network(cfg.max_per_network);
    if (cfg.cpu_limit > 0 || cfg.has("cpu"))
        rt.set_cpu_limit(cfg.cpu_limit);

    // The ring request, recorded on the runtime so `stats` answers about what
    // was asked for, with applying it to an actual ring left to the caller.
    if (!cfg.cpus.empty())
    {
        cpu_set_spec spec;
        std::string  err;
        if (parse_cpu_set(cfg.cpus, spec, err))
            rt.set_cpus(spec);
    }
}

void apply_live_config(runtime_instance& rt, const runtime_config& cfg)
{
    // Unconditional, as the document is whole: an edit to 0 lifts the bound, where the guarded form kept the old one.
    rt.set_max_connections(cfg.max_connections);
    rt.set_max_per_network(cfg.max_per_network);
    rt.set_rate_limit(cfg.rate_limit);
    rt.set_global_rate_limit(cfg.global_rate_limit);
    rt.set_idle_timeout(cfg.idle_timeout);
    // The shield is asked on each accept and report, so an edit moves a serving runtime to another or to none.
    rt.set_shield(cfg.shield);
    if (cfg.write_buffer > 0)        rt.set_write_buffer(cfg.write_buffer);
    if (cfg.read_buffer > 0)         rt.set_read_buffer(cfg.read_buffer);

    // Unconditional, like backend_timeout below and for the same reason: the
    // only caller parses a whole document, so an absent write_file means the
    // operator cleared it, and a guarded form would make -w the one setting
    // that could be turned on and never off.  set_write_file() drops the old
    // descriptor when the path moves, so a live runtime follows the flag.
    rt.set_write_file(cfg.write_file);

    // Read by the gate at each handshake and each request, so the next stranger meets the edit.
    rt.set_name_check(!cfg.no_name_check);

    // A proxy's routing and mesh POLICY, which is every mesh field this worker
    // reads at the moment it uses it rather than at setup: a strategy is read
    // when a backend is picked, a deadline when a request is armed, a circuit
    // threshold when a failure is counted.  Those can move under a serving
    // proxy because nothing is built from them.
    //
    // What is NOT here is the other four, and each for the same reason in a
    // different place: --health-check arms a timer at setup and turning it on
    // has none to arm, and --client-ca/--client-cert/--client-key are the mTLS
    // context init_server() built before the first handshake.  `edit` refuses
    // those while the runtime is running rather than storing them quietly.
    if (rt.get_type() == runtime_proxy)
    {
        auto& prx = static_cast<proxy_instance&>(rt);
        prx.set_strategy(static_cast<proxy_strategy>(cfg.strategy));
        if (cfg.health_interval > 0)   prx.set_health_interval(cfg.health_interval);
        if (!cfg.health_path.empty())  prx.set_health_path(cfg.health_path);
        if (cfg.health_threshold > 0)  prx.set_health_threshold(cfg.health_threshold);
        if (cfg.circuit_threshold >= 0) prx.set_circuit_threshold(cfg.circuit_threshold);
        if (cfg.circuit_timeout > 0)   prx.set_circuit_timeout(cfg.circuit_timeout);
        // Unconditional, unlike the rest: zero is "no deadline" and is a
        // setting an operator can ask for, so the guarded form would make
        // `--backend-timeout 0` the one value that could not be edited.
        prx.set_backend_timeout(cfg.backend_timeout);
        if (cfg.retry_count >= 0)      prx.set_retry_count(cfg.retry_count);
        prx.set_retry_all(cfg.retry_all);
        // A FastCGI proxy's directories are read per request, the root reopened by set_root before it is used.
        if (!cfg.fcgi_root.empty())    prx.set_root(cfg.fcgi_root);
        prx.set_fastcgi_root(cfg.fcgi_remote_root);
        prx.set_index(cfg.fcgi_index);
        prx.set_compress(cfg.compress);
    }

    // A client opens or closes connections to match, which is the one change of shape a live runtime takes.
    if (rt.get_type() == runtime_client)
        static_cast<client_instance&>(rt).set_connections(static_cast<uint32_t>(std::max(cfg.connections, 1)));

    // A resolver takes what it reads after setup: its lists (compiled again when their flags change), the answer a
    // blocked name gets, the policy file, the query log's keep and the rate limit, each followed on its next tick.
    // Unconditional as write_file is: the document is whole, so an empty list is one the operator took away. What
    // it binds, listens on or sizes at start (ports, --recursion, --forward, --maxmemory, --logs) waits for a restart.
    if (rt.get_type() == runtime_dns)
    {
        auto& dns = static_cast<dns_instance&>(rt);
        dns.set_blocklist(cfg.dns_blocklist);
        dns.set_allowlist(cfg.dns_allowlist);
        dns.set_block_answer(cfg.dns_block_answer.empty() ? std::string_view("null")
                                                          : std::string_view(cfg.dns_block_answer));
        dns.set_policy(cfg.dns_policy);
        dns.set_logs_keep(cfg.dns_logs_keep);
        // Read at each transfer, so an edit is in force at the next.
        dns.set_keys_path(cfg.dns_keys);
    }

    // A mesh runtime's run reads these each time it needs them: a coordination its rules' file, how long a key holds
    // and whether a device waits for an admin; a node its interface's MTU and whether resolved is told.
    if (rt.get_type() == runtime_mesh)
    {
        auto& ms = static_cast<mesh_instance&>(rt);
        ms.set_acl(cfg.mesh_acl);
        ms.set_forward(cfg.mesh_forward);
        ms.set_dns(cfg.mesh_dns);
        ms.set_key_expiry(cfg.mesh_key_expiry);
        ms.set_device_approval(cfg.mesh_device_approval);
        if (cfg.mesh_mtu)
            ms.set_mtu(cfg.mesh_mtu);
        ms.set_no_dns(cfg.mesh_no_dns);
        // A node says a new name or new tags to its coordination with its next link, which it makes at once.
        ms.set_hostname(cfg.mesh_hostname);
        ms.set_tags(cfg.mesh_tags);
        // The node everything leaves through, chosen or let go while the node runs.
        if (!cfg.mesh_advertise_exit_node)
            ms.set_exit_node(cfg.mesh_exit_node);
        ms.set_exit_node_lan(cfg.mesh_exit_node_lan);
        // What a node offers as anycast is looked at each time its runtimes' health is.
        ms.set_anycast(cfg.mesh_anycast);
    }

    // A storage quota is read at each put, so it moves under a serving runtime; so does its share file, read whole
    // before it is taken (a wrong one leaves the shares in force).
    if (rt.get_type() == runtime_storage)
    {
        auto& stg = static_cast<storage_instance&>(rt);
        stg.set_max_bytes(cfg.storage_max_bytes);
        stg.set_shares(cfg.storage_shares);
    }

    // An idp reads at each passkey ceremony whether it must verify the user, and at each sign-in the providers it
    // offers, so an edit is in force at the next.
    if (rt.get_type() == runtime_idp)
    {
        static_cast<idp_instance&>(rt).set_user_verification(cfg.idp_user_verification);
        static_cast<idp_instance&>(rt).set_providers(cfg.idp_providers);
    }

    // sql's disk bound is taken at the database's next tick, so an edit moves it under a serving runtime.
    if (rt.get_type() == runtime_sql)
        static_cast<sql_instance&>(rt).set_max_bytes(cfg.sql_max_bytes);

    // The setters above write fields the hot paths do not read; this is what
    // makes them true for a runtime that is already serving.
    rt.refresh_cached_limits();
}

bool apply_server_config(server_instance& srv, const runtime_config& cfg, bool by_presence, std::string* refusal)
{
    const auto asked = [&](const char* key, bool otherwise) { return by_presence ? cfg.has(key) : otherwise; };
    if (asked("mode", true))
        srv.set_mode(static_cast<server_mode>(cfg.mode));
    if (asked("send_to", true) || (by_presence && cfg.has("master_forward")))
        srv.set_send_to(cfg.send_to);
    if (asked("udp", true))
        srv.set_udp(cfg.udp);
    if (asked("http_dir", !cfg.http_dir.empty()))
        srv.set_http_dir(cfg.http_dir);
    if (asked("http_cache", cfg.http_cache))
        srv.set_http_cache(cfg.http_cache);
    if (asked("compress", cfg.compress))
        srv.set_compress(cfg.compress);
    if (asked("no_inject", cfg.no_inject))
        srv.set_inject(!cfg.no_inject);
    if (asked("origins", !cfg.origins.empty()))
        srv.set_origins(cfg.origins);
    if (!cfg.master_pw.empty())
        srv.set_master_pw(cfg.master_pw);
    // A document that never names the list leaves it, since clearing it would end the server's upstream leg.
    if (!asked("upstreams", true))
        return true;
    // The list it had, put back when the new one is refused, so a refusal leaves the server as it was.
    std::vector<std::string> before;
    for (const auto& t : srv.get_upstream_targets())
        before.push_back(t.address);
    srv.clear_upstream_targets();
    for (const auto& u : cfg.upstreams)
    {
        if (srv.add_upstream_target(u))
            continue;
        if (refusal)
        {
            srv.clear_upstream_targets();
            for (const auto& b : before)
                if (!srv.add_upstream_target(b)) {}
            *refusal = server_instance::upstream_refusal(u);
            return false;
        }
        LOG_WARN(("dropping upstream \"" + u + "\" of " + std::string(srv.get_name()) +
                  ": the port is not a number between 1 and 65535").c_str());
    }
    return true;
}

void apply_client_config(client_instance& cli, const runtime_config& cfg, bool by_presence)
{
    if (!by_presence || cfg.has("mode"))
        cli.set_mode(static_cast<client_mode>(cfg.mode));
    if (!by_presence || cfg.has("udp"))
        cli.set_udp(cfg.udp);
    // `>= 0`, not `!= 0`, because -1 is disabled and 0 is infinite attempts, the spelling `--reconnect` produces
    // without a number.
    if (by_presence ? cfg.has("reconnect") : cfg.reconnect >= 0)
        cli.set_reconnect(cfg.reconnect);
    if (!by_presence || cfg.has("connections"))
        cli.set_connections(static_cast<uint32_t>(std::max(cfg.connections, 1)));
}

bool apply_typed_config(runtime_instance& rt, const runtime_config& cfg, bool by_presence, std::string* refusal)
{
    switch (rt.get_type())
    {
        case runtime_server:
            if (!apply_server_config(static_cast<server_instance&>(rt), cfg, by_presence, refusal))
                return false;
            break;
        case runtime_client:
            apply_client_config(static_cast<client_instance&>(rt), cfg, by_presence);
            break;
        case runtime_proxy:
            apply_proxy_config(static_cast<proxy_instance&>(rt), cfg, by_presence);
            break;

        case runtime_cache:
            apply_cache_config(static_cast<cache_instance&>(rt), cfg, by_presence);
            break;

        case runtime_storage:
            apply_storage_config(static_cast<storage_instance&>(rt), cfg, by_presence);
            break;

        case runtime_dns:
            apply_dns_config(static_cast<dns_instance&>(rt), cfg, by_presence);
            break;
        case runtime_sync:
            apply_sync_config(static_cast<sync_instance&>(rt), cfg, by_presence);
            break;
        case runtime_idp:
            apply_idp_config(static_cast<idp_instance&>(rt), cfg, by_presence);
            break;
        case runtime_db:
            apply_db_config(static_cast<db_instance&>(rt), cfg, by_presence);
            break;
        case runtime_mqtt:
            apply_mqtt_config(static_cast<mqtt_instance&>(rt), cfg, by_presence);
            break;
        case runtime_mail:
            apply_mail_config(static_cast<mail_instance&>(rt), cfg, by_presence);
            break;
        case runtime_tunnel:
            apply_tunnel_config(static_cast<tunnel_instance&>(rt), cfg, by_presence);
            break;
        case runtime_metrics:
            apply_metrics_config(static_cast<metrics_instance&>(rt), cfg, by_presence);
            break;
        case runtime_mcp:
            apply_mcp_config(static_cast<mcp_instance&>(rt), cfg, by_presence);
            break;
        case runtime_web:
            apply_web_config(static_cast<web_instance&>(rt), cfg, by_presence);
            break;
        case runtime_search:
            apply_search_config(static_cast<search_instance&>(rt), cfg, by_presence);
            break;
        case runtime_stream:
            apply_stream_config(static_cast<stream_instance&>(rt), cfg, by_presence);
            break;
        case runtime_mesh:
            apply_mesh_config(static_cast<mesh_instance&>(rt), cfg, by_presence);
            break;
        case runtime_sql:
            apply_sql_config(static_cast<sql_instance&>(rt), cfg, by_presence);
            break;
        case runtime_shield:
            apply_shield_config(static_cast<shield_instance&>(rt), cfg, by_presence);
            break;
    }

    // A no-op for the built-ins, and a registered type's fields must arrive however the config did; a document
    // that never names the object leaves it.
    if (!by_presence || cfg.has("extra"))
        rt.apply_config(cfg.extra);
    return true;
}
