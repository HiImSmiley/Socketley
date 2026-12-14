#include "idp_run.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/loop/turn_clock.h"
#include "idp_totp.h"
#include "idp_passkeys.h"
#include "../../shared/util/qr_code.h"

#include "../../shared/util/ascii.h"

#include <algorithm>
#include <thread>
#include <charconv>
#include <cstring>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "idp_instance.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/http/https_client.h"
#include "../../shared/util/settings.h"
#include "../../shared/crypto/ed25519.h"
#include "../../shared/crypto/jws.h"
#include "../../shared/crypto/ssh_cert.h"
#include "../../shared/util/logging.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/ipc/shard_target.h"
#include "../../shared/storage/storage_rpc.h"
#include "../../shared/crypto/password_hash.h"
#include "../../shared/crypto/scrypt.h"
#include "../storage/storage_ui_kit.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/http/status.h"
#include "../../shared/http/request_head.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/util/wall_clock.h"
#include "../../shared/net/shield_link.h"
#include "../../shared/http/cookie.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/der.h"
#include "../../shared/util/hex.h"
#include "../../shared/crypto/ntlm.h"
#include "../../shared/util/text_list.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/net/peer_address.h"

namespace socketley::idp
{

namespace
{

constexpr int64_t code_secs     = 60;
// The codes a shard keeps, those of one account not yet exchanged, and those of one account with the markers of the
// exchanged ones, which stay an hour.
constexpr size_t   max_codes      = 100000;
constexpr uint32_t max_codes_open = 64;
constexpr uint32_t max_codes_held = 1024;
// What a code may carry of the request that asked for it: a scope, a nonce and a PKCE challenge (RFC 7636 4.2's 128).
constexpr size_t max_scope_len = 1024, max_nonce_len = 255, max_challenge_len = 128;
constexpr int64_t device_secs   = 600;
constexpr int64_t device_poll_s = 5;
constexpr size_t  max_devices   = 10000;
// Device grants one address, or one IPv6 site, may have waiting at a shard.
constexpr uint32_t max_devices_from = 20;
constexpr std::string_view device_grant = "urn:ietf:params:oauth:grant-type:device_code";
constexpr int64_t token_secs    = 3600;
// How long a revoked drive password's sid stays signed out, past any storage's look at its SMB sessions.
constexpr int64_t drive_ended_secs = 86400;
constexpr int64_t refresh_secs  = 30 * 86400;
constexpr int64_t session_secs  = 12 * 3600;
constexpr int64_t remember_secs = 30 * 86400;
constexpr int64_t idle_secs     = 60;
constexpr size_t  max_head      = 16 * 1024;
constexpr size_t  max_body      = 16 * 1024;
constexpr size_t  max_conns     = 4096;
// What the endpoints a page's script calls say to every origin alike.
constexpr std::string_view any_origin = "Access-Control-Allow-Origin: *\r\n";
constexpr int     miss_limit    = 5;
// Failures at one IPv6 /48 before all of it is refused, sixteen /64s' worth, as a site is given 65536 of them.
constexpr int     network_limit = 16 * miss_limit;
// Failures at one account before each try waits, from 30 seconds to 5 minutes, and wrong codes likewise.
constexpr int     account_free  = idp_run::account_free_count;
constexpr size_t  mail_waiting_max = 64;
constexpr int     code_free     = 5;
// Wrong codes one password step may be followed by before it must be given again.
constexpr int     code_tries    = idp_run::code_tries_count;
constexpr int64_t known_secs    = 90 * 86400;
// The refresh token families an account keeps, the oldest given up past them: a field each, rt.<id> "<generation> <expires>".
constexpr size_t  max_families  = 32;
constexpr std::string_view family_prefix = "rt.";
// How long a sign-in buys SSH certificates for, refreshed tokens and all.
constexpr int64_t ssh_auth_secs = 12 * 3600;
// Why a change that waited on a field still holding a value was not made.
constexpr std::string_view changed_meanwhile = "the account changed meanwhile";
// Past the most sign-outs an account keeps, a sign-out ends all of its sessions instead.
constexpr size_t  max_signed_out = 32;

std::string peer_text(const sockaddr_storage& a)
{
    char buf[INET6_ADDRSTRLEN] = {};
    if (a.ss_family == AF_INET)
        ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(a).sin_addr, buf, sizeof buf);
    else if (a.ss_family == AF_INET6)
        ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6&>(a).sin6_addr, buf, sizeof buf);
    return buf;
}

std::string claim(const claims& c, std::string_view k)
{
    const auto it = c.find(k);
    return it == c.end() ? std::string() : it->second;
}

int64_t claim_int(const claims& c, std::string_view k)
{
    const std::string v = claim(c, k);
    int64_t out = 0;
    std::from_chars(v.data(), v.data() + v.size(), out);
    return out;
}

// A refresh token family's field read: the generation its newest token is, and when the family ends.
bool read_family(std::string_view v, uint64_t& generation, int64_t& expires)
{
    const size_t sp = v.find(' ');
    if (sp == std::string_view::npos)
        return false;
    const auto g = std::from_chars(v.data(), v.data() + sp, generation);
    const auto e = std::from_chars(v.data() + sp + 1, v.data() + v.size(), expires);
    return g.ec == std::errc{} && g.ptr == v.data() + sp && e.ec == std::errc{} && e.ptr == v.data() + v.size() &&
           generation > 0;
}

// The fields that remove `who`'s families that have ended, and its oldest past the most it keeps beside a new one.
field_list stale_families(const account& who, int64_t now)
{
    field_list out;
    std::vector<std::pair<int64_t, std::string>> live;
    for (const auto& [k, v] : who.fields)
    {
        if (!k.starts_with(family_prefix))
            continue;
        uint64_t g = 0;
        int64_t exp = 0;
        if (!read_family(v, g, exp) || exp <= now)
            out.emplace_back(k, "");
        else
            live.emplace_back(exp, k);
    }
    std::sort(live.begin(), live.end());
    for (size_t i = 0; i + max_families <= live.size(); ++i)
        out.emplace_back(live[i].second, "");
    return out;
}

// The fields that sign the session naming `sid` out until `exp`, those signed out before that have expired let go; for
// a session that names no sid it can be known by, every session ends instead.  Past the most an account keeps, every
// session ends as well, and the others' fields go, their tokens all older than the floor; but `sid`'s own is kept:
// what is given under it after the floor -- a code's first exchange answered once its family is written, a refresh
// taken in the same turn -- is newer than the floor, and only the field says it is revoked.
field_list sign_out_fields(const account& who, std::string_view sid, int64_t exp, int64_t now)
{
    field_list out;
    size_t live = 0;
    for (const auto& [k, v] : who.fields)
    {
        if (!k.starts_with(signed_out_prefix))
            continue;
        int64_t until = 0;
        std::from_chars(v.data(), v.data() + v.size(), until);
        if (until <= now)
            out.emplace_back(k, "");
        else
            ++live;
    }
    const bool named = !sid.empty() && sid.size() <= 32 && std::all_of(sid.begin(), sid.end(), [](char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    });
    if (named && live < max_signed_out)
    {
        out.emplace_back(std::string(signed_out_prefix) + std::string(sid), std::to_string(exp));
        return out;
    }
    out.clear();
    const std::string own = named ? std::string(signed_out_prefix) + std::string(sid) : std::string();
    for (const auto& [k, v] : who.fields)
        if (k.starts_with(signed_out_prefix) && k != own)
            out.emplace_back(k, "");
    if (named)
        out.emplace_back(own, std::to_string(exp));
    out.emplace_back("revoked_before", std::to_string(wall::now_ms()));
    return out;
}

}   // namespace

// Shared with idp_admin.cpp (declared in idp_run.h), so it reads the drive passwords and frames a notice as these do.
// An account's app passwords, a line each: label, hash and when it was made, apart by tabs.
std::vector<std::string> app_password_lines(std::string_view field)
{
    std::vector<std::string> out;
    for (std::string_view rest = field; !rest.empty();)
    {
        const size_t nl = rest.find('\n');
        if (const std::string_view l = rest.substr(0, nl); !l.empty())
            out.emplace_back(l);
        rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
    }
    return out;
}

// An account's drive passwords, a line each: label, device id, NT hash (hex) and when it was made and last used.
std::vector<drive_key> drive_keys_of(const account& a)
{
    std::vector<drive_key> out;
    for (const std::string& l : app_password_lines(a.field("drive_keys")))
    {
        drive_key k;
        size_t at = 0;
        std::vector<std::string_view> f;
        for (std::string_view rest = l; ; )
        {
            const size_t tab = rest.find('\t');
            f.push_back(rest.substr(0, tab));
            if (tab == std::string_view::npos)
                break;
            rest = rest.substr(tab + 1);
        }
        (void)at;
        if (f.size() < 4 || f[2].size() != 32)
            continue;
        k.label   = std::string(f[0]);
        k.id      = std::string(f[1]);
        k.nt_hash = std::string(f[2]);
        std::from_chars(f[3].data(), f[3].data() + f[3].size(), k.created);
        if (f.size() > 4)
            std::from_chars(f[4].data(), f[4].data() + f[4].size(), k.used);
        if (f.size() > 5)
            k.krb = std::string(f[5]);
        out.push_back(std::move(k));
    }
    return out;
}

std::string drive_keys_field(const std::vector<drive_key>& keys)
{
    std::string out;
    for (const drive_key& k : keys)
        out += k.label + "\t" + k.id + "\t" + k.nt_hash + "\t" + std::to_string(k.created) + "\t" +
               std::to_string(k.used) + (k.krb.empty() ? std::string() : "\t" + k.krb) + "\n";
    return out;
}

// Whether `lines` hold an app password labelled `label`.
bool has_app_password(const std::vector<std::string>& lines, std::string_view label)
{
    return std::any_of(lines.begin(), lines.end(),
                       [&](const std::string& l) { return std::string_view(l).substr(0, l.find('\t')) == label; });
}

// The storage interface's look, its sign-in card with the page's own forms in it, so a sign-in reads as one product.
std::string page(std::string_view title, std::string_view body)
{
    static const std::string head =
        "<style>" + std::string(socketley::storage::storage_ui_style()) +
        "body{overflow:auto}.page{position:relative;min-height:100%;display:flex;padding:16px}.page>.lcard{margin:auto}"
        ".lcard h2{margin:30px 0 4px;font-size:16px}.lcard form .btn{width:100%;justify-content:center;height:44px;"
        "margin-top:18px}.lcard .row{display:flex;align-items:center;gap:10px;margin-top:10px}.lcard .row .btn{width:"
        "auto;margin:0}.lcard .row span{flex:1}.lcard .acts{display:flex;gap:10px}.lcard a{color:var(--a1)}"
        ".lcard code{font-family:var(--mono);font-size:15px;letter-spacing:.06em}</style></head><body>"
        "<div id=\"aurora\"><i></i><i></i><i></i></div><div id=\"login\"><div class=\"orb o1\"></div><div "
        "class=\"orb o2\"></div><div class=\"orb o3\"></div></div><div class=\"page\"><main class=\"lcard\">"
        "<div class=\"logo\"><div class=\"mk\"><svg viewBox=\"0 0 24 24\"><path d=\"M7 5.5v13l11-6.5z\"/></svg>"
        "</div>socketley</div>";
    return "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" "
           "content=\"width=device-width,initial-scale=1\"><link rel=\"icon\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cdefs%3E%3ClinearGradient id='g' x2='1' y2='1'%3E%3Cstop stop-color='%23c084fc'/%3E%3Cstop offset='.55' stop-color='%23f472b6'/%3E%3Cstop offset='1' stop-color='%23fb923c'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='24' height='24' rx='6' fill='url(%23g)'/%3E%3Cpath d='M14.5 9.5a3 3 0 1 1-6 0 3 3 0 0 1 6 0zM13.6 11.8 18 16.2v2.3h-2.3v-1.6h-1.6v-1.6l-2-2' fill='none' stroke='%23fff' stroke-width='1.9' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E\"><title>" +
           html_escape(title) + "</title>" + head + std::string(body) + "</main></div></body></html>";
}

namespace
{

// The parameters an authorize request carries through the sign-in form, and nothing else.
constexpr std::string_view carried[] = {"client_id", "redirect_uri", "response_type", "scope", "state", "nonce",
                                        "code_challenge", "code_challenge_method", "resource", "rd"};

// The password checks of a batch out of the region, scrypt making them together.
void judge_checks(const shard_batch::region& r, const shard_batch::ref* qs, size_t k, bool* out)
{
    socketley::crypto::password_check asked[16];
    for (size_t i = 0; i < k; ++i)
        asked[i] = {shard_batch::key_of(r, qs[i]), shard_batch::value_of(r, qs[i])};
    socketley::crypto::password_matches_many({asked, k});
    for (size_t i = 0; i < k; ++i)
        out[i] = asked[i].matches;
}

// One scrypt holds 16 MiB and a thread makes up to four at once, so four threads are sixteen at most: with the region
// the shards share each shard's four only wait for the hashers of the slots, else the four are shared out.
unsigned hash_threads(uint32_t shards, uint32_t shard, bool slots)
{
    const unsigned all = std::clamp(event_loop::helper_cpu_count(), 1u, 4u);
    return slots ? all : std::max(1u, all / shards + (shard < all % shards ? 1u : 0u));
}

}   // namespace

std::span<const std::string_view> idp_run::carried_params()
{
    return carried;
}

idp_run::idp_run(idp_instance& owner, event_loop& loop)
    : m_owner(owner), m_loop(loop), m_io(loop, this), m_http(loop, this, owner, *this, max_conns),
      m_hash(hash_threads(std::max<uint32_t>(1, owner.get_shards()), owner.get_shard_index(), owner.hash_slots()))
{
}

idp_run::~idp_run()
{
    *m_alive = false;
    m_hashers_stop.store(true, std::memory_order_release);
    if (shard_batch::region* shared = m_owner.hash_checks(); shared && !m_hashers.empty())
        shard_batch::wake_hashers(*shared);
    for (std::thread& t : m_hashers)
        t.join();
    m_hash.stop();
    m_standing_pool.stop();
    m_fetch_pool.stop();
    m_upstream_pool.stop();
    m_loop.deregister_owner(this);
    if (m_key)
        EVP_PKEY_free(m_key);
    if (m_ssh_ca)
        EVP_PKEY_free(m_ssh_ca);
}

bool idp_run::start(std::string& why)
{
    m_shards = std::max<uint32_t>(1, m_owner.get_shards());
    m_shard = m_owner.get_shard_index();
    m_reader = m_shards > 1 && m_shard > 0;
    m_limits.share(m_owner.attempts_in_flight(), m_shard, m_shards);
    m_loop_bells = m_owner.hash_checks() && file_io::can_wait_word();
    m_issuer = m_owner.issuer();
    m_issuer_json = socketley::json::quote(m_issuer);
    m_cookie_domain = std::string(m_owner.get_cookie_domain());
    m_secure_cookie = m_issuer.starts_with("https://");
    passkey_setup();
    // The hasher of every slot whose number is this shard's modulo the shards, so each shard keeps a slot's table.
    if (shard_batch::region* shared = m_owner.hash_checks(); shared && m_hash.enabled() && m_hashers.empty())
        for (uint32_t i = m_shard; i < m_hash.threads(); i += m_shards)
        {
            m_hashers.emplace_back([shared, shard = m_shard, stop = &m_hashers_stop] {
                shard_batch::serve(*shared, shard, socketley::crypto::scrypt::max_batch, *stop, judge_checks);
            });
            ::pthread_setname_np(m_hashers.back().native_handle(), "idp-hasher");
        }

    std::string err;
    m_key = socketley::jws::load_or_make_key(idp_key_path(m_owner.get_name()), "the signing key", err);
    if (!m_key)
    {
        why = err;
        return false;
    }
    m_ssh_hours = m_owner.get_ssh_ca_hours();
    if (m_ssh_hours)
    {
        m_ssh_ca = socketley::ed25519::load_or_make(idp_ssh_ca_path(m_owner.get_name()), "the SSH CA key", err);
        if (!m_ssh_ca)
        {
            why = err;
            return false;
        }
        m_ssh_ca_blob = socketley::ssh::ed25519_blob(socketley::ed25519::public_raw(m_ssh_ca));
        m_ssh_ca_line = socketley::ssh::line_of(m_ssh_ca_blob, std::string(m_owner.get_name()) + "-ssh-ca");
        // Written at once, so a server whose RevokedKeys names it finds a list before the first revocation.
        if (!socketley::idp::update_ssh_certs(m_owner.get_name(), m_ssh_ca_blob, static_cast<uint64_t>(wall::now_sec()),
                                              [](auto&) {}, err))
        {
            why = err;
            return false;
        }
    }
    m_kid = socketley::jws::thumbprint(m_key);
    m_secret = token_secret(m_key);
    if (m_secret.empty())
    {
        why = "the signing key's private half cannot be read";
        return false;
    }
    const std::string pub = socketley::jws::jwk_of(m_key);
    m_jwk = pub.substr(0, pub.size() - 1) + ",\"kid\":" + socketley::json::quote(m_kid) + ",\"use\":\"sig\",\"alg\":\"ES256\"}";
    // The public half where a proxy of this daemon reads it, written whole so a reader never sees half of it, by
    // shard 0 alone, since every shard holds the same key.
    if (!m_reader)
    {
        const std::string path = idp_jwks_path(m_owner.get_name());
        const std::string doc = "{\"issuer\":" + socketley::json::quote(m_issuer) + ",\"keys\":[" + m_jwk + "]}\n";
        if (!replace_file(path, doc, durability::none, nullptr, 0644))
        {
            why = "the public key could not be written to " + path;
            return false;
        }
    }
    load_clients();
    if (!m_clients_error.empty())
    {
        why = m_clients_error;
        return false;
    }
    if (m_reader)
    {
        // Read on a thread, as every later reading is, so that freeing them on the standing thread after the next
        // compaction puts nothing in the loop's own heap, whose next large allocation would then sort it all out.
        account_store first;
        bool read = false;
        std::thread([&] { read = first.follow_open(idp_accounts_dir(m_owner.get_name()), why); }).join();
        if (!read)
            return false;
        m_accounts.take_followed(first);
    }
    else if (!m_accounts.open(idp_accounts_dir(m_owner.get_name()), why))
        return false;
    m_accounts.set_io(&m_io, &m_loop);
    // The people search's changes, only where it is kept: without --search-builtin no index is made, nor its backlog.
    // The change stream a search runtime follows is kept where --search names one, on the shard that writes, and
    // rests while --search-builtin is given; its numbers start at this start's microsecond, above any an earlier run
    // gave.
    const bool people = m_owner.get_search_builtin();
    if (!m_reader && !people && !m_owner.get_search_runtime().empty())
        m_feed = std::make_unique<account_feed>(m_accounts, static_cast<uint64_t>(wall::now_ms()) * 1000,
                                                [this](std::string_view id) { return online(id); });
    if (people || m_feed)
        m_accounts.on_change(
            [this, people](std::string_view id) {
                if (people)
                    m_people.changed(id);
                if (!m_feed)
                    return;
                m_feed->changed(id);
                // An account removed, or signed out everywhere, holds none of the sessions it held.
                const std::string key(id);
                if (m_sessions.count(key))
                {
                    const account* a = m_accounts.by_id(id);
                    int64_t before = 0;
                    if (a)
                    {
                        const std::string_view rb = a->field("revoked_before");
                        std::from_chars(rb.data(), rb.data() + rb.size(), before);
                    }
                    end_sessions(key, a ? before : INT64_MAX);
                }
            },
            [this, people] {
                if (people)
                    m_people.reload();
                if (m_feed)
                    m_feed->reload();
            });
    // The accounts' standing beside the key, before any session is signed, so a proxy never verifies one without it.
    if (!publish_standing())
    {
        why = "the accounts' standing could not be written to " + idp_standing_path(m_owner.get_name());
        return false;
    }
    publish_accounts();
    // Password hashes are made and checked off the loop, which an scrypt would hold for tens of milliseconds.
    m_loop.register_owner(this);
    m_hash.name("idp-hash");
    m_standing_pool.name("idp-standing");
    m_fetch_pool.name("idp-fetch");
    // Providers to sign in through are asked off the loop: their threads start with the first sign-in.
    m_upstream_pool.name("idp-upstream");
    m_upstream_attached = m_upstream_pool.attach(m_io);
    if (!m_hash.attach(m_io))
        m_hash.stop();
    m_standing_attached = m_standing_pool.attach(m_io);
    for (std::string_view rest = m_owner.get_resources(); !rest.empty();)
        if (const std::string r = canonical_resource(socketley::take_item(rest, ',')); !r.empty())
            m_resources.push_back(r);
    // Only a provider that gives tokens for a resource server takes applications known by their address.
    m_fetch_attached = !m_resources.empty() && m_fetch_pool.attach(m_io);

    m_http.bound_requests();
    if (!m_http.listen_tcp(m_owner.get_bind_address(), m_owner.effective_port(), m_shards > 1, false, why))
        return false;
    m_http.start_accepting();
    if (const uint16_t kp = m_owner.get_kerberos_port(); kp && !m_reader)
    {
        m_kdc = std::make_unique<kdc_service>(m_loop, this, m_owner, m_accounts);
        if (!m_kdc->start(m_owner.get_name(), m_owner.get_domains(), m_owner.get_bind_address(), kp, why))
        {
            why = "--kerberos " + std::to_string(kp) + ": " + why;
            return false;
        }
    }
    LOG_INFO(("idp " + std::string(m_owner.get_name()) + ": issuer " + m_issuer + ", " +
              std::to_string(m_accounts.size()) + " account(s), " + std::to_string(m_clients.size()) + " client(s)").c_str());
    return true;
}

void idp_run::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    // Answers to what this shard asked another are not wanted once it stops.
    if (auto* mgr = m_owner.get_runtime_manager())
        mgr->requests().drop_origin(this);
    m_crossed.clear();
    m_http.stop();
    if (m_kdc)
        m_kdc->stop();
    // The checks the loop waits for given up, and every wait on a bell woken, so the loop owes this shard nothing.
    if (shard_batch::region* shared = m_owner.hash_checks(); shared && m_loop_bells)
    {
        for (uint32_t i = 0; i < m_bells.size(); ++i)
            if (m_bells[i].waiting)
            {
                shard_batch::withdraw(*shared, {i, m_bells[i].gen});
                m_bells[i] = {};
            }
        m_bells_waiting = 0;
        for (shard_batch::cell& c : shared->cells)
        {
            c.bell.fetch_add(1, std::memory_order_seq_cst);
            shard_slots::futex_wake(c.bell, INT_MAX);
        }
    }
    // The hashing thread ends before the descriptor it wakes the loop through is closed.
    m_hash.retire(m_loop);
    m_standing_pool.retire(m_loop);
    m_fetch_pool.retire(m_loop);
    m_upstream_pool.retire(m_loop);
    m_upstream_waits.clear();
    m_fetching.clear();
    m_standing_waiters.clear();
    m_reload_waiters.clear();
    m_accounts.close();
}

bool idp_run::drained() const
{
    return m_loop.owner_drained(this);
}

std::string idp_run::kerberos_text() const
{
    return m_kdc ? m_kdc->describe(m_owner.get_kerberos_port(), m_owner.get_name()) : std::string();
}

void idp_run::on_loop_turn()
{
    m_http.on_loop_turn();
    if (!m_seen.empty())
    {
        auto seen = std::move(m_seen);
        m_seen.clear();
        for (const seen_one& x : seen)
            note_session(x.id, x.sid, x.exp_s, true);
    }
    if (!m_sessions.empty())
        sweep_sessions(wall::now_sec_coarse());
    if (m_kdc)
        m_kdc->on_loop_turn();
}

void idp_run::note_session(const std::string& id, const std::string& sid, int64_t exp_s, bool on)
{
    // Shard 0 keeps the presence with the stream; another shard tells it.
    if (m_reader)
    {
        shard_call c{shard_call::presence, id, {{"sid", sid}, {"on", on ? "1" : "0"}}, exp_s};
        cross(0, c, [](bool, std::string_view) {});
        return;
    }
    if (!m_feed)
        return;
    auto& held = m_sessions[id];
    const bool was = !held.empty();
    if (on)
        held[sid] = held_session{exp_s, wall::now_ms()};
    else
        held.erase(sid);
    const bool is = !held.empty();
    if (!is)
        m_sessions.erase(id);
    if (was != is)
        m_feed->presence(id, is);
}

void idp_run::end_sessions(const std::string& id, int64_t before_ms)
{
    const auto it = m_sessions.find(id);
    if (it == m_sessions.end())
        return;
    std::erase_if(it->second, [&](const auto& kv) { return kv.second.iat_ms < before_ms; });
    if (it->second.empty())
    {
        m_sessions.erase(it);
        if (m_feed)
            m_feed->presence(id, false);
    }
}

void idp_run::sweep_sessions(int64_t now_s)
{
    if (now_s == m_sessions_swept_s)
        return;
    m_sessions_swept_s = now_s;
    for (auto it = m_sessions.begin(); it != m_sessions.end();)
    {
        std::erase_if(it->second, [&](const auto& kv) { return kv.second.exp_s <= now_s; });
        if (!it->second.empty())
        {
            ++it;
            continue;
        }
        if (m_feed)
            m_feed->presence(it->first, false);
        it = m_sessions.erase(it);
    }
}

bool idp_run::online(std::string_view id) const
{
    return m_sessions.count(std::string(id)) > 0;
}

std::string idp_run::stats() const
{
    return "issuer:" + m_issuer + "\naccounts:" + std::to_string(m_accounts.size()) +
           "\nclients:" + std::to_string(m_clients.size()) + "\nsign_ins:" + std::to_string(m_c.sign_ins) +
           "\nsign_ins_refused:" + std::to_string(m_c.refused) + "\nsign_ins_barred:" + std::to_string(m_c.barred) +
           "\ncodes:" + std::to_string(m_c.codes) + "\ntokens:" + std::to_string(m_c.tokens) +
           "\nrefreshes:" + std::to_string(m_c.refreshes) + "\nuserinfo:" + std::to_string(m_c.userinfo) +
           "\npasskey_sign_ins:" + std::to_string(m_c.passkey_sign_ins) + "\npasskey_refused:" +
           std::to_string(m_c.passkey_refused) + "\npasskeys_made:" + std::to_string(m_c.passkeys_made) +
           "\npasskey_ceremonies:" + std::to_string(m_ceremonies.size()) +
           (m_resources.empty() ? std::string()
                                : "\nconsents:" + std::to_string(m_c.consents) +
                                      "\nclient_fetches:" + std::to_string(m_c.client_fetches) +
                                      "\nclient_fetch_failures:" + std::to_string(m_c.client_fetch_failures)) +
           (m_shards > 1 ? "\nshard:" + std::to_string(m_shard) + "/" + std::to_string(m_shards) +
                               "\nrole:" + (m_reader ? "reader" : "writer") + "\ncrossed:" + std::to_string(m_c.crossed) +
                               "\ncrossings_served:" + std::to_string(m_c.crossings_served) +
                               "\nreopened:" + std::to_string(m_c.reopened) +
                               "\nchecks_on_loop:" + std::to_string(m_checks_on_loop) +
                               "\nchecks_handed:" + std::to_string(m_checks_handed)
                         : std::string()) +
           (m_feed ? "\nfeed_calls:" + std::to_string(m_feed->calls()) + "\nfeed_seq:" + std::to_string(m_feed->seq())
                   : std::string()) +
           (m_clients_error.empty() ? std::string() : "\nclients_error:" + m_clients_error) +
           "\nhash_tables_bytes:" + std::to_string(socketley::crypto::scrypt::held_bytes()) + "\n" + latency_line();
}

std::string idp_run::latency_line() const
{
    std::string out;
    m_lat_sign_in.put(out, "sign_in_latency");
    return out;
}

// ─── Connections ────────────────────────────────────────────────────────────

void idp_run::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    if (file_io::owns_type(req->type))
    {
        m_io.on_cqe(cqe);
        return;
    }
    if (req == &m_tick_req)
    {
        m_tick_armed = false;
        tick();
        return;
    }
    if (m_kdc && m_kdc->on_cqe(req, cqe))
        return;
    m_http.on_cqe(req, cqe);
}

std::shared_ptr<socketley::http::server_conn> idp_run::make_conn()
{
    return std::make_shared_for_overwrite<conn>();
}

void idp_run::accepted(const std::shared_ptr<conn>&)
{
    arm_tick();
}

// Requests in order, one at a time: one whose answer waits on the storage holds those behind it.
void idp_run::serve(const std::shared_ptr<conn>& c)
{
    while (socketley::http::conn_server::takes_more(*c))
    {
        request rq;
        int refusal = 400;
        int r = take_request(*c, rq, refusal);
        if (r == 0)
            break;
        // --rate-limit and --global-rate-limit, asked of each whole request and answered 429.
        if (r > 0 && !m_owner.admit_request(c->peer))
        {
            r = -1;
            refusal = 429;
        }
        if (r < 0)
        {
            c->keep_alive = false;
            respond(c, refusal, "text/plain", refusal == 429 ? "rate limited\n" : "the request could not be read\n");
            break;
        }
        runtime_instance::stat_add(m_owner.m_stat_total_messages, 1);
        handle(c, rq);
    }
}

// Once a second while there is anything to look after: idle connections, codes to forget, failures to age; an
// idle provider is woken by nothing.
void idp_run::arm_tick()
{
    if (m_tick_armed || m_stopped)
        return;
    m_tick_req = io_request{};
    m_tick_req.owner = this;
    m_tick_req.type = op_timeout;
    m_tick_ts = {1, 0};
    m_tick_armed = m_loop.submit_timeout(&m_tick_ts, &m_tick_req);
}

void idp_run::tick()
{
    if (m_stopped)
        return;
    const int64_t now = wall::now_sec();
    m_http.sweep(now, idle_secs);
    // A code exchanged is kept as a marker of that until the access token it gave has expired too, so a second exchange
    // within it revokes what the first gave, and no longer.
    std::erase_if(m_codes, [&](const auto& kv) {
        if (kv.second.expires + (kv.second.used ? token_secs : 0) > now)
            return false;
        code_let_go(kv.second.sub, !kv.second.used, true);
        return true;
    });
    for (auto it = m_devices.begin(); it != m_devices.end();)
    {
        if (it->second.expires > now)
        {
            ++it;
            continue;
        }
        it = forget_device(it);
    }
    m_limits.age(now);
    expire_ceremonies(now);
    expire_flows(now);
    if (m_bells_waiting)
    {
        const auto at = std::chrono::steady_clock::now();
        for (uint32_t i = 0; i < m_bells.size(); ++i)
            if (m_bells[i].waiting && at - m_bells[i].posted_at > std::chrono::seconds(1))
                bell_hand_over(i);
    }
    if (!m_http.empty() || !m_codes.empty() || !m_limits.empty() || !m_devices.empty() || !m_ceremonies.empty() ||
        !m_flows.empty() || m_bells_waiting)
        arm_tick();
}

// ─── HTTP ───────────────────────────────────────────────────────────────────

int idp_run::take_request(conn& c, request& rq, int& refusal)
{
    socketley::http::request_view v;
    const int r = socketley::http::take_request(c, max_head, max_body, v, refusal,
                                                [&rq](std::string_view f, std::string_view value) {
        if (header_name_equals(f, "cookie", 6))
        {
            if (!rq.cookie.empty())
                rq.cookie += "; ";
            rq.cookie.append(value);
        }
        else if (header_name_equals(f, "authorization", 13))
            rq.authorization.assign(value);
        else if (header_name_equals(f, "x-forwarded-for", 15))
            rq.forwarded_for.assign(value);
        else if (header_name_equals(f, "origin", 6))
            rq.origin.assign(value);
        else if (header_name_equals(f, "referer", 7))
            rq.referer.assign(value);
        else if (header_name_equals(f, "sec-fetch-site", 14))
            rq.fetch_site.assign(value);
        else if (header_name_equals(f, "accept-encoding", 15))
            rq.gzip = rq.gzip || value.find("gzip") != std::string_view::npos;
        else if (header_name_equals(f, "x-idp-admin", 11))
            rq.admin_call = value == "1";
    }, [] { return true; });
    if (r <= 0)
        return r;
    rq.method.assign(v.method);
    rq.path.assign(v.path);
    rq.query.assign(v.query);
    rq.body.assign(c.in.view(v.head_len, v.body_len));
    c.in.consume(v.head_len + v.body_len);
    c.keep_alive = !v.close;
    return 1;
}

void idp_run::respond(const std::shared_ptr<conn>& c, int status, std::string_view type, std::string_view body,
                      std::string_view extra_headers)
{
    std::string& o = c->out;
    o += "HTTP/1.1 ";
    o += std::to_string(status);
    o += ' ';
    o += socketley::http::status_text(status);
    o += "\r\nContent-Type: ";
    o += type;
    o += "\r\nContent-Length: ";
    o += std::to_string(body.size());
    // Same-origin rather than no-referrer, under which a browser would post this provider's own forms as Origin: null.
    o += "\r\nCache-Control: no-store\r\nPragma: no-cache\r\nX-Content-Type-Options: nosniff\r\n"
         "Referrer-Policy: same-origin\r\n";
    if (type.starts_with("text/html"))
    {
        // The passkey pages' one script runs by its hash, and nothing else does.
        o += "X-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; script-src ";
        o += passkey_script_source();
        o += "; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'\r\n";
    }
    o += extra_headers;
    if (!c->keep_alive)
        o += "Connection: close\r\n";
    o += "\r\n";
    o += body;
}

void idp_run::redirect(const std::shared_ptr<conn>& c, std::string_view location, std::string_view extra_headers)
{
    // A control character in a Location would end the field and write headers of the caller's choosing.
    if (std::any_of(location.begin(), location.end(), [](char ch) { return static_cast<unsigned char>(ch) < 0x20 || ch == 0x7f; }))
    {
        respond(c, 400, "text/plain", "the return address is not one this provider sends to\n");
        return;
    }
    std::string h = "Location: " + std::string(location) + "\r\n" + std::string(extra_headers);
    respond(c, 302, "text/plain", "", h);
}

void idp_run::json_error(const std::shared_ptr<conn>& c, int status, std::string_view error,
                         std::string_view description, std::string_view extra_headers)
{
    respond(c, status, "application/json",
            "{\"error\":" + socketley::json::quote(error) + ",\"error_description\":" + socketley::json::quote(description) + "}",
            std::string(any_origin) + std::string(extra_headers));
}

void idp_run::handle(const std::shared_ptr<conn>& c, request& rq)
{
    // What shard 0 has written by now, so an answer here is as current as one it would give: one that reads the
    // accounts waits while they are read whole, and one that reads none, as the keys, does not.
    catch_up();
    const std::string_view p = rq.path;
    if (m_reloading && p != "/jwks" && !p.starts_with("/.well-known/") && p != "/ssh/ca.pub")
    {
        std::weak_ptr<conn> weak = c;
        c->waiting = true;
        m_reload_waiters.push_back([this, weak, rq]() mutable {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            cc->waiting = false;
            route(cc, rq);
            if (!cc->waiting)
                m_http.resume(cc);
        });
        return;
    }
    route(c, rq);
}

void idp_run::route(const std::shared_ptr<conn>& c, request& rq)
{
    // The clients file, looked at again at most once a second.
    if (const int64_t now = wall::now_sec(); now != m_clients_checked)
    {
        m_clients_checked = now;
        load_clients();
    }
    const std::string_view p = rq.path;
    const bool get = rq.method == "GET" || rq.method == "HEAD";
    const bool post = rq.method == "POST";
    if (rq.method == "OPTIONS")
    {
        // A browser's preflight for the endpoints a single-page client calls.
        respond(c, 200, "text/plain", "",
                std::string(any_origin) + "Access-Control-Allow-Methods: GET, POST\r\n"
                "Access-Control-Allow-Headers: Authorization, Content-Type\r\nAccess-Control-Max-Age: 600\r\n");
        return;
    }
    // A form that signs in or changes an account is taken only from this provider's pages, or a browser on another
    // site could post one and sign its visitor into an account of the site's choosing; a name under --cookie-domain is
    // another's page too, which the session cookie goes to all the same.
    if (post && (p == "/login" || p == "/authorize" || p == "/consent" || p == "/device" || p.starts_with("/account")) &&
        (rq.fetch_site.empty() ? !form_origin_allowed(rq.origin.empty() ? rq.referer : rq.origin, m_issuer, {})
                               : rq.fetch_site != "same-origin" && rq.fetch_site != "none"))
    {
        respond(c, 403, "text/plain", "a form posted from another site is not taken here\n");
        return;
    }
    if ((p == "/.well-known/openid-configuration" || p == "/.well-known/oauth-authorization-server") && get)
        discovery(c);
    else if (p == "/jwks" && get)
        jwks(c);
    else if ((p == "/authorize" || p == "/login") && get)
        authorize(c, rq);
    else if ((p == "/authorize" || p == "/login") && post)
        sign_in(c, rq);
    else if (p == "/token" && post)
        token(c, rq);
    else if (p == "/consent" && post)
        consent_post(c, rq);
    else if (p == "/device_authorization" && post)
        device_authorization(c, rq);
    else if (p == "/device" && get)
        device_page(c, rq, {}, {}, 200);
    else if (p == "/device" && post)
        device_post(c, rq);
    else if (p == "/ssh/ca.pub" && get)
        ssh_ca_pub(c);
    else if (p == "/ssh/user-cert" && post)
        ssh_user_cert(c, rq);
    else if (p == "/ssh/krl" && get)
        ssh_krl(c);
    else if (p == "/KdcProxy" && post)
        kdc_proxy(c, rq);
    else if (p == "/userinfo" && (get || post))
        userinfo(c, rq);
    else if (p == "/users" && get)
        users(c, rq, false);
    else if (p == "/groups" && get)
        users(c, rq, true);
    else if (p == "/logout" && (get || post))
        logout(c, rq);
    else if (p == "/" && get)
        home(c, rq);
    else if (p == "/admin" || p.starts_with("/admin/"))
        admin(c, rq);
    else if (p == "/account" && get)
        account_page(c, rq, {}, {}, 200);
    else if ((p == "/account" || p == "/account/everywhere") && post)
        account_post(c, rq);
    else if (p == "/account/password" && post)
        password_post(c, rq);
    else if ((p == "/account/totp" || p == "/account/app-password" || p == "/account/drive-password") && post)
        security_post(c, rq);
    else if (p == "/account/passkey" && post)
        passkey_post(c, rq);
    else if (p == "/account/provider" && post)
        provider_post(c, rq);
    // A provider's answer, a redirect's or Apple's form posted from its own site, which its flow's cookie binds.
    else if (p.starts_with("/callback/") && (get || post))
        upstream_callback(c, rq);
    else if (p == "/.well-known/openid-configuration" || p == "/.well-known/oauth-authorization-server" ||
             p == "/consent" || p == "/jwks" || p == "/authorize" || p == "/login" ||
             p == "/token" || p == "/userinfo" || p == "/users" || p == "/groups" || p == "/logout" || p == "/" || p.starts_with("/account") ||
             p == "/device" || p == "/device_authorization" || p == "/ssh/ca.pub" || p == "/ssh/user-cert" ||
             p == "/ssh/krl" || p == "/KdcProxy" || p.starts_with("/callback/"))
        respond(c, 405, "text/plain", "method not allowed\n");
    else
        respond(c, 404, "text/plain", "not found\n");
}

// ─── Discovery and keys ─────────────────────────────────────────────────────

void idp_run::discovery(const std::shared_ptr<conn>& c)
{
    const std::string& i = m_issuer;
    respond(c, 200, "application/json",
            "{\"issuer\":" + socketley::json::quote(i) + ",\"authorization_endpoint\":" + socketley::json::quote(i + "/authorize") +
                ",\"token_endpoint\":" + socketley::json::quote(i + "/token") + ",\"userinfo_endpoint\":" +
                socketley::json::quote(i + "/userinfo") + ",\"jwks_uri\":" + socketley::json::quote(i + "/jwks") +
                ",\"end_session_endpoint\":" + socketley::json::quote(i + "/logout") +
                ",\"device_authorization_endpoint\":" + socketley::json::quote(i + "/device_authorization") +
                ",\"response_types_supported\":[\"code\"],\"grant_types_supported\":[\"authorization_code\","
                "\"refresh_token\",\"urn:ietf:params:oauth:grant-type:device_code\",\"client_credentials\"],\"subject_types_supported\":[\"public\"],\"id_token_signing_alg_values_supported\":"
                "[\"ES256\"],\"scopes_supported\":[\"openid\",\"profile\",\"email\",\"offline_access\"],"
                "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\",\"client_secret_post\",\"none\"],"
                "\"code_challenge_methods_supported\":[\"S256\"],\"claims_supported\":[\"sub\",\"name\","
                "\"preferred_username\",\"email\",\"groups\"]" +
                // An application may name itself by the address of its metadata document where a token may be had
                // for a resource server.
                (m_resources.empty() ? std::string() : ",\"client_id_metadata_document_supported\":true") + "}",
            any_origin);
}

void idp_run::jwks(const std::shared_ptr<conn>& c)
{
    respond(c, 200, "application/json", "{\"keys\":[" + m_jwk + "]}", any_origin);
}

// ─── Clients ────────────────────────────────────────────────────────────────

void idp_run::load_clients()
{
    const std::string path(m_owner.get_clients());
    if (path.empty())
        return;
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0)
    {
        m_clients_error = "the clients file " + path + " cannot be read";
        if (m_clients_stamp)
            LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": " + m_clients_error +
                      "; the clients read before stay").c_str());
        return;
    }
    const socketley::file_stamp mtime = socketley::file_stamp::of(st);
    if (mtime == m_clients_stamp)
        return;
    std::string text;
    std::vector<client> fresh;
    std::string why;
    if (!socketley::read_whole_file(path, text) || !parse_clients(text, fresh, why))
    {
        m_clients_error = "the clients file " + path + ": " + (why.empty() ? "cannot be read" : why);
        // A file broken while running keeps the clients read before it, and says so once.
        if (m_clients_stamp)
            LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": " + m_clients_error +
                      "; the clients read before stay").c_str());
        m_clients_stamp = mtime;
        return;
    }
    m_clients = std::move(fresh);
    m_clients_error.clear();
    m_clients_stamp = mtime;
}

const client* idp_run::find_client(std::string_view id)
{
    for (const auto& c : m_clients)
        if (c.id == id)
            return &c;
    // Found at whatever age, since a sign-in under way was let begin with it; where one begins it is fetched again.
    if (const auto it = m_fetched.find(std::string(id)); it != m_fetched.end())
        return &it->second.cl;
    return nullptr;
}

bool idp_run::needs_fetch(std::string_view id) const
{
    if (!m_fetch_attached || !metadata_client_id(id))
        return false;
    const auto it = m_fetched.find(std::string(id));
    return it == m_fetched.end() || it->second.fresh_until <= wall::now_sec();
}

void idp_run::fetch_client(const std::shared_ptr<conn>& c, const std::string& id,
                           std::function<void(const std::shared_ptr<conn>&)> then)
{
    // A stranger may name any address, so the fetches at once are bounded, and one past the bound finds no client: 16
    // for the runtime, shared out over its shards, as each fetches apart.
    const size_t max_fetching = std::max<size_t>(1, 16 / std::max<uint32_t>(1, m_shards));
    if (!m_fetching.contains(id) && m_fetching.size() >= max_fetching)
    {
        ++m_c.client_fetch_failures;
        then(c);
        return;
    }
    std::weak_ptr<conn> weak = c;
    c->waiting = true;
    auto& waiting = m_fetching[id];
    waiting.push_back([this, weak, then = std::move(then)] {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        then(cc);
        if (!cc->waiting)
            m_http.resume(cc);
    });
    if (waiting.size() > 1)
        return;
    struct fetched
    {
        int status{0};
        std::string body, type, cache, why;
    };
    auto out = std::make_shared<fetched>();
    const char* ca = settings::text("SOCKETLEY_IDP_CLIENT_CA");
    const char* to = settings::text("SOCKETLEY_IDP_CLIENT_CONNECT");
    m_fetch_pool.submit(
        m_fetch_pool.next_lane(),
        [id, out, ca = std::string(ca ? ca : ""), to = std::string(to ? to : "")] {
            https_client::client cl;
            if (!cl.init(out->why, ca))
                return;
            if (!to.empty())
                cl.connect_to(to);
            // The address is a stranger's to name, so it is dialled only where it is public.
            cl.public_only(true);
            https_client::reply rep;
            // A document is a few hundred bytes; the draft has an authorization server read five kilobytes at most.
            if (!cl.request("GET", id, {}, {}, rep, out->why, 5, 5120, {{"Accept", "application/json"}}))
                return;
            out->status = rep.status;
            out->body = std::move(rep.body);
            out->type = rep.header("content-type");
            out->cache = rep.header("cache-control");
        },
        [this, id, out, alive = m_alive] {
            if (!*alive)
                return;
            client cl;
            std::string why = out->why;
            if (why.empty() && out->status != 200)
                why = "it answered " + std::to_string(out->status);
            else if (why.empty() && out->type.find("json") == std::string::npos)
                why = "it is no JSON";
            if (why.empty() && parse_client_metadata(id, out->body, cl, why))
            {
                constexpr size_t max_fetched = 1024;
                if (!m_fetched.contains(id) && m_fetched.size() >= max_fetched)
                    m_fetched.erase(std::min_element(m_fetched.begin(), m_fetched.end(), [](const auto& a, const auto& b) {
                        return a.second.fresh_until < b.second.fresh_until;
                    }));
                m_fetched[id] = fetched_client{std::move(cl), wall::now_sec() + metadata_keep_secs(out->cache)};
                m_fetch_said.erase(id);
                ++m_c.client_fetches;
            }
            else
            {
                // A document that no longer reads is no longer the application's word, so what was kept of it goes.
                m_fetched.erase(id);
                ++m_c.client_fetch_failures;
                if (m_fetch_said.size() < 64 && m_fetch_said.insert(id).second)
                    LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": the client metadata document " + id +
                              " is not taken: " + why).c_str());
            }
            auto waiters = std::move(m_fetching[id]);
            m_fetching.erase(id);
            for (auto& w : waiters)
                w();
        });
}

// ─── Sessions ───────────────────────────────────────────────────────────────

const account* idp_run::session_of(const request& rq, int64_t* auth_time, std::string* sid_out) const
{
    // Over HTTPS the provider's own sign-in is its host's __Host- cookie alone, which no other name can set; the
    // domain's skl_idp beside it is for the runtimes under --cookie-domain, and a page on any name under the domain can
    // add one of its own (an attacker's session, at a longer path the browser sends first) but not take ours away.
    // Over plain http, which is this machine alone, there is no such cookie and skl_idp is read.
    const std::string_view name = m_secure_cookie ? host_cookie_name : session_cookie_name;
    const int64_t now = wall::now_sec();
    const account* found = nullptr;
    int64_t found_auth = 0, found_exp = 0;
    std::string found_sid;
    bool two = false;
    // Every cookie of the name the request carries, since a browser sends one per domain and path it was set for; two
    // that name different accounts are one planted beside the other, and neither is taken.
    http::for_each_cookie(rq.cookie, name, [&](std::string_view v) {
        claims c;
        std::string why;
        if (!m_verified.verify(m_key, m_kid, "session+jwt", m_issuer, v, now, c, why) || claim(c, "aud") != "session")
            return false;
        const account* a = m_accounts.by_id(claim(c, "sub"));
        const std::string sid = claim(c, "sid");
        if (a && !a->disabled() && a->field("reset") != "1" && still_signed_in(*a, issued_ms(c)) &&
            (sid.empty() || a->field(std::string(signed_out_prefix) + sid).empty()))
        {
            if (found && found != a)
            {
                two = true;
                return true;
            }
            if (!found)
            {
                found_auth = claim_int(c, "auth_time");
                found_sid = sid;
                found_exp = claim_int(c, "exp");
            }
            found = a;
        }
        return false;
    });
    if (two)
        return nullptr;
    if (found && auth_time)
        *auth_time = found_auth;
    if (found && sid_out)
        *sid_out = found_sid;
    // A session in use is a presence, also one signed in before this run began.
    if (found && !found_sid.empty())
        seen_session(found->id, found_sid, found_exp);
    return found;
}

void idp_run::seen_session(const std::string& id, const std::string& sid, int64_t exp_s) const
{
    if (!m_feed && !m_reader)
        return;
    // Bounded: past it the sids are told again, which note_session() takes as what it already holds.
    if (m_seen_sids.size() > 100000)
        m_seen_sids.clear();
    if (m_seen_sids.insert(sid).second)
        m_seen.push_back({id, sid, exp_s});
}

std::string idp_run::session_cookie(const account& who, bool remember)
{
    const int64_t now = wall::now_sec();
    const int64_t life = remember ? remember_secs : session_secs;
    // Each session a presence while it lasts: online from here until it is signed out or expires.
    const std::string sid = socketley::random_hex(12);
    note_session(who.id, sid, now + life, true);
    m_seen_sids.insert(sid);
    // What a proxy or a storage verifying the cookie on its own needs: the id, the username, an e-mail this provider
    // vouches for and the admin bit.
    const std::string body = "\"iss\":" + m_issuer_json + ",\"aud\":\"session\",\"sub\":" +
                             socketley::json::quote(who.id) + ",\"preferred_username\":" + socketley::json::quote(who.username()) +
                             ",\"email\":" + socketley::json::quote(trusted_email(who)) + ",\"email_verified\":" +
                             (email_trusted(who) ? "true" : "false") + ",\"admin\":" +
                             (who.in_group("admins") ? "true" : "false") + ",\"iat\":" + std::to_string(now) +
                             ",\"iat_ms\":" + std::to_string(wall::now_ms()) +
                             ",\"auth_time\":" + std::to_string(now) + ",\"exp\":" + std::to_string(now + life) +
                             ",\"sid\":" + socketley::json::quote(sid);
    const std::string token = sign_token(m_key, m_kid, "session+jwt", body);
    const std::string max_age = remember ? "; Max-Age=" + std::to_string(life) : std::string();
    std::string h = "Set-Cookie: " + std::string(session_cookie_name) + "=" + token + "; Path=/; HttpOnly; SameSite=Lax" + max_age;
    if (m_secure_cookie)
        h += "; Secure";
    if (!m_cookie_domain.empty())
        h += "; Domain=" + m_cookie_domain;
    // The provider's own copy, of its host alone (see session_of).
    if (m_secure_cookie)
        h += "\r\nSet-Cookie: " + std::string(host_cookie_name) + "=" + token + "; Path=/; HttpOnly; SameSite=Lax; Secure" + max_age;
    // A browser given a session is one the account signed in on, which guesses at it from elsewhere do not hold up.
    return h + "\r\n" + known_cookie(who);
}

bool idp_run::still_signed_in(const account& who, int64_t issued)
{
    const std::string_view before = who.field("revoked_before");
    if (before.empty())
        return true;
    int64_t floor = 0;
    std::from_chars(before.data(), before.data() + before.size(), floor);
    return issued >= floor;
}

std::string idp_run::profile_claims(const account& who) const
{
    const std::string_view name = who.field("name").empty() ? who.username() : who.field("name");
    std::string out = ",\"name\":" + socketley::json::quote(name) + ",\"preferred_username\":" + socketley::json::quote(who.username());
    if (const std::string_view e = who.field("email"); !e.empty())
        out += ",\"email\":" + socketley::json::quote(e) + ",\"email_verified\":" + (email_trusted(who) ? "true" : "false");
    if (const std::string_view p = who.field("picture"); !p.empty())
        out += ",\"picture\":" + socketley::json::quote(p);
    std::string groups;
    std::string_view g = who.field("groups");
    while (!g.empty())
    {
        std::string_view one = http_trim_ows(take_item(g));
        if (one.empty())
            continue;
        if (!groups.empty())
            groups += ',';
        groups += socketley::json::quote(one);
    }
    if (!groups.empty())
        out += ",\"groups\":[" + groups + "]";
    return out;
}

bool idp_run::own_domain(std::string_view domain) const
{
    std::string_view cookie = m_cookie_domain;
    if (cookie.starts_with("."))
        cookie.remove_prefix(1);
    return socketley::ascii::iequals(domain, url_host(m_issuer)) || (!cookie.empty() && socketley::ascii::iequals(domain, cookie));
}

bool idp_run::email_trusted(const account& who) const
{
    const std::string_view e = who.field("email");
    if (e.empty() || !email_problem(e).empty())
        return false;
    if (who.field("email_verified") == "1")
        return true;
    const size_t at = e.find('@');
    return socketley::ascii::iequals(e.substr(0, at), who.username()) && own_domain(e.substr(at + 1));
}

std::string idp_run::self_email_problem(const account& who, std::string_view email) const
{
    if (std::string why = email_problem(email); !why.empty() || email.empty())
        return why;
    const size_t at = email.find('@');
    const std::string_view domain = email.substr(at + 1);
    // The name a mail runtime files the address under, its +tag aside.
    const std::string_view base = email.substr(0, std::min(at, email.find('+')));
    for (const account* a : m_accounts.by_email(email))
        if (a->id != who.id && email_trusted(*a))
            return "that address is another account's";
    bool served = own_domain(domain);
    // A domain an admin gave an address in is one a mail runtime here may serve.
    m_accounts.each([&](const account& a)
    {
        const std::string_view theirs = a.field("email");
        if (!served && a.id != who.id && socketley::ascii::iequals(theirs.substr(theirs.find('@') + 1), domain) &&
            email_trusted(a))
            served = true;
    });
    if (const account* a = served ? m_accounts.by_name(base) : nullptr; a && a->id != who.id)
        return "that address is another account's";
    return {};
}

std::string idp_run::clear_cookie() const
{
    std::string h = "Set-Cookie: " + std::string(session_cookie_name) + "=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0";
    if (m_secure_cookie)
        h += "; Secure";
    if (!m_cookie_domain.empty())
        h += "; Domain=" + m_cookie_domain;
    if (m_secure_cookie)
        h += "\r\nSet-Cookie: " + std::string(host_cookie_name) + "=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure";
    return h + "\r\n";
}

std::string idp_run::client_ip(const conn& c, const request& rq) const
{
    // Behind the entrance, a hop on this machine, the client is the last one it names.
    if (is_entrance_hop(c.peer))
        if (const std::string_view f = http_last_forwarded_hop(rq.forwarded_for); !f.empty())
            return std::string(f);
    return peer_text(c.peer);
}

bool idp_run::barred(const std::string& ip, int64_t now)
{
    const std::string net = network_key(ip);
    return m_limits.barred(address_key(ip), now, miss_limit) ||
           (!net.empty() && m_limits.barred(net, now, network_limit));
}

std::vector<std::string> idp_run::hold(const std::string& ip, const std::string& acct)
{
    std::vector<std::string> keys{address_key(ip), acct};
    if (std::string net = network_key(ip); !net.empty())
        keys.push_back(std::move(net));
    hold_keys(keys);
    return keys;
}

void idp_run::hold_keys(const std::vector<std::string>& keys)
{
    for (const auto& k : keys)
        m_limits.begin(k);
    // The other shards read the count in the region they share, else each is told.
    if (m_limits.shared())
        arm_tick();
    else
        tell_shards(shard_call::hold, keys);
}

void idp_run::release(const std::vector<std::string>& keys)
{
    for (const auto& k : keys)
        m_limits.end(k);
    if (!m_limits.shared())
        tell_shards(shard_call::let_go, keys);
}

void idp_run::tell_shards(shard_call::op_t op, const std::vector<std::string>& keys)
{
    // Not waited for, as the attempt is checked meanwhile and the word need only arrive before the next one does.
    const int64_t now = wall::now_sec();
    if (m_shards > 1 && !keys.empty())
    {
        const shard_call call = keyed_call(op, keys, now);
        for (uint32_t j = 0; j < m_shards; ++j)
            if (j != m_shard)
                if (!cross(j, call, [](bool, std::string_view) {})) {}
    }
    if (op == shard_call::hold)
        arm_tick();
}

std::string idp_run::known_cookie(const account& who) const
{
    const int64_t now = wall::now_sec();
    const std::string body = "\"iss\":" + m_issuer_json + ",\"aud\":\"known\",\"sub\":" + socketley::json::quote(who.id) +
                             ",\"iat\":" + std::to_string(now) + ",\"exp\":" + std::to_string(now + known_secs);
    // The provider's own host alone reads it, so it names no domain.
    std::string h = "Set-Cookie: " + std::string(known_cookie_name) + "=" + sign_secret_token(m_secret, "known+jwt", body) +
                    "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + std::to_string(known_secs);
    if (m_secure_cookie)
        h += "; Secure";
    return h + "\r\n";
}

bool idp_run::known_device(const request& rq, const account* who) const
{
    return who && http::for_each_cookie(rq.cookie, known_cookie_name, [&](std::string_view v) {
               claims c;
               std::string why;
               return verify_secret_token(m_secret, "known+jwt", m_issuer, v, wall::now_sec(), c, why) &&
                      claim(c, "aud") == "known" && claim(c, "sub") == who->id;
           });
}

std::string idp_run::account_key(const request& rq, std::string_view prefix, const account* who,
                                 std::string_view user) const
{
    if (known_device(rq, who))
        return std::string(prefix) + "known:" + who->id;
    std::string name(who ? who->username() : user);
    socketley::ascii::lower_in_place(name);
    return std::string(prefix) + "user:" + name;
}

void idp_run::missed(const std::string& ip, const std::string& acct, int64_t now, std::function<void()> then)
{
    const std::string own = address_key(ip);
    const bool was = m_limits.barred(own, now, miss_limit);
    std::vector<std::string> keys{own};
    if (std::string net = network_key(ip); !net.empty())
        keys.push_back(std::move(net));
    if (!acct.empty())
        keys.push_back(acct);
    count_failed(std::move(keys), now, std::move(then));
    // The failure that bars the address is told to the runtime's --shield, once.
    if (!was && m_limits.barred(own, now, miss_limit))
        m_owner.shield_link()->report_to(socketley::shield::reason::auth, ip);
}

void idp_run::count_failed(std::vector<std::string> keys, int64_t now, std::function<void()> then)
{
    for (const auto& k : keys)
        m_limits.failed(k, now);
    arm_tick();
    // Every shard bars the address, which would otherwise have five tries at each, and the failure is answered once
    // they all have, so the next try is barred wherever it lands.
    auto left = std::make_shared<uint32_t>(1);
    auto one = [left, then](bool, std::string_view)
    {
        if (--*left == 0)
            then();
    };
    if (m_shards > 1 && !keys.empty())
    {
        const shard_call call = keyed_call(shard_call::miss, keys, now);
        for (uint32_t j = 0; j < m_shards; ++j)
            if (j != m_shard)
            {
                ++*left;
                if (!cross(j, call, one))
                    --*left;
            }
    }
    one(true, {});
}

// ─── Authorize and sign in ──────────────────────────────────────────────────

const client* idp_run::checked_client(const std::shared_ptr<conn>& c, const params& p)
{
    const client* cl = find_client(param(p, "client_id"));
    const std::string_view back = param(p, "redirect_uri");
    // Without a known client and one of its own addresses there is nowhere safe to send an error, so it is shown.
    if (!cl || !cl->allows(back))
    {
        respond(c, 400, "text/html; charset=utf-8",
                page("Sign-in refused", "<h1>This sign-in cannot go on</h1><p class=\"mut\">The application asked "
                                        "with a client or a return address this provider does not know.</p>"));
        return nullptr;
    }
    const std::string sep = back.find('?') == std::string_view::npos ? "?" : "&";
    const std::string state = std::string(param(p, "state"));
    auto fail = [&](std::string_view error, std::string_view desc)
    {
        redirect(c, std::string(back) + sep + "error=" + url_encode(error) + "&error_description=" +
                        url_encode(desc) + (state.empty() ? "" : "&state=" + url_encode(state)));
    };
    if (param(p, "response_type") != "code")
    {
        fail("unsupported_response_type", "only the authorization code flow is served");
        return nullptr;
    }
    bool bad_resource = false;
    const std::string resource = requested_resource(p, bad_resource);
    // A token for a resource server is an OAuth grant, where a client that asks no scope is given openid.
    if (!has_scope(param(p, "scope"), "openid") && !(param(p, "scope").empty() && !resource.empty()))
    {
        fail("invalid_scope", "the scope must hold openid");
        return nullptr;
    }
    if (bad_resource)
    {
        fail("invalid_target", "the resource is not one this provider gives tokens for");
        return nullptr;
    }
    if (cl->metadata && resource.empty())
    {
        fail("invalid_target", "an application known by its address asks for a token for one of this provider's resources");
        return nullptr;
    }
    const std::string_view challenge = param(p, "code_challenge");
    if (!challenge.empty() && param(p, "code_challenge_method") != "S256")
    {
        fail("invalid_request", "only the S256 code challenge method is served");
        return nullptr;
    }
    if (cl->is_public() && challenge.empty())
    {
        fail("invalid_request", "a public client must send a PKCE code challenge");
        return nullptr;
    }
    return cl;
}

std::string idp_run::requested_resource(const params& p, bool& bad) const
{
    bad = false;
    std::string out;
    size_t named = 0;
    for (const auto& [k, v] : p)
        if (k == "resource")
        {
            ++named;
            out = canonical_resource(v);
            if (out.empty() || std::find(m_resources.begin(), m_resources.end(), out) == m_resources.end())
                bad = true;
        }
    // One token is for one resource server, so a request naming several is refused rather than given one of them.
    if (named > 1)
        bad = true;
    return bad ? std::string() : out;
}

void idp_run::login_page(const std::shared_ptr<conn>& c, const params& p, std::string_view error, int status,
                         const request* rq)
{
    std::string hidden;
    params kept;
    for (const auto name : carried)
        if (const std::string_view v = param(p, name); !v.empty())
        {
            hidden += "<input type=\"hidden\" name=\"" + std::string(name) + "\" value=\"" + html_escape(v) + "\">";
            kept.emplace_back(std::string(name), std::string(v));
        }
    // A passkey, chosen in the browser's list or its autofill of the username, where the page answers a request.
    std::string set_cookie;
    const std::string passkey = rq ? passkey_login_part(client_ip(*c, *rq), rq->cookie, kept, set_cookie) : std::string();
    // The domain the session cookie covers is what one sign-in opens, else the provider's own host.
    const std::string host = m_cookie_domain.empty() ? url_host(m_issuer) : m_cookie_domain;
    const std::string body =
        "<h1>Welcome back</h1><p class=\"mut\">Sign in to " + html_escape(host) + ".</p><form method=\"post\" id=\"lf\">" +
        hidden + "<label for=\"u\">User</label><input class=\"inp\" id=\"u\" type=\"text\" name=\"username\" "
        "autocomplete=\"username webauthn\" autofocus required value=\"" + html_escape(param(p, "username")) +
        "\"><label for=\"p\">Password</label><input class=\"inp\" id=\"p\" type=\"password\" name=\"password\" "
        "autocomplete=\"current-password\" required><label class=\"chk\"><input type=\"checkbox\" name=\"remember\" "
        "value=\"1\"> Stay signed in on this device</label>" +
        (error.empty() ? std::string() : "<p class=\"err\">" + html_escape(error) + "</p>") +
        "<button class=\"btn pri\" type=\"submit\">Sign in</button></form>" + passkey + providers_login_part(kept);
    respond(c, status, "text/html; charset=utf-8", page("Sign in", body), set_cookie);
}

// `n` bytes from the kernel's generator, for a key or an app password; empty where it gave none.
static std::string random_string(size_t n)
{
    std::string b(n, '\0');
    return socketley::random_bytes(b.data(), n) ? b : std::string();
}

void idp_run::code_page(const std::shared_ptr<conn>& c, const std::string& pending, std::string_view error, int status)
{
    // The code where the account has an authenticator app, a passkey where it has passkeys, or both.
    const auto it = m_pending.find(pending);
    const account* who = it == m_pending.end() ? nullptr : m_accounts.by_id(it->second.id);
    const bool code = !who || !who->field("totp").empty();
    const std::string passkey = it == m_pending.end() ? std::string() : passkey_step_part(it->second, pending);
    const std::string err = error.empty() ? std::string() : "<p class=\"err\">" + html_escape(error) + "</p>";
    std::string body;
    if (code)
        body = "<h1>Sign in</h1><p class=\"mut\">The code your authenticator app shows now.</p><form method=\"post\">"
               "<input type=\"hidden\" name=\"pending\" value=\"" + html_escape(pending) + "\"><label for=\"c\">Code</label>"
               "<input class=\"inp\" id=\"c\" type=\"text\" name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" "
               "pattern=\"[0-9 ]{6,7}\" autofocus required>" + err +
               "<button class=\"btn pri\" type=\"submit\">Sign in</button></form>" + passkey;
    else
        body = "<h1>Sign in</h1><p class=\"mut\">Now your passkey: your fingerprint, face, screen lock or security "
               "key.</p>" + err + passkey;
    respond(c, status, "text/html; charset=utf-8", page("Sign in", body));
}

void idp_run::check_code(const account& a, std::string_view code, std::function<void(bool)> then)
{
    std::string secret;
    const std::string was(a.field("totp_step"));
    uint64_t last = 0;
    std::from_chars(was.data(), was.data() + was.size(), last);
    const uint64_t step = base32_decode(a.field("totp"), secret) ? totp_step(secret, code, wall::now_sec(), last) : 0;
    if (!step)
    {
        then(false);
        return;
    }
    // Taken only while the step kept is the one read here, so the same code sent to two shards at once is taken once.
    update_account(a.id, {{"?totp_step", was}, {"totp_step", std::to_string(step)}},
                   [then = std::move(then)](bool ok, const std::string&) { then(ok); });
}

// A waiting sign-in is named by the shard that keeps it, as a code is, so its next step can find it from any shard.
std::string idp_run::pending_token() const
{
    const std::string hex = socketley::random_hex(24);
    return m_shards > 1 && !hex.empty() ? std::to_string(m_shard) + "." + hex : hex;
}

std::string idp_run::encode_pending(const pending_sign_in* e)
{
    socketley::bytes::writer w;
    w.flag(e);
    if (e)
    {
        w.bytes(e->id);
        w.flag(e->remember);
        w.flag(e->reset);
        w.u32(static_cast<uint32_t>(e->misses));
        w.u64(static_cast<uint64_t>(e->until_s));
        w.u32(static_cast<uint32_t>(e->p.size()));
        for (const auto& [k, v] : e->p)
        {
            w.bytes(k);
            w.bytes(v);
        }
        w.bytes(e->challenge);
    }
    return w.take();
}

bool idp_run::decode_pending(std::string_view in, bool& found, pending_sign_in& out)
{
    socketley::bytes::reader r(in);
    if (!r.flag(found))
        return false;
    if (!found)
        return true;
    uint32_t misses = 0, n = 0;
    uint64_t until = 0;
    if (!r.bytes(out.id, 256) || !r.flag(out.remember) || !r.flag(out.reset) || !r.u32(misses) || !r.u64(until) ||
        !r.u32(n) || n > 64)
        return false;
    out.misses = static_cast<int>(misses);
    out.until_s = static_cast<int64_t>(until);
    out.p.resize(n);
    for (auto& [k, v] : out.p)
        if (!r.bytes(k, 256) || !r.bytes(v, 8192))
            return false;
    return r.bytes(out.challenge, 64);
}

// A sign-in another shard keeps is taken from it whole, kept here under a token of this shard's, and the step run
// with that; true while it is being fetched, false for a token this shard keeps or one nobody can be asked for.
bool idp_run::take_pending(const std::shared_ptr<conn>& c, const request& rq, params& p, std::string_view field,
                           void (idp_run::*step)(const std::shared_ptr<conn>&, const request&, params))
{
    const std::string token(param(p, field));
    uint32_t keeper = m_shard;
    if (!code_shard(token, m_shards, keeper) || keeper == m_shard)
        return false;
    std::weak_ptr<conn> weak = c;
    const bool asked = cross(keeper, shard_call{shard_call::pending_take, token, {}, 0},
                             [this, weak, rq, p, field = std::string(field), step](bool answered,
                                                                                  std::string_view reply) mutable
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        bool found = false;
        pending_sign_in e;
        // Kept here under a token of this shard's, or, not found, under none: the step then finds nothing and says the
        // sign-in took too long. The old token would name the other shard again, and the step would ask it again, and
        // so on for ever.
        std::string here;
        if (answered && decode_pending(reply, found, e) && found && m_pending.size() < 10000)
            here = pending_token();
        if (!here.empty())
            m_pending[here] = std::move(e);
        for (auto& [k, v] : p)
            if (k == field)
                v = here;
        (this->*step)(cc, rq, std::move(p));
        if (!cc->waiting)
            m_http.resume(cc);
    });
    if (asked)
        c->waiting = true;
    return asked;
}

void idp_run::second_step(const std::shared_ptr<conn>& c, const request& rq, params p)
{
    if (take_pending(c, rq, p, "pending", &idp_run::second_step))
        return;
    const std::string token(param(p, "pending"));
    const std::string ip = client_ip(*c, rq);
    const auto it = m_pending.find(token);
    // A reset's token is no second step's: its code was asked for already.
    if (it == m_pending.end() || it->second.until_s < wall::now_sec() || it->second.reset)
    {
        if (it != m_pending.end())
            m_pending.erase(it);
        login_page(c, {}, "The sign-in took too long; sign in again.", 401, &rq);
        return;
    }
    const int64_t now = wall::now_sec();
    const account* a = m_accounts.by_id(it->second.id);
    if (!a || a->disabled())
    {
        m_pending.erase(it);
        login_page(c, {}, "The user or password is not right.", 401, &rq);
        return;
    }
    if (!known_device(rq, a) && barred(ip, now))
    {
        ++m_c.barred;
        login_page(c, it->second.p, "Too many failed sign-ins from here; try again in a quarter of an hour.", 429, &rq);
        return;
    }
    const std::string acct = account_key(rq, "code:", a, {});
    if (const int64_t wait = m_limits.wait(acct, now, code_free); wait > 0)
    {
        ++m_c.barred;
        code_page(c, token, "Too many wrong codes for this user; try again in " + std::to_string(wait) + " seconds.",
                  429);
        return;
    }
    // A passkey in place of the code.
    if (!param(p, "pk_client").empty())
    {
        passkey_second(c, rq, token, p);
        return;
    }
    std::weak_ptr<conn> weak = c;
    c->waiting = true;
    check_code(*a, param(p, "code"), [this, weak, token, ip, acct, now](bool right)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        // Looked up again, as another request may have ended it while the code was taken.
        const auto pit = m_pending.find(token);
        const account* who = pit == m_pending.end() ? nullptr : m_accounts.by_id(pit->second.id);
        if (!who)
        {
            cc->waiting = false;
            login_page(cc, {}, "The sign-in took too long; sign in again.", 401);
            m_http.resume(cc);
            return;
        }
        if (!right)
        {
            ++m_c.refused;
            // A few wrong codes end the sign-in, whose password must then be given again.
            const bool ended = ++pit->second.misses >= code_tries;
            const params back = pit->second.p;
            if (ended)
                m_pending.erase(pit);
            missed(ip, acct, now, [this, weak, token, ended, back] {
                auto c2 = weak.lock();
                if (!c2 || c2->dead)
                    return;
                c2->waiting = false;
                if (ended)
                    login_page(c2, back, "That code was wrong too many times; sign in again.", 401);
                else
                    code_page(c2, token, "That code is not the one the app shows.", 401);
                m_http.resume(c2);
            });
            return;
        }
        const params carried = pit->second.p;
        const bool remember = pit->second.remember;
        m_pending.erase(pit);
        cc->waiting = false;
        if (who->field("reset") == "1")
            reset_after_sign_in(cc, *who, carried, remember);
        else
        {
            signed_in(*who, ip, "with password and code");
            grant(cc, carried, *who, session_cookie(*who, remember));
        }
        m_http.resume(cc);
    });
}

void idp_run::reset_after_sign_in(const std::shared_ptr<conn>& c, const account& a, const params& p, bool remember)
{
    const int64_t now = wall::now_sec();
    std::erase_if(m_pending, [now](const auto& kv) { return kv.second.until_s < now; });
    if (m_pending.size() >= 10000)
    {
        login_page(c, p, "Too many sign-ins are waiting; try again in a minute.", 429);
        return;
    }
    const std::string token = pending_token();
    m_pending[token] = {a.id, remember, p, now + 600, true};
    reset_page(c, token, {}, 200);
}

void idp_run::authorize(const std::shared_ptr<conn>& c, const request& rq, bool fetched)
{
    const params p = parse_form(rq.query);
    const bool oauth = rq.path == "/authorize";
    if (const std::string id(param(p, "client_id")); oauth && !fetched && needs_fetch(id))
    {
        fetch_client(c, id, [this, rq](const std::shared_ptr<conn>& cc) { authorize(cc, rq, true); });
        return;
    }
    if (oauth)
    {
        if (!checked_client(c, p))
            return;
    }
    else if (const std::string_view rd = param(p, "rd"); !rd.empty() && !return_allowed(rd, m_issuer, m_cookie_domain))
    {
        respond(c, 400, "text/html; charset=utf-8",
                page("Sign-in refused", "<h1>This sign-in cannot go on</h1><p class=\"mut\">The page asked to "
                                        "return to an address outside this provider's domain.</p>"));
        return;
    }
    int64_t auth_time = 0;
    if (const account* who = param(p, "prompt") != "login" ? session_of(rq, &auth_time) : nullptr)
    {
        // The code says when the person signed in, not when the browser came back with the session.
        grant(c, p, *who, {}, auth_time);
        return;
    }
    login_page(c, p, {}, 200, &rq);
}

void idp_run::sign_in(const std::shared_ptr<conn>& c, const request& rq)
{
    params p = parse_form(rq.body);
    // The authorize parameters travel in the form; a POST to /authorize may also carry them in its query.
    for (auto& kv : parse_form(rq.query))
        if (param(p, kv.first).empty())
            p.push_back(std::move(kv));
    if (rq.path == "/authorize")
    {
        if (!checked_client(c, p))
            return;
    }
    else if (const std::string_view rd = param(p, "rd"); !rd.empty() && !return_allowed(rd, m_issuer, m_cookie_domain))
    {
        respond(c, 400, "text/plain", "the return address is outside this provider's domain\n");
        return;
    }
    // The code of the second step, for a sign-in whose password was right.
    if (!param(p, "pending").empty())
    {
        second_step(c, rq, std::move(p));
        return;
    }
    // A sign-in through another provider, sent there, or a code mailed.
    if (const std::string provider(param(p, "provider")); !provider.empty())
    {
        upstream_begin(c, rq, std::move(p), upstream_flow::sign_in, provider);
        return;
    }
    // A passkey's answer, or a username whose passkeys the browser is to be asked for.
    if (!param(p, "pk_ceremony").empty())
    {
        passkey_sign_in(c, rq, std::move(p));
        return;
    }
    if (param(p, "passkey") == "1" && !param(p, "username").empty() && param(p, "password").empty())
    {
        passkey_named_page(c, rq, std::move(p));
        return;
    }
    const std::string user(param(p, "username"));
    const std::string password(param(p, "password"));
    if (user.empty() || password.empty())
    {
        login_page(c, p, "Give your user and password.", 400, &rq);
        return;
    }
    const std::string ip = client_ip(*c, rq);
    const int64_t now = wall::now_sec();
    const account* who = m_accounts.by_name(user);
    // A browser the account signed in on is held to the account's own key alone, so others behind its address
    // failing do not lock it out.
    if (!known_device(rq, who) && barred(ip, now))
    {
        ++m_c.barred;
        login_page(c, p, "Too many failed sign-ins from here; try again in a quarter of an hour.", 429, &rq);
        return;
    }
    const std::string acct = account_key(rq, {}, who, user);
    if (const int64_t wait = m_limits.wait(acct, now, account_free); wait > 0)
    {
        ++m_c.barred;
        login_page(c, p, "Too many failed sign-ins as this user; try again in " + std::to_string(wait) + " seconds.",
                   429, &rq);
        return;
    }
    if (hashing_full())
    {
        login_page(c, p, "Too many sign-ins are being checked; try again in a moment.", 503, &rq);
        return;
    }
    // Counted while its hash is made, so many sent at once are each counted against those sent beside them.
    const std::vector<std::string> held = hold(ip, acct);
    std::weak_ptr<conn> weak = c;
    const bool remember = param(p, "remember") == "1";
    const uint64_t began = socketley::turn_clock::now_ns();
    c->waiting = true;
    check_password(who, password, [this, weak, p = std::move(p), ip, held, acct, user, remember, began, rq](bool ok)
    {
        release(held);
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        const account* a = m_accounts.by_name(user);
        if (!ok || !a || a->disabled())
        {
            ++m_c.refused;
            LOG_INFO(("idp " + std::string(m_owner.get_name()) + ": a sign-in as \"" + user + "\" from " + ip +
                      " was refused").c_str());
            missed(ip, acct, wall::now_sec(), [this, weak, p, began, rq]
            {
                auto c2 = weak.lock();
                if (!c2 || c2->dead)
                    return;
                m_lat_sign_in.observe(began, socketley::turn_clock::now_ns());
                c2->waiting = false;
                login_page(c2, p, "The user or password is not right.", 401, &rq);
                m_http.resume(c2);
            });
            return;
        }
        cc->waiting = false;
        m_lat_sign_in.observe(began, socketley::turn_clock::now_ns());
        // The code or passkey before a forced reset, so a password alone never sets a new one and signs in with it.
        if (two_step(*a))
        {
            // Its password right, the code is asked for, what the sign-in carries kept here five minutes.
            const int64_t now = wall::now_sec();
            std::erase_if(m_pending, [now](const auto& kv) { return kv.second.until_s < now; });
            if (m_pending.size() < 10000)
            {
                const std::string token = pending_token();
                m_pending[token] = {a->id, remember, p, now + 300};
                code_page(cc, token, {}, 200);
            }
            else
                login_page(cc, p, "Too many sign-ins are waiting for their code; try again in a minute.", 429);
        }
        else if (a->field("reset") == "1")
            reset_after_sign_in(cc, *a, p, remember);
        else
        {
            signed_in(*a, ip, "with password");
            grant(cc, p, *a, session_cookie(*a, remember));
        }
        m_http.resume(cc);
    });
}

void idp_run::check_password(const account* who, std::string_view password, std::function<void(bool)> then)
{
    // An unknown user or one without a password costs a hash all the same, so the time says nothing about who exists.
    const std::string hash(who && !who->field("password").empty() ? who->field("password") : no_account_hash);
    const bool real = who && !who->field("password").empty();
    check_hash(hash, real, password, std::move(then));
}

void idp_run::check_mail_password(const account* who, std::string password, std::function<void(bool)> then)
{
    // An app password a line: label, hash and when it was made, apart by tabs.
    std::vector<std::string> hashes;
    if (who)
        for (std::string_view rest = who->field("app_passwords"); !rest.empty();)
        {
            const size_t nl = rest.find('\n');
            const std::string_view line = rest.substr(0, nl);
            rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
            const size_t t1 = line.find('\t'), t2 = t1 == std::string_view::npos ? t1 : line.find('\t', t1 + 1);
            if (t2 != std::string_view::npos)
                hashes.emplace_back(line.substr(t1 + 1, t2 - t1 - 1));
        }
    const bool second = who && two_step(*who);
    auto list = std::make_shared<const std::vector<std::string>>(std::move(hashes));
    // With a second step on, a mail app signs in with an app password alone, as it has no code to give.
    if (second || !list->empty())
    {
        if (second)
        {
            if (list->empty())
                check_password(nullptr, password, [then](bool) { then(false); });
            else
                check_app_passwords(list, 0, std::move(password), std::move(then));
            return;
        }
        check_password(who, password, [this, list, password, then](bool ok) {
            if (ok)
                then(true);
            else
                check_app_passwords(list, 0, password, then);
        });
        return;
    }
    check_password(who, password, std::move(then));
}

void idp_run::check_app_passwords(std::shared_ptr<const std::vector<std::string>> hashes, size_t i, std::string password,
                                  std::function<void(bool)> then)
{
    if (i >= hashes->size())
        return then(false);
    const std::string hash = (*hashes)[i];
    check_hash(hash, true, password, [this, hashes, i, password, then](bool ok) {
        if (ok)
            then(true);
        else
            check_app_passwords(hashes, i + 1, password, then);
    });
}

void idp_run::check_hash(std::string hash, bool real, std::string_view password, std::function<void(bool)> then)
{
    if (!m_hash.enabled())
    {
        const bool ok = socketley::crypto::password_matches(hash, password);
        then(real && ok);
        return;
    }
    ++m_hashing;
    // With shards, the check waits in the region they share, answered in a batch by a hasher of any shard.
    const uint32_t shard = m_owner.get_shard_index();
    shard_batch::region* shared = m_owner.hash_checks();
    const shard_batch::ref own = shared ? shard_batch::post(*shared, shard, hash, password) : shard_batch::ref{};
    if (own && m_loop_bells)
    {
        bell_wait& b = m_bells[own.i];
        b.gen = own.gen;
        b.real = real;
        b.waiting = true;
        b.posted_at = std::chrono::steady_clock::now();
        b.then = std::move(then);
        ++m_bells_waiting;
        arm_tick();
        bell_step(own.i);
        return;
    }
    auto counted = [this, then = std::move(then)](bool ok)
    {
        --m_hashing;
        then(ok);
    };
    if (own)
    {
        auto yes = std::make_shared<bool>(false);
        m_hash.submit(m_hash.next_lane(), [shared, slots = m_owner.hash_slots(), own, pool = &m_hash, shard, yes] {
            *yes = shard_batch::await(*shared, *slots, own, pool->threads(), shard, socketley::crypto::scrypt::max_batch,
                                      judge_checks);
        }, [alive = m_alive, yes, real, counted = std::move(counted)] {
            if (*alive)
                counted(real && *yes);
        });
        return;
    }
    {
        std::lock_guard<std::mutex> g(m_checks->mu);
        m_checks->waiting.push_back({hash, std::string(password), real, std::move(counted)});
    }
    // A piece of work for each check, which takes whatever checks wait, so the thread that is free makes them together.
    m_hash.submit(m_hash.next_lane(), [checks = m_checks, pool = &m_hash, alive = m_alive, slots = m_owner.hash_slots(),
                                        shard = m_owner.get_shard_index()]
    {
        // The slot taken first, so the checks that come while another shard hashes join this batch.
        const shard_slots::held slot(slots, pool->threads(), shard);
        std::vector<password_checks::check> batch;
        {
            std::lock_guard<std::mutex> g(checks->mu);
            while (!checks->waiting.empty() && batch.size() < socketley::crypto::scrypt::max_batch)
            {
                batch.push_back(std::move(checks->waiting.front()));
                checks->waiting.pop_front();
            }
        }
        std::vector<socketley::crypto::password_check> asked;
        for (const auto& c : batch)
            asked.push_back({c.hash, c.password});
        socketley::crypto::password_matches_many(asked);
        for (size_t i = 0; i < batch.size(); ++i)
            pool->post_done([alive, then = std::move(batch[i].then), ok = batch[i].real && asked[i].matches] {
                if (*alive)
                    then(ok);
            });
    }, [] {});
}

static_assert(shard_batch::cell_count == 64, "m_bells holds the wait of each cell");

// The answer to the check posted in cell `i` taken once it has come, else the loop's wait on the cell's bell armed.
void idp_run::bell_step(uint32_t i)
{
    shard_batch::region& r = *m_owner.hash_checks();
    shard_batch::cell& c = r.cells[i];
    bell_wait& b = m_bells[i];
    const shard_batch::ref own{i, b.gen};
    for (;;)
    {
        // Read before the state, so a ring after it fails the wait at once.
        const uint32_t rung = c.bell.load(std::memory_order_acquire);
        const uint32_t st = shard_batch::state(r, own);
        if (st == shard_batch::st_yes || st == shard_batch::st_no || st == shard_batch::st_free)
        {
            c.asleep.store(0, std::memory_order_relaxed);
            if (st != shard_batch::st_free)
                shard_batch::give_back(r, own);
            ++m_checks_on_loop;
            auto then = std::move(b.then);
            const bool ok = b.real && st == shard_batch::st_yes;
            b = {};
            --m_bells_waiting;
            --m_hashing;
            then(ok);
            return;
        }
        c.asleep.store(1, std::memory_order_seq_cst);
        if (c.bell.load(std::memory_order_seq_cst) != rung)
            continue;
        // A wait outliving its check (handed over meanwhile, the cell posted again) finds another generation there.
        if (!m_io.wait_word(c.bell, rung, [this, i, gen = b.gen](int64_t) {
                if (m_bells[i].waiting && m_bells[i].gen == gen)
                    bell_step(i);
            }))
            bell_hand_over(i);
        return;
    }
}

// A check the loop waited a second for, or could not wait for, handed to a hashing thread as one without the ring.
void idp_run::bell_hand_over(uint32_t i)
{
    bell_wait& b = m_bells[i];
    const shard_batch::ref own{i, b.gen};
    auto yes = std::make_shared<bool>(false);
    ++m_checks_handed;
    m_hash.submit(m_hash.next_lane(), [shared = m_owner.hash_checks(), slots = m_owner.hash_slots(), own, pool = &m_hash,
                                        shard = m_shard, yes, at = b.posted_at] {
        *yes = shard_batch::await(*shared, *slots, own, pool->threads(), shard, socketley::crypto::scrypt::max_batch,
                                  judge_checks, at);
    }, [this, alive = m_alive, yes, real = b.real, then = std::move(b.then)] {
        if (!*alive)
            return;
        --m_hashing;
        then(real && *yes);
    });
    b = {};
    --m_bells_waiting;
}

void idp_run::hash_password(std::string_view password, std::function<void(std::string)> then)
{
    auto result = std::make_shared<std::string>();
    auto work = [pw = std::string(password), result, slots = m_owner.hash_slots(), pool = &m_hash,
                 shard = m_owner.get_shard_index()]
    {
        const shard_slots::held slot(slots, pool->threads(), shard);
        *result = socketley::crypto::password_hash(pw);
    };
    m_hash.submit(m_hash.next_lane(), std::move(work), [alive = m_alive, result, then = std::move(then)] {
        if (*alive)
            then(std::move(*result));
    });
}

void idp_run::grant(const std::shared_ptr<conn>& c, const params& p, const account& who, std::string_view set_cookie,
                    int64_t auth_time, bool consented)
{
    // A code goes only to one of the client's own addresses, whichever path the sign-in came by.
    const client* cl = nullptr;
    if (!param(p, "client_id").empty())
    {
        cl = checked_client(c, p);
        if (!cl)
            return;
    }
    // A sign-in for a page behind a proxy, or for this provider itself, rather than for a client.
    if (!cl)
    {
        // Checked here as well as where the sign-in began, since every path that signs someone in ends here.
        const std::string_view rd = param(p, "rd");
        redirect(c, rd.empty() || !return_allowed(rd, m_issuer, m_cookie_domain) ? std::string_view("/") : rd, set_cookie);
        return;
    }
    // An application nobody here registered is let in by the person it asks for, every time it asks.
    if (cl->metadata && !consented)
    {
        consent_page(c, p, who, *cl, set_cookie);
        return;
    }
    // The application is told at its own address, as every refusal after the client is known is.
    const auto refuse = [&](std::string_view error, std::string_view why) {
        const std::string_view back = param(p, "redirect_uri");
        const std::string_view state = param(p, "state");
        redirect(c, std::string(back) + (back.find('?') == std::string_view::npos ? "?" : "&") + "error=" + std::string(error) +
                        "&error_description=" + url_encode(why) + (state.empty() ? "" : "&state=" + url_encode(state)) +
                        "&iss=" + url_encode(m_issuer),
                 set_cookie);
    };
    // A code is kept a minute and its marker an hour, so what it carries and how many one account holds are bounded.
    if (param(p, "scope").size() > max_scope_len || param(p, "nonce").size() > max_nonce_len ||
        param(p, "code_challenge").size() > max_challenge_len)
    {
        refuse("invalid_request", "the scope, the nonce or the code challenge is longer than this provider takes");
        return;
    }
    if (const auto held = m_codes_of.find(who.id);
        m_codes.size() >= max_codes ||
        (held != m_codes_of.end() && (held->second.open >= max_codes_open || held->second.all >= max_codes_held)))
    {
        ++m_c.refused;
        refuse("temporarily_unavailable", "too many sign-ins of this account wait to be finished; try again in a minute");
        return;
    }
    bool bad_resource = false;
    code_entry e;
    e.client_id = cl->id;
    e.redirect.assign(param(p, "redirect_uri"));
    e.sub = who.id;
    e.nonce.assign(param(p, "nonce"));
    e.scope.assign(param(p, "scope").empty() ? std::string_view("openid") : param(p, "scope"));
    e.resource = requested_resource(p, bad_resource);
    e.challenge.assign(param(p, "code_challenge"));
    const int64_t now = wall::now_sec();
    e.auth_time = auth_time ? auth_time : now;
    e.issued_ms = wall::now_ms();
    e.expires = now + code_secs;
    // Named by the shard that keeps it, which the exchange is taken to.
    const std::string token = random_b64url(32);
    const std::string code = m_shards > 1 && !token.empty() ? std::to_string(m_shard) + "." + token : token;
    if (code.empty())
    {
        respond(c, 503, "text/plain", "no randomness for a code\n");
        return;
    }
    m_codes.emplace(code, std::move(e));
    codes_held& held = m_codes_of[who.id];
    ++held.open;
    ++held.all;
    ++m_c.codes;
    arm_tick();
    const std::string_view redirect_uri = param(p, "redirect_uri");
    const std::string_view state = param(p, "state");
    std::string to(redirect_uri);
    to += redirect_uri.find('?') == std::string_view::npos ? '?' : '&';
    to += "code=" + url_encode(code);
    if (!state.empty())
        to += "&state=" + url_encode(state);
    to += "&iss=" + url_encode(m_issuer);
    redirect(c, to, set_cookie);
}

void idp_run::consent_page(const std::shared_ptr<conn>& c, const params& p, const account& who, const client& cl,
                           std::string_view set_cookie)
{
    std::string hidden;
    for (const auto name : carried)
        if (const std::string_view v = param(p, name); !v.empty())
            hidden += "<input type=\"hidden\" name=\"" + std::string(name) + "\" value=\"" + html_escape(v) + "\">";
    const std::string_view back = param(p, "redirect_uri");
    const std::string back_host = url_host(back);
    const bool local = back.starts_with("http://") && socketley::idp::local_host(back_host);
    bool bad = false;
    const std::string resource = requested_resource(p, bad);
    // The name is the application's own word; the host of its address is the one thing about it that is checked.
    const std::string body =
        "<h1>Allow access?</h1><p><b>" + html_escape(cl.name) + "</b> of <b>" + html_escape(url_host(cl.id)) +
        "</b> asks to use <b>" + html_escape(resource) + "</b> as <b>" + html_escape(who.username()) + "</b>.</p>"
        "<p class=\"mut\">" +
        (local ? std::string("It hands what you allow to a program on this computer. Allow it only if you started it "
                             "yourself just now.")
               : "It hands what you allow to " + html_escape(back_host) + ".") +
        (has_scope(param(p, "scope"), "offline_access") ? " It stays signed in until you sign out everywhere." : "") +
        "</p><form method=\"post\" action=\"/consent\">" + hidden +
        "<div class=\"acts\"><button class=\"btn\" type=\"submit\" name=\"allow\" value=\"0\">Deny</button>"
        "<button class=\"btn pri\" type=\"submit\" name=\"allow\" value=\"1\">Allow</button></div></form>";
    respond(c, 200, "text/html; charset=utf-8", page("Allow access", body), set_cookie);
}

void idp_run::consent_post(const std::shared_ptr<conn>& c, const request& rq)
{
    const params p = parse_form(rq.body);
    int64_t auth_time = 0;
    const account* who = session_of(rq, &auth_time);
    if (!who)
    {
        respond(c, 400, "text/html; charset=utf-8",
                page("Sign-in ended", "<h1>This sign-in has ended</h1><p class=\"mut\">Start it again from the "
                                      "application.</p>"));
        return;
    }
    const client* cl = checked_client(c, p);
    if (!cl)
        return;
    if (param(p, "allow") != "1")
    {
        const std::string_view back = param(p, "redirect_uri");
        const std::string_view state = param(p, "state");
        redirect(c, std::string(back) + (back.find('?') == std::string_view::npos ? "?" : "&") +
                        "error=access_denied&error_description=" + url_encode("the person did not allow it") +
                        (state.empty() ? "" : "&state=" + url_encode(state)) + "&iss=" + url_encode(m_issuer));
        return;
    }
    ++m_c.consents;
    grant(c, p, *who, {}, auth_time, true);
}

// ─── Tokens ─────────────────────────────────────────────────────────────────

void idp_run::issue_tokens(const std::shared_ptr<conn>& c, const client& cl, const code_entry& e, const account& who)
{
    if (!has_scope(e.scope, "offline_access") && cl.is_public())
    {
        send_tokens(c, cl, e, who, {}, 0);
        return;
    }
    const int64_t now = wall::now_sec();
    // A code's family is its grant, which a second exchange of the code revokes.
    const std::string family = e.grant.empty() ? socketley::random_hex(8) : e.grant;
    if (family.empty())
    {
        json_error(c, 503, "temporarily_unavailable", "no randomness for a refresh token");
        return;
    }
    // The family is kept with the account before its first token is given, so every shard knows it; and only while
    // its grant was not revoked meanwhile by the code coming again, which shard 0 orders against this.
    field_list fields = stale_families(who, now);
    fields.emplace_back("?" + std::string(signed_out_prefix) + family, "");
    fields.emplace_back(std::string(family_prefix) + family, "1 " + std::to_string(now + refresh_secs));
    std::weak_ptr<conn> weak = c;
    c->waiting = true;
    update_account(who.id, std::move(fields),
                   [this, weak, client_id = cl.id, e, id = who.id, family](bool ok, const std::string& why)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        const client* again = find_client(client_id);
        const account* a = m_accounts.by_id(id);
        if (!ok && why == changed_meanwhile)
            json_error(cc, 400, "invalid_grant", "the code was used again meanwhile; what it gave is revoked");
        else if (!ok || !again || !a)
            json_error(cc, 503, "temporarily_unavailable", "the sign-in could not be kept; try again");
        else
            send_tokens(cc, *again, e, *a, family, 1);
        m_http.resume(cc);
    });
}

void idp_run::send_tokens(const std::shared_ptr<conn>& c, const client& cl, const code_entry& e, const account& who,
                          std::string_view family, uint64_t generation)
{
    const int64_t now = wall::now_sec();
    const std::string jti = random_b64url(32);
    const std::string profile = profile_claims(who);
    const std::string client_id = socketley::json::quote(cl.id);
    // An access token for a resource server names it, and is taken by no runtime that takes the client's own.
    const std::string aud = e.resource.empty() ? client_id : socketley::json::quote(e.resource);
    const std::string scope = socketley::json::quote(e.scope);
    const std::string exp = std::to_string(now + token_secs);
    std::string common;
    common.reserve(256);
    common.append("\"iss\":").append(m_issuer_json).append(",\"sub\":").append(socketley::json::quote(who.id));
    common.append(",\"iat\":").append(std::to_string(now)).append(",\"iat_ms\":").append(std::to_string(wall::now_ms()));
    common.append(",\"auth_time\":").append(std::to_string(e.auth_time));
    // Each token's claims made in the one string, the common ones first.
    std::string claims;
    claims.reserve(common.size() + profile.size() + 256);
    claims.assign(common).append(",\"aud\":").append(client_id).append(",\"exp\":").append(exp);
    if (!e.nonce.empty())
        claims.append(",\"nonce\":").append(socketley::json::quote(e.nonce));
    claims.append(profile);
    const std::string id_token = sign_token(m_key, m_kid, "JWT", claims);
    claims.assign(common).append(",\"aud\":").append(aud).append(",\"client_id\":").append(client_id);
    claims.append(",\"scope\":").append(scope).append(",\"jti\":\"").append(jti).append("\",\"exp\":").append(exp);
    // The grant it is of, by which it is revoked with the rest: its refresh family, or the code's own when it has none.
    if (const std::string_view sid = family.empty() ? std::string_view(e.grant) : family; !sid.empty())
        claims.append(",\"sid\":\"").append(sid).append("\"");
    claims.append(profile);
    // The admin bit a session cookie carries, so a runtime taking the token can tell an admin as it does from a cookie.
    claims.append(",\"admin\":").append(who.in_group("admins") ? "true" : "false");
    const std::string access = sign_token(m_key, m_kid, "at+jwt", claims);
    std::string refresh;
    if (!family.empty())
    {
        claims.assign(common).append(",\"aud\":\"refresh\",\"client_id\":").append(client_id);
        if (!e.resource.empty())
            claims.append(",\"resource\":").append(socketley::json::quote(e.resource));
        claims.append(",\"scope\":").append(scope).append(",\"fam\":\"").append(family).append("\",\"gen\":");
        claims.append(std::to_string(generation)).append(",\"exp\":").append(std::to_string(now + refresh_secs));
        refresh = sign_secret_token(m_secret, "refresh+jwt", claims);
    }
    // A token is base64url and dots, which a JSON string holds as they are.
    std::string body;
    body.reserve(access.size() + id_token.size() + refresh.size() + scope.size() + 128);
    body.append("{\"access_token\":\"").append(access).append("\",\"token_type\":\"Bearer\",\"expires_in\":");
    body.append(std::to_string(token_secs)).append(",\"id_token\":\"").append(id_token).append("\",\"scope\":");
    body.append(scope);
    if (!refresh.empty())
        body.append(",\"refresh_token\":\"").append(refresh).append("\"");
    body += '}';
    ++m_c.tokens;
    respond(c, 200, "application/json", body, any_origin);
}

void idp_run::service_token(const std::shared_ptr<conn>& c, const client& cl, const params& p)
{
    // Only a client that proved its secret, and one its line allows it, is a principal of its own (RFC 6749 4.4).
    if (cl.is_public())
    {
        json_error(c, 400, "unauthorized_client", "a public client has no credentials to sign in with");
        return;
    }
    if (!cl.service)
    {
        json_error(c, 400, "unauthorized_client", "the client may not use client_credentials; give it `service` in "
                                                  "--clients");
        return;
    }
    std::string aud = cl.id;
    if (const std::string_view asked = param(p, "resource"); !asked.empty())
    {
        aud = canonical_resource(asked);
        if (aud.empty() || std::find(m_resources.begin(), m_resources.end(), aud) == m_resources.end())
        {
            json_error(c, 400, "invalid_target", "the resource is not one this provider gives tokens for");
            return;
        }
    }
    const int64_t now = wall::now_sec();
    // A client line grants no scopes, so the token carries none, whatever was asked; the answer says so (RFC 6749 5.1).
    const std::string scope = "\"\"";
    std::string claims;
    claims.reserve(320);
    claims.append("\"iss\":").append(m_issuer_json).append(",\"sub\":").append(socketley::json::quote(std::string(service_prefix) + cl.id));
    claims.append(",\"iat\":").append(std::to_string(now)).append(",\"iat_ms\":").append(std::to_string(wall::now_ms()));
    claims.append(",\"aud\":").append(socketley::json::quote(aud)).append(",\"client_id\":").append(socketley::json::quote(cl.id));
    claims.append(",\"scope\":").append(scope).append(",\"jti\":\"").append(random_b64url(32));
    claims.append("\",\"exp\":").append(std::to_string(now + token_secs)).append(",\"admin\":false");
    const std::string access = sign_token(m_key, m_kid, "at+jwt", claims);
    ++m_c.tokens;
    respond(c, 200, "application/json",
            "{\"access_token\":\"" + access + "\",\"token_type\":\"Bearer\",\"expires_in\":" +
                std::to_string(token_secs) + ",\"scope\":" + scope + "}",
            any_origin);
}

const client* idp_run::requesting_client(const std::shared_ptr<conn>& c, const request& rq, const params& p)
{
    const std::string ip = client_ip(*c, rq);
    const int64_t now = wall::now_sec();
    // The client, by HTTP Basic or by the form, and a public one by its id alone.
    std::string id(param(p, "client_id")), secret(param(p, "client_secret"));
    bool basic = false;
    if (std::string_view cred; http_auth_credentials(rq.authorization, "basic", cred))
    {
        std::string decoded;
        if (base64::decode(cred, decoded))
            if (const size_t colon = decoded.find(':'); colon != std::string::npos)
            {
                // RFC 6749 2.3.1 form-encodes both halves before they are joined.
                const params half = parse_form("i=" + decoded.substr(0, colon) + "&s=" + decoded.substr(colon + 1));
                id.assign(param(half, "i"));
                secret.assign(param(half, "s"));
                basic = true;
            }
    }
    const client* cl = find_client(id);
    // Only a confidential client's secret can be guessed at, and its guesses bar that alone, so a page posting
    // here from a browser cannot lock its address out of signing in.
    const bool secret_asked = cl && !cl->is_public();
    const std::string secret_key = "secret:" + address_key(ip);
    if (secret_asked && m_limits.barred(secret_key, now, miss_limit))
    {
        ++m_c.barred;
        json_error(c, 429, "temporarily_unavailable", "too many wrong client secrets from here; try again in a "
                                                      "quarter of an hour");
        return nullptr;
    }
    const bool authenticated =
        cl && (cl->is_public() ? secret.empty() : crypto::secure_equal(secret, cl->secret));
    if (!authenticated)
    {
        if (secret_asked)
            count_failed({secret_key}, now, [] {});
        json_error(c, 401, "invalid_client", "the client is not known or its secret is not right",
                   basic ? "WWW-Authenticate: Basic realm=\"" + m_issuer + "\"\r\n" : std::string());
        return nullptr;
    }
    return cl;
}

void idp_run::token(const std::shared_ptr<conn>& c, const request& rq, bool fetched)
{
    const params p = parse_form(rq.body);
    if (const std::string id(param(p, "client_id")); !fetched && needs_fetch(id))
    {
        fetch_client(c, id, [this, rq](const std::shared_ptr<conn>& cc) { token(cc, rq, true); });
        return;
    }
    const client* cl = requesting_client(c, rq, p);
    if (!cl)
        return;
    const std::string_view grant = param(p, "grant_type");
    if (grant == "authorization_code")
    {
        const std::string code(param(p, "code"));
        uint32_t keeper = m_shard;
        if (code_shard(code, m_shards, keeper) && keeper != m_shard)
        {
            std::weak_ptr<conn> weak = c;
            const bool asked = cross(keeper, shard_call{shard_call::redeem, code, {{"client", cl->id}}, 0},
                                     [this, weak, p, client_id = cl->id](bool answered, std::string_view reply)
            {
                auto cc = weak.lock();
                if (!cc || cc->dead)
                    return;
                cc->waiting = false;
                code_use use = code_use::none;
                code_entry e;
                if (!answered || !decode_code(reply, use, e))
                    use = code_use::none;
                // The clients file may have been read again meanwhile, so the client is found again by its id.
                if (const client* again = find_client(client_id))
                    redeemed(cc, *again, p, use, e);
                else
                    json_error(cc, 401, "invalid_client", "the client is not known or its secret is not right");
                // Its tokens may wait on the refresh family being kept, which resumes the connection itself.
                if (!cc->waiting)
                    m_http.resume(cc);
            });
            if (asked)
                c->waiting = true;
            else
                json_error(c, 400, "invalid_grant", "the code is not known, was used, or has expired");
            return;
        }
        code_entry e;
        const code_use use = take_code(code, cl->id, e);
        redeemed(c, *cl, p, use, e);
        return;
    }
    if (grant == "refresh_token")
    {
        claims r;
        std::string why;
        if (!verify_secret_token(m_secret, "refresh+jwt", m_issuer, param(p, "refresh_token"), wall::now_sec(), r, why) ||
            claim(r, "aud") != "refresh" || claim(r, "client_id") != cl->id)
        {
            json_error(c, 400, "invalid_grant", "the refresh token is not one this client may use");
            return;
        }
        // The account is looked at again, so one removed, disabled, made to reset its password or signed out
        // everywhere since gets nothing.
        const account* who = m_accounts.by_id(claim(r, "sub"));
        if (!who || who->disabled() || who->field("reset") == "1" || !still_signed_in(*who, issued_ms(r)))
        {
            json_error(c, 400, "invalid_grant", "the account is no longer one that may sign in");
            return;
        }
        // A refresh is for the resource server its sign-in was, and for none this provider no longer serves.
        const std::string resource = claim(r, "resource");
        const std::string_view asked = param(p, "resource");
        if ((!asked.empty() && canonical_resource(asked) != resource) ||
            (!resource.empty() && std::find(m_resources.begin(), m_resources.end(), resource) == m_resources.end()))
        {
            json_error(c, 400, "invalid_target", "the resource is not the one the refresh token was given for");
            return;
        }
        refresh_grant(c, *cl, r, *who);
        return;
    }
    if (grant == device_grant)
    {
        device_token(c, *cl, std::string(param(p, "device_code")));
        return;
    }
    if (grant == "client_credentials")
    {
        service_token(c, *cl, p);
        return;
    }
    json_error(c, 400, "unsupported_grant_type",
               "only authorization_code, refresh_token, device_code and client_credentials are served");
}

void idp_run::refresh_grant(const std::shared_ptr<conn>& c, const client& cl, const claims& r, const account& who)
{
    const std::string family = claim(r, "fam");
    uint64_t generation = 0;
    const std::string g = claim(r, "gen");
    std::from_chars(g.data(), g.data() + g.size(), generation);
    const std::string field = std::string(family_prefix) + family;
    const std::string was(who.field(field));
    uint64_t newest = 0;
    int64_t expires = 0;
    const int64_t now = wall::now_sec();
    // A token of a family the account no longer keeps, or of none, as one given before families were, is spent.
    if (family.size() != 16 || !generation || !read_family(was, newest, expires) || expires <= now ||
        !who.field(std::string(signed_out_prefix) + family).empty())
    {
        json_error(c, 400, "invalid_grant", "the refresh token's sign-in has ended");
        return;
    }
    const std::string id = who.id, user(who.username());
    // One before the newest was used before, so whoever holds the newest may have stolen either: the family ends, and
    // with it every access token it gave, which carry the family as their sid -- the newest refresher's included, which
    // would otherwise be taken for its hour (RFC 9700 4.14.2).  As a code used again ends what it gave (revoke_grant).
    const auto reused = [this, id, user, field, family, client_id = cl.id](const std::shared_ptr<conn>& cc)
    {
        LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": a refresh token of \"" + user + "\" for " + client_id +
                  " came again after it was used; that sign-in is ended").c_str());
        field_list fields;
        if (const account* a = m_accounts.by_id(id))
        {
            const int64_t at = wall::now_sec();
            // Until the newest access token the family gave, one being sent just now included, has expired.
            fields = sign_out_fields(*a, family, at + token_secs + code_secs, at);
        }
        fields.emplace_back(field, "");
        std::weak_ptr<conn> w = cc;
        cc->waiting = true;
        // Answered once that is written, so a client told its token is spent finds the newest one spent as well.
        auto inside = std::make_shared<bool>(true);
        update_account(id, std::move(fields), [this, w, inside](bool, const std::string&)
        {
            auto c2 = w.lock();
            if (!c2 || c2->dead)
                return;
            c2->waiting = false;
            json_error(c2, 400, "invalid_grant", "the refresh token was used already; its sign-in has ended");
            if (!*inside)
                m_http.resume(c2);
        });
        *inside = false;
    };
    if (newest != generation)
    {
        reused(c);
        return;
    }
    code_entry e;
    e.sub = who.id;
    e.scope = claim(r, "scope");
    e.auth_time = claim_int(r, "auth_time");
    e.resource = claim(r, "resource");
    std::weak_ptr<conn> weak = c;
    c->waiting = true;
    // The next generation taken only while this one is still the newest, so the same token sent twice gets one.
    update_account(id, {{"?" + field, was}, {field, std::to_string(generation + 1) + " " + std::to_string(now + refresh_secs)}},
                   [this, weak, client_id = cl.id, e, id, family, generation, reused](bool ok, const std::string& why)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        const client* again = find_client(client_id);
        const account* a = m_accounts.by_id(id);
        if (!ok && why == changed_meanwhile)
        {
            // Resumed by the revocation once it is written, when it waits for that.
            reused(cc);
            if (cc->waiting)
                return;
        }
        else if (!ok || !again || !a)
            json_error(cc, 503, "temporarily_unavailable", "the refresh could not be kept; try again");
        else
        {
            ++m_c.refreshes;
            send_tokens(cc, *again, e, *a, family, generation + 1);
        }
        m_http.resume(cc);
    });
}

// ─── The SSH certificate authority ──────────────────────────────────────────

void idp_run::ssh_ca_pub(const std::shared_ptr<conn>& c)
{
    if (!m_ssh_ca)
    {
        respond(c, 404, "text/plain", "this provider signs no SSH certificates\n");
        return;
    }
    respond(c, 200, "text/plain", m_ssh_ca_line + "\n", any_origin);
}

void idp_run::kdc_proxy(const std::shared_ptr<conn>& c, request& rq)
{
    // MS-KKDCP 2.2.2: KDC-PROXY-MESSAGE ::= SEQUENCE { kerb-message [0] OCTET STRING, target-domain [1]
    // GeneralString OPTIONAL, dclocator-hint [2] INTEGER OPTIONAL }, the message behind its four-byte TCP length.
    if (!m_owner.get_kerberos_port())
    {
        respond(c, 404, "text/plain", "this provider runs no KDC (--kerberos)\n");
        return;
    }
    std::string_view in = rq.body, seq, field, kerb, realm;
    uint8_t tag = 0;
    bool ok = rq.body.size() <= 64 * 1024 && der::take(in, tag, seq) && tag == der::sequence && in.empty();
    while (ok && !seq.empty())
    {
        std::string_view inner;
        ok = der::take(seq, tag, field);
        if (!ok)
            break;
        if (tag == der::context(0))
            ok = der::take(field, tag, inner) && tag == der::octets && (kerb = inner, true);
        else if (tag == der::context(1))
            ok = der::take(field, tag, inner) && tag == 0x1B && (realm = inner, true);
    }
    uint32_t len = 0;
    if (ok && kerb.size() > 4)
        len = static_cast<uint32_t>(static_cast<uint8_t>(kerb[0])) << 24 | static_cast<uint32_t>(static_cast<uint8_t>(kerb[1])) << 16 |
              static_cast<uint32_t>(static_cast<uint8_t>(kerb[2])) << 8 | static_cast<uint8_t>(kerb[3]);
    if (!ok || kerb.size() <= 4 || len != kerb.size() - 4)
    {
        respond(c, 400, "text/plain", "not a KDC-PROXY-MESSAGE\n");
        return;
    }
    const std::string ours = socketley::idp::realm_of(m_owner.get_domains());
    if (!realm.empty() && realm != ours)
    {
        respond(c, 400, "text/plain", "this proxy serves the realm " + ours + " only\n");
        return;
    }
    const auto answer = [this, c](std::string_view reply)
    {
        if (reply.empty())
        {
            respond(c, 503, "text/plain", "the KDC gave no answer\n");
            return;
        }
        std::string framed;
        for (int i = 3; i >= 0; --i)
            framed += static_cast<char>((reply.size() >> (8 * i)) & 0xff);
        framed += reply;
        respond(c, 200, "application/kerberos",
                der::tlv(der::sequence, der::tlv(der::context(0), der::tlv(der::octets, framed))));
    };
    const std::string req(kerb.substr(4));
    if (m_kdc)
    {
        answer(m_kdc->answer(req));
        return;
    }
    // The KDC is shard 0's; the connection waits for its answer.
    std::weak_ptr<conn> weak = c;
    c->waiting = true;
    if (!cross(0, shard_call{shard_call::kdc, "kdc", {{"req", hex_encode(req)}}, 0},
               [this, weak](bool delivered, std::string_view reply)
               {
                   auto cc = weak.lock();
                   if (!cc || cc->dead)
                       return;
                   cc->waiting = false;
                   std::string out;
                   if (!delivered || !hex_decode(reply, out) || out.empty())
                       respond(cc, 503, "text/plain", "the KDC gave no answer\n");
                   else
                   {
                       std::string framed;
                       for (int i = 3; i >= 0; --i)
                           framed += static_cast<char>((out.size() >> (8 * i)) & 0xff);
                       framed += out;
                       respond(cc, 200, "application/kerberos",
                               der::tlv(der::sequence, der::tlv(der::context(0), der::tlv(der::octets, framed))));
                   }
                   if (!cc->waiting)
                       m_http.resume(cc);
               }))
    {
        c->waiting = false;
        respond(c, 503, "text/plain", "the KDC is not reachable\n");
    }
}

void idp_run::ssh_krl(const std::shared_ptr<conn>& c)
{
    std::string krl, why;
    if (!m_ssh_ca || !read_file(socketley::idp::ssh_krl_path(m_owner.get_name()), krl, {}, &why))
    {
        respond(c, 404, "text/plain", "this provider signs no SSH certificates\n");
        return;
    }
    respond(c, 200, "application/octet-stream", krl, any_origin);
}

int idp_run::revoke_ssh(const std::function<bool(const socketley::idp::issued_cert&)>& which, std::string& why)
{
    if (!m_ssh_ca)
        return 0;
    int n = 0;
    if (!socketley::idp::update_ssh_certs(m_owner.get_name(), m_ssh_ca_blob, static_cast<uint64_t>(wall::now_sec()),
                                          [&](auto& certs) {
                                              for (auto& c : certs)
                                                  if (!c.revoked && which(c))
                                                  {
                                                      c.revoked = true;
                                                      ++n;
                                                  }
                                          },
                                          why))
        return -1;
    return n;
}

std::vector<std::string> idp_run::ssh_principals(const account& who)
{
    std::vector<std::string> out{std::string(who.username())};
    std::string_view groups = who.field("groups");
    while (!groups.empty())
    {
        const std::string_view g = socketley::trim_blanks(take_item(groups));
        if (g == "admins")
            out.emplace_back("root");
        else if (g.starts_with("ssh:") && g.size() > 4)
            out.emplace_back(g.substr(4));
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

void idp_run::ssh_user_cert(const std::shared_ptr<conn>& c, const request& rq)
{
    if (!m_ssh_ca)
    {
        respond(c, 404, "text/plain", "this provider signs no SSH certificates\n");
        return;
    }
    std::string_view token;
    claims a;
    std::string why;
    const int64_t now = wall::now_sec();
    if (!http_auth_credentials(rq.authorization, "bearer", token) ||
        !m_verified.verify(m_key, m_kid, "at+jwt", m_issuer, token, now, a, why))
    {
        respond(c, 401, "text/plain", "a valid bearer access token is required\n",
                "WWW-Authenticate: Bearer error=\"invalid_token\"\r\n");
        return;
    }
    // A token a web application was given cannot be turned into a way onto the user's servers.
    const client* cl = find_client(claim(a, "client_id"));
    if (!cl || !cl->ssh)
    {
        respond(c, 403, "text/plain", "the token was given to a client that may not ask for SSH certificates\n");
        return;
    }
    const account* who = m_accounts.by_id(claim(a, "sub"));
    if (!who || who->disabled() || who->field("reset") == "1" || !still_signed_in(*who, issued_ms(a)) ||
        grant_revoked(*who, a))
    {
        respond(c, 403, "text/plain", "the account is no longer one that may sign in\n");
        return;
    }
    // A sign-in buys certificates for a while, so a refresh token alone does not go on buying them (RFC 9470).
    if (now - claim_int(a, "auth_time") > ssh_auth_secs)
    {
        respond(c, 401, "text/plain",
                "the sign-in is more than " + std::to_string(ssh_auth_secs / 3600) +
                    " hours old; sign in again with `socketley login`\n",
                "WWW-Authenticate: Bearer error=\"insufficient_user_authentication\", max_age=" +
                    std::to_string(ssh_auth_secs) + "\r\n");
        return;
    }
    socketley::ssh::public_key key;
    if (!socketley::ssh::parse_public_key(param(parse_form(rq.body), "public_key"), key, why))
    {
        respond(c, 400, "text/plain", "public_key: " + why + "\n");
        return;
    }
    socketley::ssh::cert_request req;
    req.subject_blob = key.blob;
    req.kind = socketley::ssh::cert_kind::user;
    req.serial = socketley::random_u64();
    req.key_id = std::string(who->username()) + "@" + url_host(m_issuer);
    req.principals = ssh_principals(*who);
    // Five minutes back, for a server whose clock is a little behind this one.
    req.valid_after = static_cast<uint64_t>(now - 300);
    req.valid_before = static_cast<uint64_t>(now + int64_t{m_ssh_hours} * 3600);
    req.extensions = socketley::ssh::default_user_extensions();
    const std::string cert = socketley::ssh::sign_cert(req, m_ssh_ca, why);
    if (cert.empty())
    {
        respond(c, 500, "text/plain", "the certificate could not be signed: " + why + "\n");
        return;
    }
    // Written down before it is handed over, as a certificate nobody can revoke is not one to give.
    if (!socketley::idp::update_ssh_certs(m_owner.get_name(), m_ssh_ca_blob, static_cast<uint64_t>(now),
                                          [&](auto& certs) { certs.push_back({req.serial, who->id, req.valid_before, false}); },
                                          why))
    {
        LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": " + why).c_str());
        respond(c, 503, "text/plain", "the certificate cannot be recorded now, so it is not given\n");
        return;
    }
    ++m_c.ssh_certs;
    std::string names;
    for (const auto& pr : req.principals)
        names += (names.empty() ? "" : ",") + pr;
    LOG_INFO(("idp " + std::string(m_owner.get_name()) + ": SSH certificate " + std::to_string(req.serial) + " for \"" +
              std::string(who->username()) + "\" as " + names + ", " + std::to_string(m_ssh_hours) + " h, key " +
              socketley::ssh::fingerprint(key.blob) + " from " + client_ip(*c, rq)).c_str());
    respond(c, 200, "text/plain", socketley::ssh::line_of(cert, key.comment.empty() ? req.key_id : key.comment) + "\n");
}

std::string idp_run::ssh_host_cert(std::string_view key_line, std::string_view names, uint32_t days)
{
    if (!m_ssh_ca)
        return "error: this provider signs no SSH certificates; give it --ssh-ca";
    socketley::ssh::public_key key;
    std::string why;
    if (!socketley::ssh::parse_public_key(key_line, key, why))
        return "error: " + why;
    socketley::ssh::cert_request req;
    req.subject_blob = key.blob;
    req.kind = socketley::ssh::cert_kind::host;
    req.serial = socketley::random_u64();
    while (!names.empty())
        if (const std::string_view n = socketley::trim_blanks(take_item(names)); !n.empty())
            req.principals.emplace_back(n);
    if (req.principals.empty())
        return "error: a host certificate names at least one host";
    req.key_id = req.principals.front();
    const int64_t now = wall::now_sec();
    req.valid_after = static_cast<uint64_t>(now - 300);
    req.valid_before = static_cast<uint64_t>(now + int64_t{days} * 86400);
    const std::string cert = socketley::ssh::sign_cert(req, m_ssh_ca, why);
    if (cert.empty())
        return "error: " + why;
    LOG_INFO(("idp " + std::string(m_owner.get_name()) + ": SSH host certificate " + std::to_string(req.serial) +
              " for " + std::string(req.key_id) + ", " + std::to_string(days) + " days, key " +
              socketley::ssh::fingerprint(key.blob)).c_str());
    return socketley::ssh::line_of(cert, req.key_id);
}

// ─── The device grant ───────────────────────────────────────────────────────

void idp_run::signed_in(const account& who, std::string_view ip, std::string_view how)
{
    ++m_c.sign_ins;
    LOG_INFO(("idp " + std::string(m_owner.get_name()) + ": \"" + std::string(who.username()) + "\" signed in " +
              std::string(how) + (ip.empty() ? std::string() : " from " + std::string(ip))).c_str());
}

void idp_run::device_authorization(const std::shared_ptr<conn>& c, const request& rq)
{
    const params p = parse_form(rq.body);
    const client* cl = requesting_client(c, rq, p);
    if (!cl)
        return;
    if (!cl->device)
    {
        json_error(c, 400, "unauthorized_client", "the client may not use the device grant; give it `device` in "
                                                  "--clients");
        return;
    }
    if (m_devices.size() >= max_devices)
    {
        json_error(c, 503, "temporarily_unavailable", "too many device sign-ins are waiting; try again in a minute");
        return;
    }
    // Asked for by anyone with no secret, so each address, or IPv6 site, may hold only a few of them.
    const std::string ip = client_ip(*c, rq);
    std::string from = network_key(ip);
    if (from.empty())
        from = address_key(ip);
    if (const auto f = m_devices_from.find(from); f != m_devices_from.end() && f->second >= max_devices_from)
    {
        ++m_c.barred;
        json_error(c, 429, "temporarily_unavailable", "too many device sign-ins are waiting from here; try again in a few "
                                                      "minutes");
        return;
    }
    // A user code this shard keeps, so whichever shard the person's browser reaches can ask the right one.
    std::string user_code, normal;
    for (int i = 0; i < 256; ++i)
    {
        std::string candidate = make_user_code();
        std::string n = normal_user_code(candidate);
        if (n.empty() || user_code_shard(n, m_shards) != m_shard || m_user_codes.contains(n))
            continue;
        user_code = std::move(candidate);
        normal = std::move(n);
        break;
    }
    const std::string token = random_b64url(32);
    const std::string device_code = m_shards > 1 && !token.empty() ? std::to_string(m_shard) + "." + token : token;
    if (user_code.empty() || token.empty())
    {
        json_error(c, 503, "temporarily_unavailable", "no randomness for a code");
        return;
    }
    const int64_t now = wall::now_sec();
    device_entry e;
    e.client_id = cl->id;
    e.scope.assign(param(p, "scope"));
    e.user_code = normal;
    e.expires = now + device_secs;
    e.next_poll = now;
    e.from = from;
    m_devices.emplace(device_code, std::move(e));
    m_user_codes.emplace(normal, device_code);
    ++m_devices_from[from];
    ++m_c.devices;
    arm_tick();
    const std::string page_url = m_issuer + "/device";
    respond(c, 200, "application/json",
            "{\"device_code\":" + socketley::json::quote(device_code) + ",\"user_code\":" +
                socketley::json::quote(user_code) + ",\"verification_uri\":" + socketley::json::quote(page_url) +
                ",\"verification_uri_complete\":" + socketley::json::quote(page_url + "?user_code=" + user_code) +
                ",\"expires_in\":" + std::to_string(device_secs) + ",\"interval\":" + std::to_string(device_poll_s) +
                "}",
            any_origin);
}

void idp_run::device_page(const std::shared_ptr<conn>& c, const request& rq, std::string_view note,
                          std::string_view error, int status)
{
    const account* who = session_of(rq);
    if (!who)
    {
        // Signed in first, and brought back here with the code the address carried.
        const std::string back = "/device" + (rq.query.empty() ? std::string() : "?" + rq.query);
        redirect(c, "/login?rd=" + url_encode(back));
        return;
    }
    const params q = parse_form(rq.method == "POST" ? rq.body : rq.query);
    const std::string_view name = who->field("name").empty() ? who->username() : who->field("name");
    std::string body = "<h1>Sign in a device</h1>";
    // A code the address carried is only filled in: what it allows is shown, and allowed, on the next page.
    if (!note.empty())
        body += "<p>" + html_escape(note) + "</p><p class=\"mut\">You can close this page.</p>";
    else
        body += "<p class=\"mut\">Signed in as <b>" + html_escape(name) +
                "</b>. Give the code a device of yours shows you right now; the next page says which application "
                "asks and what it may do before anything is allowed.</p><form method=\"post\" action=\"/device\">"
                "<label for=\"u\">Code</label><input class=\"inp\" id=\"u\" type=\"text\" name=\"user_code\" "
                "autocomplete=\"off\" autocapitalize=\"characters\" autofocus required value=\"" +
                html_escape(param(q, "user_code")) + "\">" +
                (error.empty() ? std::string() : "<p class=\"err\">" + html_escape(error) + "</p>") +
                "<button class=\"btn pri\" type=\"submit\" name=\"action\" value=\"look\">Continue</button></form>";
    respond(c, status, "text/html; charset=utf-8", page("Sign in a device", body));
}

bool idp_run::device_needs_proof(const device_entry& e) const
{
    const auto it = std::find_if(m_clients.begin(), m_clients.end(), [&](const client& cl) { return cl.id == e.client_id; });
    return m_ssh_ca && it != m_clients.end() && it->ssh;
}

void idp_run::device_confirm(const std::shared_ptr<conn>& c, const account& who, const std::string& user_code,
                             const device_entry& e, std::string_view error, int status)
{
    const std::string_view name = who.field("name").empty() ? who.username() : who.field("name");
    const std::string shown = user_code.size() == 8 ? user_code.substr(0, 4) + "-" + user_code.substr(4) : user_code;
    std::string body = "<h1>Allow this device?</h1><p class=\"mut\">Signed in as <b>" + html_escape(name) +
                       "</b>.</p><p>The application <b>" + html_escape(e.client_id) +
                       "</b> asks, for the device showing <code>" + html_escape(shown) + "</code>, to act as you" +
                       (has_scope(e.scope, "offline_access") ? " until you sign out everywhere" : " for an hour") +
                       ".</p>";
    const bool proof = device_needs_proof(e);
    if (proof)
    {
        const std::vector<std::string> as = ssh_principals(who);
        std::string names;
        for (size_t i = 0; i < as.size(); ++i)
            names += (i == 0 ? "" : i + 1 == as.size() ? " and " : ", ") + std::string("<b>") + html_escape(as[i]) + "</b>";
        body += "<p class=\"err\">It can also get SSH certificates for your servers, logging in to them as " + names +
                (who.in_group("admins") ? ", root being one: whoever holds the device has every server" : "") +
                ".</p>";
    }
    body += "<p class=\"mut\">Allow it only if you started this sign-in yourself, just now, on a device in front of "
            "you. If someone sent you this link or this code, refuse it.</p><form method=\"post\" action=\"/device\">"
            "<input type=\"hidden\" name=\"user_code\" value=\"" + html_escape(user_code) + "\">";
    if (proof)
        body += again_field(who, "pw", "to allow it");
    body += (error.empty() ? std::string() : "<p class=\"err\">" + html_escape(error) + "</p>") +
            "<div class=\"acts\"><button class=\"btn pri\" type=\"submit\" name=\"action\" value=\"allow\">Allow"
            "</button><button class=\"btn\" type=\"submit\" name=\"action\" value=\"deny\" formnovalidate>Refuse"
            "</button></div></form>";
    respond(c, status, "text/html; charset=utf-8", page("Allow this device?", body));
}

void idp_run::find_device(const std::string& normal, int64_t now, std::function<void(bool, const device_entry&)> then)
{
    const uint32_t keeper = user_code_shard(normal, m_shards);
    if (keeper == m_shard)
    {
        const auto u = m_user_codes.find(normal);
        const auto d = u == m_user_codes.end() ? m_devices.end() : m_devices.find(u->second);
        const bool found = d != m_devices.end() && d->second.expires > now && d->second.state == device_entry::pending;
        then(found, found ? d->second : device_entry{});
        return;
    }
    const bool asked = cross(keeper, shard_call{shard_call::device_peek, normal, {}, now},
                             [then](bool answered, std::string_view reply) {
        device_poll what = device_poll::gone;
        device_entry e;
        if (!answered || !decode_device(reply, what, e))
            what = device_poll::gone;
        then(what == device_poll::pending, e);
    });
    if (!asked)
        then(false, {});
}

void idp_run::decide_at(const std::string& normal, bool allow, const std::string& sub, int64_t now,
                        std::function<void(bool)> then)
{
    const uint32_t keeper = user_code_shard(normal, m_shards);
    if (keeper == m_shard)
    {
        then(decide_device(normal, allow, sub, now));
        return;
    }
    const bool asked = cross(keeper, shard_call{shard_call::device_decide, normal,
                                                {{"allow", allow ? "1" : "0"}, {"sub", sub}}, now},
                             [then](bool answered, std::string_view reply) {
        bool ok = false;
        std::string why;
        if (!answered || !decode_result(reply, ok, why))
            ok = false;
        then(ok);
    });
    if (!asked)
        then(false);
}

void idp_run::device_post(const std::shared_ptr<conn>& c, const request& rq)
{
    const account* who = session_of(rq);
    if (!who)
    {
        device_page(c, rq, {}, {}, 401);
        return;
    }
    const std::string ip = client_ip(*c, rq);
    const int64_t now = wall::now_sec();
    if (barred(ip, now))
    {
        ++m_c.barred;
        device_page(c, rq, {}, "Too many wrong codes from here; try again in a quarter of an hour.", 429);
        return;
    }
    const params p = parse_form(rq.body);
    const std::string normal = normal_user_code(param(p, "user_code"));
    const std::string action(param(p, "action"));
    const std::string id = who->id, user(who->username());
    std::weak_ptr<conn> weak = c;
    // The connection answered and let go on, once whatever it waited on is done.
    const auto done = [this](const std::shared_ptr<conn>& cc) {
        cc->waiting = false;
        m_http.resume(cc);
    };
    // A code that is no grant's counts like a wrong one.
    const auto unknown = [this, ip, now](const std::shared_ptr<conn>& cc, const request& r) {
        missed(ip, {}, now, [] {});
        device_page(cc, r, {}, "That code is not known or has expired.", 400);
    };
    if (normal.empty())
    {
        unknown(c, rq);
        return;
    }
    c->waiting = true;
    if (action == "deny")
    {
        decide_at(normal, false, id, now, [this, weak, rq, ip, user, unknown, done](bool ok) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (!ok)
                unknown(cc, rq);
            else
            {
                LOG_INFO(("idp " + std::string(m_owner.get_name()) + ": \"" + user + "\" refused a device sign-in from " + ip).c_str());
                device_page(cc, rq, "The device was refused.", {}, 200);
            }
            done(cc);
        });
        return;
    }
    find_device(normal, now, [this, weak, rq, p, normal, action, id, user, ip, now, unknown, done](
                                 bool found, const device_entry& e) {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        const account* me = m_accounts.by_id(id);
        if (!found || !me)
        {
            unknown(cc, rq);
            done(cc);
            return;
        }
        // Only a post from the page that said what it allows allows anything.
        if (action != "allow")
        {
            device_confirm(cc, *me, normal, e, {}, 200);
            done(cc);
            return;
        }
        const auto allow = [this, weak, rq, normal, id, user, ip, now, unknown, done] {
            decide_at(normal, true, id, now, [this, weak, rq, user, ip, unknown, done](bool ok) {
                auto c2 = weak.lock();
                if (!c2 || c2->dead)
                    return;
                if (!ok)
                    unknown(c2, rq);
                else
                {
                    LOG_INFO(("idp " + std::string(m_owner.get_name()) + ": \"" + user + "\" allowed a device sign-in from " + ip).c_str());
                    device_page(c2, rq, "The device is signed in.", {}, 200);
                }
                done(c2);
            });
        };
        if (!device_needs_proof(e))
        {
            allow();
            return;
        }
        // Proved again here, as approving it gives SSH certificates.
        prove_again(cc, rq, *me, p, [this, weak, id, normal, e, allow, done](int status, std::string_view why) {
            if (status == 0)
            {
                allow();
                return;
            }
            auto c2 = weak.lock();
            if (!c2 || c2->dead)
                return;
            if (const account* a = m_accounts.by_id(id))
                device_confirm(c2, *a, normal, e, why, status);
            else
                respond(c2, 401, "text/plain", "the account is no longer one that may sign in\n");
            done(c2);
        });
    });
}

void idp_run::prove_again(const std::shared_ptr<conn>& c, const request& rq, const account& who, const params& p,
                          std::function<void(int, std::string_view)> then)
{
    const std::string ip = client_ip(*c, rq);
    const int64_t now = wall::now_sec();
    const bool by_code = !who.field("totp").empty();
    // An account made by a provider, with neither a password nor a code: a fresh sign-in there, bound to this session.
    if (!by_code && who.field("password").empty())
    {
        if (proved(rq, who))
            then(0, {});
        else
            then(401, "Confirm it is you first, with a provider you linked, at the top of your account page.");
        return;
    }
    const std::string acct = account_key(rq, by_code ? "code:" : "", &who, {});
    if (!known_device(rq, &who) && barred(ip, now))
    {
        ++m_c.barred;
        then(429, "Too many failed tries from here; try again in a quarter of an hour.");
        return;
    }
    if (const int64_t wait = m_limits.wait(acct, now, by_code ? code_free : account_free); wait > 0)
    {
        ++m_c.barred;
        then(429, "Too many failed tries as this user; try again in " + std::to_string(wait) + " seconds.");
        return;
    }
    // A wrong answer is answered once every shard counts it.
    const auto wrong = [this, ip, acct, now, then](std::string_view why) {
        missed(ip, acct, now, [then, text = std::string(why)] { then(401, text); });
    };
    if (by_code)
    {
        check_code(who, param(p, "code"), [then, wrong](bool right) {
            if (right)
                then(0, {});
            else
                wrong("That code is not the one the app shows.");
        });
        return;
    }
    if (hashing_full())
    {
        then(503, "Too many sign-ins are being checked; try again in a moment.");
        return;
    }
    const std::vector<std::string> held = hold(ip, acct);
    check_password(&who, param(p, "password"), [this, held, then, wrong](bool right) {
        release(held);
        if (right)
            then(0, {});
        else
            wrong("The password is not right.");
    });
}

bool idp_run::decide_device(const std::string& user_code, bool allow, const std::string& sub, int64_t at)
{
    const auto u = m_user_codes.find(user_code);
    if (u == m_user_codes.end())
        return false;
    const auto d = m_devices.find(u->second);
    if (d == m_devices.end() || d->second.expires <= at || d->second.state != device_entry::pending)
        return false;
    d->second.state = allow ? device_entry::approved : device_entry::denied;
    d->second.sub = sub;
    d->second.auth_time = at;
    d->second.issued_ms = wall::now_ms();
    // A decided code is decided once, and no second person can take it over.
    m_user_codes.erase(u);
    return true;
}

device_poll idp_run::poll_device(const std::string& device_code, std::string_view client_id, int64_t now,
                                 device_entry& out)
{
    const auto it = m_devices.find(device_code);
    if (it == m_devices.end() || it->second.client_id != client_id)
        return device_poll::gone;
    device_entry& e = it->second;
    if (e.expires <= now)
    {
        forget_device(it);
        return device_poll::gone;
    }
    if (e.state == device_entry::pending)
    {
        // RFC 8628 3.5: a client that asks too often is told to slow down, and waits five seconds longer each time.
        if (now < e.next_poll)
        {
            e.next_poll += device_poll_s;
            return device_poll::slow_down;
        }
        e.next_poll = now + device_poll_s;
        return device_poll::pending;
    }
    out = e;
    const device_poll what = e.state == device_entry::approved ? device_poll::approved : device_poll::denied;
    forget_device(it);
    return what;
}

idp_run::device_map::iterator idp_run::forget_device(device_map::iterator it)
{
    // Its user code only while it is still this grant's, as one decided gives it up for another to take.
    if (const auto u = m_user_codes.find(it->second.user_code); u != m_user_codes.end() && u->second == it->first)
        m_user_codes.erase(u);
    if (const auto f = m_devices_from.find(it->second.from); f != m_devices_from.end() && --f->second == 0)
        m_devices_from.erase(f);
    return m_devices.erase(it);
}

void idp_run::device_token(const std::shared_ptr<conn>& c, const client& cl, std::string device_code)
{
    const int64_t now = wall::now_sec();
    uint32_t keeper = m_shard;
    if (!code_shard(device_code, m_shards, keeper) || keeper == m_shard)
    {
        device_entry e;
        const device_poll what = poll_device(device_code, cl.id, now, e);
        device_answered(c, cl, what, e);
        return;
    }
    std::weak_ptr<conn> weak = c;
    const bool asked = cross(keeper, shard_call{shard_call::device_ask, device_code, {{"client_id", cl.id}}, now},
                             [this, weak, client_id = cl.id](bool answered, std::string_view reply)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        device_poll what = device_poll::gone;
        device_entry e;
        if (!answered || !decode_device(reply, what, e))
            what = device_poll::gone;
        if (const client* again = find_client(client_id))
            device_answered(cc, *again, what, e);
        else
            json_error(cc, 401, "invalid_client", "the client is not known or its secret is not right");
        if (!cc->waiting)
            m_http.resume(cc);
    });
    if (asked)
        c->waiting = true;
    else
        json_error(c, 400, "expired_token", "the device code is not known or has expired");
}

void idp_run::device_answered(const std::shared_ptr<conn>& c, const client& cl, device_poll what,
                              const device_entry& e)
{
    switch (what)
    {
        case device_poll::pending:
            json_error(c, 400, "authorization_pending", "the person has not allowed the code yet");
            return;
        case device_poll::slow_down:
            json_error(c, 400, "slow_down", "asked again too soon; wait five seconds longer between polls");
            return;
        case device_poll::denied:
            json_error(c, 400, "access_denied", "the person refused the code");
            return;
        case device_poll::gone:
            json_error(c, 400, "expired_token", "the device code is not known or has expired");
            return;
        case device_poll::approved:
            break;
    }
    // The account is looked at again, so one disabled, made to reset its password or signed out everywhere since
    // the person allowed the code gets nothing.
    const account* who = m_accounts.by_id(e.sub);
    if (!who || who->disabled() || who->field("reset") == "1" || !still_signed_in(*who, e.issued_ms))
    {
        json_error(c, 400, "invalid_grant", "the account is no longer one that may sign in");
        return;
    }
    code_entry granted;
    granted.client_id = cl.id;
    granted.sub = who->id;
    granted.scope = e.scope;
    granted.auth_time = e.auth_time;
    issue_tokens(c, cl, granted, *who);
}

void idp_run::code_let_go(const std::string& sub, bool open, bool gone)
{
    const auto it = m_codes_of.find(sub);
    if (it == m_codes_of.end())
        return;
    it->second.open -= open && it->second.open;
    it->second.all -= gone && it->second.all;
    if (it->second.all == 0)
        m_codes_of.erase(it);
}

code_use idp_run::take_code(const std::string& code, std::string_view client_id, code_entry& out)
{
    const auto it = m_codes.find(code);
    if (it == m_codes.end() || it->second.expires + (it->second.used ? token_secs : 0) <= wall::now_sec())
        return code_use::none;
    code_entry& e = it->second;
    if (!e.used)
    {
        // Named here, at the one shard that keeps the code, so a second exchange at any shard revokes the same grant.
        e.grant = socketley::random_hex(8);
        e.used = true;
        code_let_go(e.sub, true, false);
        out = e;
        // What the marker needs is the account, the client and the grant; the rest is let go now.
        e.redirect = {};
        e.nonce = {};
        e.scope = {};
        e.challenge = {};
        e.resource = {};
        return code_use::first;
    }
    out = e;
    // Another client bringing it is not the one the code went to, and revokes nothing; what it gave is revoked once.
    if (e.revoked || e.client_id != client_id)
        return code_use::again;
    e.revoked = true;
    return code_use::again_revoke;
}

void idp_run::revoke_grant(const code_entry& e, std::function<void()> then)
{
    const account* who = m_accounts.by_id(e.sub);
    if (!who || e.grant.size() != 16)
    {
        then();
        return;
    }
    const int64_t now = wall::now_sec();
    LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": an authorization code of \"" + std::string(who->username()) +
              "\" for " + e.client_id + " came again after it was exchanged; the tokens it gave are revoked").c_str());
    // Its access tokens, the first and every one refreshed since, carry the grant as their sid, signed out until the
    // newest of them has expired (one given just now by the first exchange, still in flight, included); its refresh
    // family, kept or still being made, is ended by the same field.
    field_list fields = sign_out_fields(*who, e.grant, now + token_secs + code_secs, now);
    // Ended whether or not this shard has seen it yet: with --shards the first exchange's family can reach shard 0
    // before this write and after this shard read the account, and would refresh past the field's hour.
    fields.emplace_back(std::string(family_prefix) + e.grant, "");
    update_account(e.sub, std::move(fields), [then = std::move(then)](bool, const std::string&) { then(); });
}

bool idp_run::grant_revoked(const account& who, const claims& a)
{
    const std::string sid = claim(a, "sid");
    return !sid.empty() && !who.field(std::string(signed_out_prefix) + sid).empty();
}

void idp_run::redeemed(const std::shared_ptr<conn>& c, const client& cl, const params& p, code_use use,
                       const code_entry& e)
{
    if (use == code_use::again_revoke)
    {
        // RFC 6749 4.1.2: a code used twice revokes what it gave, as either exchange may be an attacker's; answered once
        // that is written and every shard and runtime can know it.
        std::weak_ptr<conn> weak = c;
        // Answered here when nothing was to be written or the write failed at once, resumed when it was waited for.
        auto inside = std::make_shared<bool>(true);
        c->waiting = true;
        revoke_grant(e, [this, weak, inside]
        {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            cc->waiting = false;
            json_error(cc, 400, "invalid_grant", "the code was used already; the tokens it gave are revoked");
            if (!*inside)
                m_http.resume(cc);
        });
        *inside = false;
        return;
    }
    if (use != code_use::first)
    {
        json_error(c, 400, "invalid_grant", "the code is not known, was used, or has expired");
        return;
    }
    if (e.grant.empty())
    {
        json_error(c, 503, "temporarily_unavailable", "no randomness for the grant");
        return;
    }
    if (e.expires <= wall::now_sec() || e.client_id != cl.id || e.redirect != param(p, "redirect_uri"))
    {
        json_error(c, 400, "invalid_grant", "the code was not given to this client for this redirect");
        return;
    }
    if (!e.challenge.empty() && !pkce_matches(param(p, "code_verifier"), e.challenge))
    {
        json_error(c, 400, "invalid_grant", "the code verifier does not match the challenge");
        return;
    }
    // A verifier for a code asked without a challenge means the challenge was taken out on the way, so the client
    // that holds the verifier is not the one the code went to (RFC 9700 2.1.1, PKCE downgrade).
    if (e.challenge.empty() && !param(p, "code_verifier").empty())
    {
        json_error(c, 400, "invalid_grant", "a code verifier was sent for a code asked without a code challenge");
        return;
    }
    if (const std::string_view asked = param(p, "resource"); !asked.empty() && canonical_resource(asked) != e.resource)
    {
        json_error(c, 400, "invalid_target", "the resource is not the one the code was given for");
        return;
    }
    // As for a device, a code given before the account was disabled, made to reset or signed out everywhere is void.
    const account* who = m_accounts.by_id(e.sub);
    if (!who || who->disabled() || who->field("reset") == "1" || !still_signed_in(*who, e.issued_ms))
    {
        json_error(c, 400, "invalid_grant", "the account is no longer one that may sign in");
        return;
    }
    issue_tokens(c, cl, e, *who);
}

void idp_run::userinfo(const std::shared_ptr<conn>& c, const request& rq)
{
    std::string_view token;
    if (!http_auth_credentials(rq.authorization, "bearer", token))
    {
        json_error(c, 401, "invalid_token", "a bearer access token is required",
                   "WWW-Authenticate: Bearer error=\"invalid_token\"\r\n");
        return;
    }
    claims a;
    std::string why;
    if (!m_verified.verify(m_key, m_kid, "at+jwt", m_issuer, token, wall::now_sec(), a, why) ||
        !has_scope(claim(a, "scope"), "openid"))
    {
        json_error(c, 401, "invalid_token", "the access token is not valid: " + why,
                   "WWW-Authenticate: Bearer error=\"invalid_token\"\r\n");
        return;
    }
    // Answered from the account as it is now, which is what userinfo is for beside the token's copy.
    const account* who = m_accounts.by_id(claim(a, "sub"));
    if (!who || who->disabled() || !still_signed_in(*who, issued_ms(a)) || grant_revoked(*who, a))
    {
        json_error(c, 401, "invalid_token", "the account is no longer one that may sign in",
                   "WWW-Authenticate: Bearer error=\"invalid_token\"\r\n");
        return;
    }
    ++m_c.userinfo;
    respond(c, 200, "application/json", "{\"sub\":" + socketley::json::quote(who->id) + profile_claims(*who) + "}",
            any_origin);
}

void idp_run::users(const std::shared_ptr<conn>& c, const request& rq, bool groups)
{
    std::string_view token;
    if (!http_auth_credentials(rq.authorization, "bearer", token))
    {
        json_error(c, 401, "invalid_token", "a bearer access token is required",
                   "WWW-Authenticate: Bearer error=\"invalid_token\"\r\n");
        return;
    }
    claims a;
    std::string why;
    if (!m_verified.verify(m_key, m_kid, "at+jwt", m_issuer, token, wall::now_sec(), a, why))
    {
        json_error(c, 401, "invalid_token", "the access token is not valid: " + why,
                   "WWW-Authenticate: Bearer error=\"invalid_token\"\r\n");
        return;
    }
    const account* who = m_accounts.by_id(claim(a, "sub"));
    if (!who || who->disabled() || !still_signed_in(*who, issued_ms(a)) || grant_revoked(*who, a))
    {
        json_error(c, 401, "invalid_token", "the account is no longer one that may sign in",
                   "WWW-Authenticate: Bearer error=\"invalid_token\"\r\n");
        return;
    }
    // The directory is read by the applications --clients names: a token made for a resource server, or for an
    // application that only named itself by its address, was not given to read the people here.
    if (const client* cl = find_client(claim(a, "aud")); !cl || cl->metadata)
    {
        json_error(c, 403, "insufficient_scope", "the people search takes the access token of a client of --clients",
                   "WWW-Authenticate: Bearer error=\"insufficient_scope\"\r\n");
        return;
    }
    // The people directory is kept only with --search-builtin.
    if (!m_owner.get_search_builtin())
    {
        json_error(c, 404, "not_found", "this idp keeps no people search: start it with --search-builtin");
        return;
    }
    // Each account searches at most so often, so no one lists the accounts by asking for every start.
    if (!m_people.may_search(who->id, wall::now_ms()))
    {
        json_error(c, 429, "slow_down", "too many searches of people; wait a minute", "Retry-After: 60\r\n");
        return;
    }
    const params p = parse_form(rq.query);
    size_t limit = 10;
    if (const std::string_view l = param(p, "limit"); !l.empty())
        std::from_chars(l.data(), l.data() + l.size(), limit);
    std::string out;
    const bool admin = who->in_group("admins");
    if (!(groups ? m_people.find_groups(param(p, "q"), limit, admin, out, why)
                 : m_people.find(param(p, "q"), limit, admin, out, why)))
    {
        json_error(c, 500, "server_error", std::string(groups ? "group" : "people") + " search failed: " + why);
        return;
    }
    respond(c, 200, "application/json", out, any_origin);
}

void idp_run::logout(const std::shared_ptr<conn>& c, const request& rq)
{
    params p = parse_form(rq.query);
    for (auto& kv : parse_form(rq.body))
        p.push_back(std::move(kv));
    const std::string_view to = param(p, "post_logout_redirect_uri");
    bool known = false;
    for (const auto& cl : m_clients)
        if (cl.allows(to))
            known = true;
    std::string loc;
    if (!to.empty() && (known || return_allowed(to, m_issuer, m_cookie_domain)))
    {
        const std::string_view state = param(p, "state");
        loc.assign(to);
        if (!state.empty())
            loc += std::string(to.find('?') == std::string_view::npos ? "?" : "&") + "state=" + url_encode(state);
    }
    std::weak_ptr<conn> weak = c;
    const auto answer = [this, weak, loc] {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        const bool waited = cc->waiting;
        cc->waiting = false;
        if (!loc.empty())
            redirect(cc, loc, clear_cookie());
        else
            respond(cc, 200, "text/html; charset=utf-8",
                    page("Signed out", "<h1>Signed out</h1><p class=\"mut\">You can close this page.</p>"), clear_cookie());
        if (waited)
            m_http.resume(cc);
    };
    // The sessions the browser sends end here and at every runtime, so a copy of the cookie kept elsewhere ends too.
    std::vector<std::pair<std::string, field_list>> ending;
    const int64_t now = wall::now_sec();
    for (const std::string_view name : {host_cookie_name, session_cookie_name})
        http::for_each_cookie(rq.cookie, name, [&](std::string_view v) {
            claims cl;
            std::string why;
            if (m_verified.verify(m_key, m_kid, "session+jwt", m_issuer, v, now, cl, why) && claim(cl, "aud") == "session")
                if (const account* a = m_accounts.by_id(claim(cl, "sub")))
                {
                    const std::string sid = claim(cl, "sid");
                    // The host's copy and the domain's are one session, ended once.
                    if (std::none_of(ending.begin(), ending.end(), [&](const auto& e) {
                            return e.first == a->id && !sid.empty() &&
                                   std::any_of(e.second.begin(), e.second.end(), [&](const auto& f) {
                                       return f.first == std::string(signed_out_prefix) + sid;
                                   });
                        }))
                    {
                        ending.emplace_back(a->id, sign_out_fields(*a, sid, claim_int(cl, "exp"), now));
                        note_session(a->id, sid, claim_int(cl, "exp"), false);
                    }
                }
            return false;
        });
    // A browser another site sent is asked first, unless the application names the account by an id token it was given
    // (OpenID Connect RP-Initiated Logout), so a page elsewhere cannot sign its visitors out unasked.
    const bool elsewhere = rq.fetch_site == "cross-site" ||
                           !form_origin_allowed(rq.origin.empty() ? rq.referer : rq.origin, m_issuer, m_cookie_domain);
    claims hint;
    std::string hint_why;
    if (elsewhere && !ending.empty() &&
        !(m_verified.verify(m_key, m_kid, "JWT", m_issuer, param(p, "id_token_hint"), now, hint, hint_why) &&
          std::any_of(ending.begin(), ending.end(), [&](const auto& e) { return e.first == claim(hint, "sub"); })))
    {
        std::string hidden;
        for (const std::string_view name : {std::string_view("post_logout_redirect_uri"), std::string_view("state")})
            if (const std::string_view v = param(p, name); !v.empty())
                hidden += "<input type=\"hidden\" name=\"" + std::string(name) + "\" value=\"" + html_escape(v) + "\">";
        const std::string host = m_cookie_domain.empty() ? url_host(m_issuer) : m_cookie_domain;
        respond(c, 200, "text/html; charset=utf-8",
                page("Sign out", "<h1>Sign out?</h1><p class=\"mut\">Another site sent you here to sign out of " +
                                     html_escape(host) + ".</p><form method=\"post\" action=\"/logout\">" + hidden +
                                     "<button class=\"btn pri\" type=\"submit\">Sign out</button></form>"));
        return;
    }
    if (ending.empty())
    {
        answer();
        return;
    }
    c->waiting = true;
    auto left = std::make_shared<size_t>(ending.size());
    for (auto& [id, fields] : ending)
        update_account(id, std::move(fields), [this, left, answer](bool ok, const std::string& why) {
            if (!ok)
                LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": a sign-out was not kept: " + why).c_str());
            if (--*left == 0)
                answer();
        });
}

void idp_run::home(const std::shared_ptr<conn>& c, const request& rq)
{
    const account* who = session_of(rq);
    if (!who)
    {
        login_page(c, {}, {}, 200, &rq);
        return;
    }
    const std::string_view name = who->field("name").empty() ? who->username() : who->field("name");
    respond(c, 200, "text/html; charset=utf-8",
            page("Signed in", "<h1>Signed in</h1><p class=\"mut\">as <b>" + html_escape(name) + "</b></p><form "
                              "method=\"get\" action=\"/account\"><button class=\"btn pri\" type=\"submit\">Your "
                              "account</button></form><form method=\"post\" action=\"/logout\"><button class=\"btn\" "
                              "type=\"submit\">Sign out</button></form>"));
}

void idp_run::reset_page(const std::shared_ptr<conn>& c, const std::string& token, std::string_view error, int status)
{
    // The sign-in it finishes is the token's, kept here with where it goes on to, and not what the form says; an
    // account a provider made has no current password to give.
    const auto it = m_pending.find(token);
    const account* who = it == m_pending.end() ? nullptr : m_accounts.by_id(it->second.id);
    const bool current = !who || !who->field("password").empty();
    const std::string body =
        "<h1>Set a new password</h1><p class=\"mut\">Your password must be set again before you go on.</p>"
        "<form method=\"post\" action=\"/account/password\"><input type=\"hidden\" name=\"reset_token\" value=\"" +
        html_escape(token) + "\">" + (current ? "<label for=\"o\">Current password</label><input class=\"inp\" id=\"o\" "
        "type=\"password\" name=\"current\" autocomplete=\"current-password\" required>" : "") + "<label for=\"n\">New password</label><input class=\"inp\" id=\"n\" "
        "type=\"password\" name=\"new\" autocomplete=\"new-password\" required>" +
        (error.empty() ? std::string() : "<p class=\"err\">" + html_escape(error) + "</p>") +
        "<button class=\"btn pri\" type=\"submit\">Set password</button></form>";
    respond(c, status, "text/html; charset=utf-8", page("Set a new password", body));
}

void idp_run::account_page(const std::shared_ptr<conn>& c, const request& rq, std::string_view note,
                           std::string_view error, int status)
{
    const account* who = session_of(rq);
    if (!who)
    {
        redirect(c, "/login?rd=" + url_encode("/account"));
        return;
    }
    // An account a provider made sets its first password with no current one, once it confirmed it is itself.
    const bool has_password = !who->field("password").empty();
    const std::string password_part =
        has_password ? std::string("<h2>Password</h2><form method=\"post\" action=\"/account/password\"><label for=\"o\">"
                                   "Current password</label><input class=\"inp\" id=\"o\" type=\"password\" name=\"current\" "
                                   "autocomplete=\"current-password\" required>")
                     : std::string("<h2>Password</h2><p class=\"mut\">You sign in without one. Set one to sign in with it "
                                   "too.</p><form method=\"post\" action=\"/account/password\">");
    const std::string body =
        "<h1>Your account</h1><p class=\"mut\">Signed in as <b>" + html_escape(who->username()) + "</b></p>" +
        (note.empty() ? std::string() : "<p class=\"mut\">" + html_escape(note) + "</p>") +
        (error.empty() ? std::string() : "<p class=\"err\">" + html_escape(error) + "</p>") +
        "<form method=\"post\" action=\"/account\"><label for=\"dn\">Name</label><input class=\"inp\" id=\"dn\" type=\"text\" "
        "name=\"name\" value=\"" + html_escape(who->field("name")) + "\"><label for=\"em\">E-mail</label><input class=\"inp\" "
        "id=\"em\" type=\"text\" name=\"email\" value=\"" + html_escape(who->field("email")) +
        "\"><input type=\"hidden\" name=\"people_form\" value=\"1\"><label><input type=\"checkbox\" name=\"people\" "
        "value=\"on\"" + (who->field("people_hidden") == "1" ? "" : " checked") +
        "> Show me in people search</label><button class=\"btn pri\" type=\"submit\">Save</button></form>" +
        providers_html(*who, rq) + password_part + "<label for=\"n\">New password</label><input class=\"inp\" id=\"n\" "
        "type=\"password\" name=\"new\" autocomplete=\"new-password\" required><button class=\"btn pri\" type=\"submit\">" +
        (has_password ? "Change password" : "Set password") + "</button></form>"
        "<form method=\"post\" action=\"/account/everywhere\"><button class=\"btn bad\" type=\"submit\">Sign out everywhere</button>"
        "</form>" + passkeys_html(*who) + security_html(*who);
    respond(c, status, "text/html; charset=utf-8", page("Your account", body));
}

std::string idp_run::security_html(const account& who)
{
    std::string out = "<h2>Two-step sign-in</h2>";
    if (who.field("totp").empty())
        out += "<p class=\"mut\">Off: your password alone signs you in.</p><form method=\"post\" "
               "action=\"/account/totp\"><input type=\"hidden\" name=\"do\" value=\"start\">" +
               again_field(who, "tp", "to turn it on") + "<button class=\"btn pri\" type=\"submit\">Turn on</button></form>";
    else
        out += "<p class=\"mut\">On: a code from your authenticator app follows your password, and mail apps sign in "
               "with an app password.</p><form method=\"post\" action=\"/account/totp\"><input type=\"hidden\" "
               "name=\"do\" value=\"off\"><label for=\"tc\">Code</label><input class=\"inp\" id=\"tc\" type=\"text\" name=\"code\" "
               "inputmode=\"numeric\" autocomplete=\"one-time-code\" required><button class=\"btn bad\" type=\"submit\">Turn off</button>"
               "</form>";
    out += "<h2>App passwords</h2><p class=\"mut\">For a mail app on a phone or a computer: each its own, taken back "
           "on its own.</p>";
    for (std::string_view rest = who.field("app_passwords"); !rest.empty();)
    {
        const size_t nl = rest.find('\n');
        const std::string_view line = rest.substr(0, nl);
        rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
        if (line.empty())
            continue;
        const std::string label(line.substr(0, line.find('\t')));
        out += "<form method=\"post\" action=\"/account/app-password\" class=\"row\"><input type=\"hidden\" "
               "name=\"do\" value=\"remove\"><input type=\"hidden\" name=\"label\" value=\"" + html_escape(label) +
               "\"><span>" + html_escape(label) + "</span><button class=\"btn sm bad\" type=\"submit\">Remove</button></form>";
    }
    out += "<form method=\"post\" action=\"/account/app-password\"><input type=\"hidden\" name=\"do\" value=\"add\">"
           "<label for=\"al\">For</label><input class=\"inp\" id=\"al\" type=\"text\" name=\"label\" placeholder=\"Phone\" "
           "maxlength=\"64\" required>";
    // Made only once the person proves again who they are, as a session alone would otherwise open the mail.
    out += again_field(who, "ap", "to make one");
    out += "<button class=\"btn pri\" type=\"submit\">Make one</button></form>";
    // Network drives: a password per device, which a storage's SMB asks this provider to check.
    out += "<h2>Network drives</h2><p class=\"mut\">For a computer or a phone that opens a storage's files as a drive: "
           "sign in there with your username and the device's password.</p>";
    for (const drive_key& k : drive_keys_of(who))
        out += "<form method=\"post\" action=\"/account/drive-password\" class=\"row\"><input type=\"hidden\" "
               "name=\"do\" value=\"revoke\"><input type=\"hidden\" name=\"label\" value=\"" + html_escape(k.label) +
               "\"><span>" + html_escape(k.label) + (k.used ? "" : " (not used yet)") +
               "</span><button class=\"btn sm bad\" type=\"submit\">Revoke</button></form>";
    out += "<form method=\"post\" action=\"/account/drive-password\"><input type=\"hidden\" name=\"do\" value=\"add\">"
           "<label for=\"dl\">For</label><input class=\"inp\" id=\"dl\" type=\"text\" name=\"label\" placeholder=\"Laptop\" "
           "maxlength=\"64\" required>";
    out += again_field(who, "dp", "to make one");
    out += "<button class=\"btn pri\" type=\"submit\">Make one</button></form>";
    return out;
}

void idp_run::security_post(const std::shared_ptr<conn>& c, const request& rq)
{
    const account* who = session_of(rq);
    if (!who)
    {
        redirect(c, "/login?rd=" + url_encode("/account"));
        return;
    }
    const params p = parse_form(rq.body);
    const std::string what(param(p, "do")), id = who->id;
    std::weak_ptr<conn> weak = c;
    const auto saved = [this, weak, rq](std::string_view note) {
        return [this, weak, rq, note = std::string(note)](bool ok, const std::string& why) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            cc->waiting = false;
            if (ok)
                account_page(cc, rq, note, {}, 200);
            else
                account_page(cc, rq, {}, why, 400);
            m_http.resume(cc);
        };
    };
    if (rq.path == "/account/totp")
    {
        const int64_t now = wall::now_sec();
        std::erase_if(m_enrolling, [now](const auto& kv) { return kv.second.second < now; });
        // A key on is replaced only by turning it off first, which takes a code of it, so a session alone never can.
        if ((what == "start" || what == "confirm") && !who->field("totp").empty())
        {
            m_enrolling.erase(id);
            account_page(c, rq, {}, "Two-step sign-in is on already; turn it off first, with a code your app shows.", 400);
            return;
        }
        if (what == "start")
        {
            // The password asked first, so a session alone cannot put a key of its own on the account.
            c->waiting = true;
            prove_again(c, rq, *who, p, [this, weak, rq, id](int status, std::string_view why) {
                auto cc = weak.lock();
                if (!cc || cc->dead)
                    return;
                cc->waiting = false;
                const account* me = m_accounts.by_id(id);
                const std::string seed = status == 0 && me && me->field("totp").empty() ? random_string(20) : std::string();
                if (seed.empty())
                {
                    account_page(cc, rq, {}, status ? why : "Two-step sign-in could not be begun; try again.",
                                 status ? status : 503);
                    m_http.resume(cc);
                    return;
                }
                // The key shown once, taken into the account only when a code of it proves the app has it.
                const std::string key = base32_encode(seed);
                m_enrolling[id] = {key, wall::now_sec() + 600};
                const std::string uri = totp_uri(url_host(m_issuer), me->username(), key);
                std::string grouped;
                for (size_t i = 0; i < key.size(); i += 4)
                    grouped += (i ? " " : "") + key.substr(i, 4);
                respond(cc, 200, "text/html; charset=utf-8",
                        page("Two-step sign-in",
                             "<h1>Two-step sign-in</h1><p class=\"mut\">Scan this with your authenticator app, or add the "
                             "key below by hand, then give the code it shows.</p><div style=\"width:200px;margin:16px 0;"
                             "border-radius:12px;overflow:hidden\">" + socketley::qr::svg(uri) + "</div><p><code>" +
                             html_escape(grouped) + "</code></p><p class=\"mut\">"
                             "<a href=\"" + html_escape(uri) + "\">Open in an authenticator app</a></p><form method=\"post\" "
                             "action=\"/account/totp\"><input type=\"hidden\" name=\"do\" value=\"confirm\"><label for=\"tc\">"
                             "Code</label><input class=\"inp\" id=\"tc\" type=\"text\" name=\"code\" inputmode=\"numeric\" "
                             "autocomplete=\"one-time-code\" autofocus required><button class=\"btn pri\" type=\"submit\">Turn on</button></form>"));
                m_http.resume(cc);
            });
            return;
        }
        if (what == "confirm")
        {
            const auto it = m_enrolling.find(id);
            std::string secret;
            const uint64_t step = it == m_enrolling.end() || !base32_decode(it->second.first, secret)
                                      ? 0 : totp_step(secret, param(p, "code"), now, 0);
            if (!step)
            {
                account_page(c, rq, {}, "That code is not the one the app shows; turn it on again.", 400);
                m_enrolling.erase(id);
                return;
            }
            const std::string key = it->second.first;
            m_enrolling.erase(it);
            c->waiting = true;
            // The code that turned it on is taken, so it signs nobody in after, and only while no key was set since.
            update_account(id, {{"?totp", ""}, {"totp", key}, {"totp_step", std::to_string(step)}},
                           saved("Two-step sign-in is on."));
            return;
        }
        if (what == "off")
        {
            // A code of it, its wrong ones counted, as turning it off is the one way to replace it.
            c->waiting = true;
            prove_again(c, rq, *who, p, [this, weak, rq, id, saved](int status, std::string_view why) {
                auto cc = weak.lock();
                if (!cc || cc->dead)
                    return;
                if (status != 0)
                {
                    cc->waiting = false;
                    account_page(cc, rq, {}, why, status);
                    m_http.resume(cc);
                    return;
                }
                update_account(id, {{"totp", ""}}, saved("Two-step sign-in is off."));
            });
            return;
        }
    }
    if (rq.path == "/account/app-password")
    {
        const std::string label(param(p, "label"));
        // The list as read here, which a change waits on still holding at shard 0, so none made meanwhile is undone.
        const std::string was(who->field("app_passwords"));
        std::vector<std::string> lines = app_password_lines(was);
        if (label.empty() || label.size() > 64 || label.find_first_of("\t\n") != std::string::npos)
        {
            account_page(c, rq, {}, "Name what the app password is for.", 400);
            return;
        }
        if (what == "remove")
        {
            std::erase_if(lines, [&](const std::string& l) { return std::string_view(l).substr(0, l.find('\t')) == label; });
            std::string joined;
            for (const auto& l : lines)
                joined += l + "\n";
            c->waiting = true;
            update_account(id, {{"?app_passwords", was}, {"app_passwords", joined}}, saved("Removed."));
            return;
        }
        if (what == "add")
        {
            if (lines.size() >= 10 || has_app_password(lines, label))
            {
                account_page(c, rq, {}, lines.size() >= 10 ? "Ten app passwords are the most; remove one first."
                                                           : "An app password of that name is there already.", 400);
                return;
            }
            const std::string raw = random_string(16);
            if (raw.size() != 16)
            {
                account_page(c, rq, {}, "No randomness for a password; try again.", 503);
                return;
            }
            std::string pw;
            for (size_t i = 0; i < 16; ++i)
                pw += std::string(i && i % 4 == 0 ? "-" : "") + static_cast<char>('a' + static_cast<unsigned char>(raw[i]) % 26);
            c->waiting = true;
            prove_again(c, rq, *who, p, [this, weak, rq, id, label, pw](int status, std::string_view why) {
                if (status != 0)
                {
                    auto cc = weak.lock();
                    if (!cc || cc->dead)
                        return;
                    cc->waiting = false;
                    account_page(cc, rq, {}, why, status);
                    m_http.resume(cc);
                    return;
                }
                hash_password(pw, [this, weak, rq, id, label, pw](std::string hash) {
                    auto cc = weak.lock();
                    if (!cc || cc->dead)
                        return;
                    // Read again, as an app password removed or made while this one was checked and hashed stays so.
                    const account* me = m_accounts.by_id(id);
                    const std::string now_was(me ? me->field("app_passwords") : std::string_view{});
                    const std::vector<std::string> now_lines = app_password_lines(now_was);
                    if (hash.empty() || !me || now_lines.size() >= 10 || has_app_password(now_lines, label))
                    {
                        cc->waiting = false;
                        account_page(cc, rq, {}, hash.empty() ? "The password could not be made; try again."
                                                              : "Ten app passwords are the most, or one of that name is there already.",
                                     hash.empty() ? 503 : 400);
                        m_http.resume(cc);
                        return;
                    }
                    std::string joined;
                    for (const auto& l : now_lines)
                        joined += l + "\n";
                    joined += label + "\t" + hash + "\t" + std::to_string(wall::now_sec()) + "\n";
                    update_account(id, {{"?app_passwords", now_was}, {"app_passwords", joined}},
                                   [this, weak, rq, label, pw](bool ok, const std::string& why) {
                        auto cc = weak.lock();
                        if (!cc || cc->dead)
                            return;
                        cc->waiting = false;
                        if (!ok)
                            account_page(cc, rq, {}, why, 400);
                        else
                            account_page(cc, rq, "The app password for " + label + ", shown this once: " + pw, {}, 200);
                        m_http.resume(cc);
                    });
                });
            });
            return;
        }
    }
    if (rq.path == "/account/drive-password")
    {
        const std::string label(param(p, "label"));
        // The list as read here, which a change waits on still holding at shard 0, so none made meanwhile is undone.
        const std::string was(who->field("drive_keys"));
        std::vector<drive_key> keys = drive_keys_of(*who);
        if (label.empty() || label.size() > 64 || label.find_first_of("\t\n") != std::string::npos)
        {
            account_page(c, rq, {}, "Name the device the drive password is for.", 400);
            return;
        }
        const auto at = std::find_if(keys.begin(), keys.end(), [&](const drive_key& k) { return k.label == label; });
        if (what == "revoke")
        {
            if (at == keys.end())
            {
                account_page(c, rq, {}, "No device of that name.", 400);
                return;
            }
            // Its open sessions end by its sid, as the command's revoke ends them.
            const int64_t now = wall::now_sec();
            field_list f = sign_out_fields(*who, at->id, now + drive_ended_secs, now);
            keys.erase(at);
            f.emplace_back("?drive_keys", was);
            f.emplace_back("drive_keys", drive_keys_field(keys));
            c->waiting = true;
            update_account(id, f, saved("Revoked."));
            return;
        }
        if (what == "add")
        {
            if (keys.size() >= 10 || at != keys.end())
            {
                account_page(c, rq, {}, keys.size() >= 10 ? "Ten devices are the most; revoke one first."
                                                          : "A device of that name is there already.", 400);
                return;
            }
            c->waiting = true;
            // Made only once the person proves again who they are, as a session alone would otherwise open the drives.
            prove_again(c, rq, *who, p, [this, weak, rq, id, label](int status, std::string_view why) {
                auto cc = weak.lock();
                if (!cc || cc->dead)
                    return;
                if (status != 0)
                {
                    cc->waiting = false;
                    account_page(cc, rq, {}, why, status);
                    m_http.resume(cc);
                    return;
                }
                const account* me = m_accounts.by_id(id);
                const std::string raw = random_string(24), id_raw = random_string(8);
                std::vector<drive_key> now_keys = me ? drive_keys_of(*me) : std::vector<drive_key>{};
                if (!me || raw.size() != 24 || id_raw.size() != 8 || now_keys.size() >= 10 ||
                    std::any_of(now_keys.begin(), now_keys.end(), [&](const drive_key& k) { return k.label == label; }))
                {
                    cc->waiting = false;
                    account_page(cc, rq, {}, "Ten devices are the most, or one of that name is there already.", 400);
                    m_http.resume(cc);
                    return;
                }
                static constexpr char alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";
                std::string pw;
                for (size_t i = 0; i < 24; ++i)
                    pw += std::string(i && i % 4 == 0 ? "-" : "") + alphabet[static_cast<unsigned char>(raw[i]) % 32];
                const std::string now_was(me->field("drive_keys"));
                drive_key k;
                k.label   = label;
                k.id      = hex_encode(id_raw);
                k.nt_hash = hex_encode(ntlm::nt_hash(pw));
                k.created = wall::now_sec();
                now_keys.push_back(std::move(k));
                update_account(id, {{"?drive_keys", now_was}, {"drive_keys", drive_keys_field(now_keys)}},
                               [this, weak, rq, label, pw](bool ok, const std::string& why) {
                    auto cc = weak.lock();
                    if (!cc || cc->dead)
                        return;
                    cc->waiting = false;
                    if (!ok)
                        account_page(cc, rq, {}, why, 400);
                    else
                        account_page(cc, rq, "The drive password for " + label + ", shown this once: " + pw, {}, 200);
                    m_http.resume(cc);
                });
            });
            return;
        }
    }
    respond(c, 400, "text/plain", "no such change\n");
}

void idp_run::account_post(const std::shared_ptr<conn>& c, const request& rq)
{
    const account* who = session_of(rq);
    if (!who)
    {
        redirect(c, "/login?rd=" + url_encode("/account"));
        return;
    }
    field_list fields;
    if (rq.path != "/account/everywhere")
    {
        const params p = parse_form(rq.body);
        const std::string email(http_trim_ows(param(p, "email")));
        // Every id and access token carries the name: one its holder may make 16 KB long made their tokens too large
        // for the 16 KiB heads of /userinfo, a db, a metrics and a JMAP runtime, and their id_token for any cookie.
        if (param(p, "name").size() > 256)
        {
            account_page(c, rq, {}, "a name is at most 256 characters", 400);
            return;
        }
        fields.emplace_back("name", std::string(param(p, "name")));
        // Shown in people search unless its holder says not: a hidden account is found by admins alone.
        if (!param(p, "people_form").empty())
            fields.emplace_back("people_hidden", param(p, "people") == "on" ? std::string() : std::string("1"));
        // An address its holder gives themselves is one nobody vouched for, and one left as it was stays as it was.
        if (email != who->field("email"))
        {
            if (const std::string why = self_email_problem(*who, email); !why.empty())
            {
                account_page(c, rq, {}, why, 400);
                return;
            }
            fields.emplace_back("email", email);
            fields.emplace_back("email_verified", "");
        }
    }
    std::weak_ptr<conn> weak = c;
    c->waiting = true;
    if (rq.path == "/account/everywhere")
    {
        // Every session, refresh token, app password and drive password given before now stops holding, this
        // browser's too: who signs out everywhere for an attacker's sake shuts the attacker's devices out as well.
        update_account(who->id, {{"revoked_before", std::to_string(wall::now_ms())}, {"app_passwords", ""},
                                 {"drive_keys", ""}},
                       [this, weak, rq](bool ok, const std::string& why)
        {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            cc->waiting = false;
            if (!ok)
                account_page(cc, rq, {}, why, 500);
            else
                respond(cc, 200, "text/html; charset=utf-8",
                        page("Signed out", "<h1>Signed out everywhere</h1><p class=\"mut\">Every session and every app "
                                           "password of this account has ended.</p>"),
                        clear_cookie());
            m_http.resume(cc);
        });
        return;
    }
    update_account(who->id, std::move(fields), [this, weak, rq](bool ok, const std::string& why)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        if (!ok)
            account_page(cc, rq, {}, why, 400);
        else
            account_page(cc, rq, "Saved.", {}, 200);
        m_http.resume(cc);
    });
}

void idp_run::password_post(const std::shared_ptr<conn>& c, const request& rq)
{
    password_form(c, rq, parse_form(rq.body));
}

void idp_run::password_form(const std::shared_ptr<conn>& c, const request& rq, params p)
{
    // Signed in, the account is the session's; at a forced reset it is the one a sign-in that passed every step and
    // found the reset left its token for, and nothing a form names.
    const account* who = session_of(rq);
    const bool from_reset = !who;
    if (from_reset && take_pending(c, rq, p, "reset_token", &idp_run::password_form))
        return;
    const std::string token(param(p, "reset_token"));
    params carried_on;
    if (from_reset)
    {
        const auto it = m_pending.find(token);
        if (token.empty() || it == m_pending.end() || !it->second.reset || it->second.until_s < wall::now_sec())
        {
            login_page(c, {}, "The sign-in took too long; sign in again.", 401);
            return;
        }
        who = m_accounts.by_id(it->second.id);
        if (!who || who->field("reset") != "1")
        {
            m_pending.erase(it);
            login_page(c, {}, "Sign in again.", 401);
            return;
        }
        carried_on = it->second.p;
    }
    const std::string ip = client_ip(*c, rq);
    const int64_t now = wall::now_sec();
    if (!known_device(rq, who) && barred(ip, now))
    {
        ++m_c.barred;
        respond(c, 429, "text/plain", "Too many failed sign-ins from here; try again in a quarter of an hour.\n");
        return;
    }
    const std::string acct = account_key(rq, {}, who, {});
    if (const int64_t wait = m_limits.wait(acct, now, account_free); wait > 0)
    {
        ++m_c.barred;
        respond(c, 429, "text/plain", "Too many failed sign-ins as this user; try again in " + std::to_string(wait) +
                                          " seconds.\n");
        return;
    }
    if (hashing_full())
    {
        respond(c, 503, "text/plain", "Too many sign-ins are being checked; try again in a moment.\n");
        return;
    }
    const std::vector<std::string> held = hold(ip, acct);
    const std::string current(param(p, "current"));
    const std::string fresh(param(p, "new"));
    const std::string id = who ? who->id : std::string();
    const std::string problem = socketley::crypto::password_problem(fresh, who ? who->username() : "");
    std::weak_ptr<conn> weak = c;
    c->waiting = true;
    // An account a provider made has no password to give: a fresh sign-in there, or the reset's token, proves it.
    const bool no_password = who->field("password").empty();
    auto after = [this, weak, rq, token, carried_on, ip, held, acct, id, fresh, problem, from_reset, no_password](bool ok)
    {
        release(held);
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        const account* a = m_accounts.by_id(id);
        auto fail = [&](std::string_view msg, int status)
        {
            cc->waiting = false;
            if (from_reset)
                reset_page(cc, token, msg, status);
            else
                account_page(cc, rq, {}, msg, status);
            m_http.resume(cc);
        };
        if (!ok || !a || a->disabled())
        {
            missed(ip, acct, wall::now_sec(), [this, weak, rq, token, from_reset, no_password]
            {
                auto c2 = weak.lock();
                if (!c2 || c2->dead)
                    return;
                c2->waiting = false;
                const std::string_view why = no_password ? "Confirm it is you first, with a provider you linked."
                                                         : "The current password is not right.";
                if (from_reset)
                    reset_page(c2, token, why, 401);
                else
                    account_page(c2, rq, {}, why, 401);
                m_http.resume(c2);
            });
            return;
        }
        if (!problem.empty())
        {
            fail(problem, 400);
            return;
        }
        hash_password(fresh, [this, weak, token, carried_on, id, from_reset](std::string hash)
        {
            auto c2 = weak.lock();
            if (!c2 || c2->dead)
                return;
            auto refused = [this, &c2]
            {
                c2->waiting = false;
                respond(c2, 500, "text/plain", "the password could not be kept\n");
                m_http.resume(c2);
            };
            if (hash.empty() || !m_accounts.by_id(id))
            {
                refused();
                return;
            }
            // A new password ends the sessions, app passwords and drive passwords given before it, as a stolen one
            // would want.
            update_account(id, {{"password", hash}, {"reset", ""}, {"password_set", std::to_string(wall::now_sec())},
                                {"revoked_before", std::to_string(wall::now_ms())}, {"app_passwords", ""},
                                {"drive_keys", ""}},
                           [this, weak, token, carried_on, id, from_reset](bool ok, const std::string&)
            {
                auto c3 = weak.lock();
                if (!c3 || c3->dead)
                    return;
                c3->waiting = false;
                const account* a2 = ok ? m_accounts.by_id(id) : nullptr;
                if (!a2)
                    respond(c3, 500, "text/plain", "the password could not be kept\n");
                else
                {
                    signed_in(*a2, {}, "with a new password");
                    if (from_reset)
                    {
                        const bool remember = m_pending.contains(token) && m_pending[token].remember;
                        m_pending.erase(token);
                        grant(c3, carried_on, *a2, session_cookie(*a2, remember));
                    }
                    else
                        respond(c3, 200, "text/html; charset=utf-8",
                                page("Password changed", "<h1>Password changed</h1><p class=\"mut\">Every other "
                                                         "session and every app password has ended.</p><p><a "
                                                         "href=\"/account\">Your account</a></p>"),
                                session_cookie(*a2, false));
                }
                m_http.resume(c3);
            });
        });
    };
    if (no_password)
        after(from_reset || proved(rq, *who));
    else
        check_password(who, current, std::move(after));
}

}   // namespace socketley::idp

// ─── socketley idp-user ─────────────────────────────────────────────────────

namespace socketley::idp
{

namespace
{

// Why the e-mail an admin gives an account in `f` is no plain address; one that is is vouched for, unless `f` says.
std::string admin_email(field_list& f)
{
    const auto e = std::find_if(f.begin(), f.end(), [](const auto& kv) { return kv.first == "email"; });
    if (e == f.end())
        return {};
    if (std::string why = email_problem(e->second); !why.empty())
        return why;
    if (std::none_of(f.begin(), f.end(), [](const auto& kv) { return kv.first == "email_verified"; }))
        f.emplace_back("email_verified", e->second.empty() ? "" : "1");
    return {};
}

}   // namespace

void idp_run::wake_mail(const std::string& acct)
{
    const auto it = m_mail_waiting.find(acct);
    if (it == m_mail_waiting.end())
        return;
    if (it->second.empty())
    {
        m_mail_waiting.erase(it);
        return;
    }
    auto next = std::move(it->second.front());
    it->second.pop_front();
    if (it->second.empty())
        m_mail_waiting.erase(it);
    next();
}

void idp_run::answer_durable(uint64_t ticket, std::string text)
{
    m_accounts.when_durable([this, ticket, text = std::move(text)](bool durable) {
        answer_command(ticket, durable ? std::string_view(text) : std::string_view("error: the change could not be written to the disk"));
    });
}

void idp_run::answer_command(uint64_t ticket, std::string_view text)
{
    // A change a command made is said to the other shards before it is answered, so none answers from before it.
    publish_accounts([this, ticket, text = std::string(text)] {
        // One run_command() made here: its own answer, not the request channel's.
        if (ticket & local_ticket)
        {
            const auto it = m_local_commands.find(ticket);
            if (it == m_local_commands.end())
                return;
            auto then = std::move(it->second);
            m_local_commands.erase(it);
            then(text);
            return;
        }
        if (auto* mgr = m_owner.get_runtime_manager())
            mgr->requests().complete_deferred(ticket, request_status::ok, text);
    });
}

void idp_run::run_command(std::vector<std::string> args, std::function<void(std::string)> then)
{
    if (m_reader)
    {
        // Shard 0 makes the change; this shard answers once it reads it, so the next request sees it here too.
        shard_call call{shard_call::command, "command", {}, 0};
        for (auto& a : args)
            call.fields.emplace_back("a", std::move(a));
        if (!cross(0, call, [this, then](bool ok, std::string_view reply) {
                if (!ok)
                {
                    then("error: shard 0 did not answer");
                    return;
                }
                catch_up([then, text = std::string(reply)] { then(text); });
            }))
            then("error: shard 0 could not be asked");
        return;
    }
    std::string payload(command_marker);
    for (size_t i = 0; i < args.size(); ++i)
        payload += (i ? "\n" : "") + args[i];
    const uint64_t ticket = local_ticket | m_next_local++;
    m_local_commands.emplace(ticket, std::move(then));
    command(ticket, payload);
}

void idp_run::command(uint64_t ticket, std::string_view payload)
{
    std::vector<std::string> args;
    payload.remove_prefix(command_marker.size());
    // A page of a storage's users the daemon fetched for `import`, raw after its first line.
    if (constexpr std::string_view page = "import-data\n"; payload.starts_with(page))
    {
        import_page(ticket, payload.substr(page.size()));
        return;
    }
    while (!payload.empty())
    {
        args.emplace_back(take_item(payload, '\n'));
    }
    if (args.empty())
    {
        answer_command(ticket, "error: idp-user needs an action");
        return;
    }
    const std::string action = args[0];
    // `find-users <text> <limit> [<who asks>]`: a script's search (socketley.idp.find_users) sees what an admin sees; a
    // runtime asking for one of its users names them, who sees what /users shows a user and asks as often.
    if (action == "find-users")
    {
        size_t limit = 10;
        if (args.size() > 2)
            std::from_chars(args[2].data(), args[2].data() + args[2].size(), limit);
        const bool for_user = args.size() > 3 && !args[3].empty();
        std::string out, why;
        if (!m_owner.get_search_builtin())
            out = "error: " + std::string(m_owner.get_name()) + " keeps no people search; edit it with --search-builtin";
        else if (for_user && !m_people.may_search("asked:" + args[3], wall::now_ms()))
            out = std::string(people_slow_down);
        else if (!m_people.find(args.size() > 1 ? args[1] : std::string(), limit, !for_user, out, why))
            out = "error: people search failed: " + why;
        answer_command(ticket, out);
        return;
    }
    // The same for groups: `find-groups <text> <limit>`.
    if (action == "find-groups")
    {
        size_t limit = 10;
        if (args.size() > 2)
            std::from_chars(args[2].data(), args[2].data() + args[2].size(), limit);
        std::string out, why;
        if (!m_owner.get_search_builtin())
            out = "error: " + std::string(m_owner.get_name()) + " keeps no people search; edit it with --search-builtin";
        else if (!m_people.find_groups(args.size() > 1 ? args[1] : std::string(), limit, true, out, why))
            out = "error: group search failed: " + why;
        answer_command(ticket, out);
        return;
    }
    // The SSH authority's public key, and a host certificate: `ssh-host <key line> <names> <days>`.
    if (action == "ssh-ca")
    {
        answer_command(ticket, m_ssh_ca ? m_ssh_ca_line + "\n"
                                        : std::string("error: this provider signs no SSH certificates; give it --ssh-ca"));
        return;
    }
    // Where the revocation list is, for sshd's RevokedKeys.
    if (action == "ssh-krl")
    {
        answer_command(ticket, m_ssh_ca ? socketley::idp::ssh_krl_path(m_owner.get_name()) + "\n"
                                        : std::string("error: this provider signs no SSH certificates; give it --ssh-ca"));
        return;
    }
    // A person's current SSH certificates, by username, or one by its serial, revoked now.
    if (action == "ssh-revoke")
    {
        if (!m_ssh_ca || args.size() != 2)
        {
            answer_command(ticket, m_ssh_ca ? "error: idp-ssh revoke takes a username or a certificate's serial"
                                            : "error: this provider signs no SSH certificates; give it --ssh-ca");
            return;
        }
        const account* who = m_accounts.by_name(args[1]);
        uint64_t serial = 0;
        const auto [end, ec] = std::from_chars(args[1].data(), args[1].data() + args[1].size(), serial);
        const bool by_serial = !who && ec == std::errc{} && end == args[1].data() + args[1].size();
        if (!who && !by_serial)
        {
            answer_command(ticket, "error: " + args[1] + " is neither a username nor a serial");
            return;
        }
        std::string why;
        const std::string sub = who ? who->id : std::string();
        const int n = revoke_ssh([&](const auto& c) { return who ? c.sub == sub : c.serial == serial; }, why);
        if (n < 0)
            answer_command(ticket, "error: " + why);
        else if (by_serial && n == 0)
            answer_command(ticket, "error: no current certificate has the serial " + args[1]);
        else
        {
            LOG_INFO(("idp " + std::string(m_owner.get_name()) + ": " + std::to_string(n) + " SSH certificate(s) of " +
                      args[1] + " revoked").c_str());
            answer_command(ticket, "");
        }
        return;
    }
    if (action == "ssh-host")
    {
        uint32_t days = 0;
        if (args.size() != 4 || std::from_chars(args[3].data(), args[3].data() + args[3].size(), days).ec != std::errc{} ||
            days < 1 || days > 3650)
        {
            answer_command(ticket, "error: idp-user ssh-host takes a public key line, names and 1 to 3650 days");
            return;
        }
        // Asked by another runtime (a storage for its SFTP key, by the route the request came: never by what it says):
        // only for its own --domain names, under this provider's domain or the parent its sign-in is shared under.
        if (const std::string& from = request_channel::serving().from; !from.empty() && from != m_owner.get_name())
            if (const std::string why = socketley::idp::foreign_host_refusal(args[2], m_owner.domains_of(from),
                                                                              m_owner.get_domains(),
                                                                              m_owner.get_cookie_domain());
                !why.empty())
            {
                LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": no host certificate for " + from + ": " +
                          why.substr(7)).c_str());
                answer_command(ticket, why);
                return;
            }
        const std::string out = ssh_host_cert(args[1], args[2], days);
        answer_command(ticket, out.starts_with("error: ") ? out : out + "\n");
        return;
    }
    if (action == "list")
    {
        std::string out;
        for (const account* a : m_accounts.all())
            out += std::string(a->username()) + "\t" + a->id + "\t" +
                   (a->field("groups").empty() ? "-" : std::string(a->field("groups"))) +
                   (a->disabled() ? "\tdisabled" : "") + (a->field("password").empty() ? "\tno-password" : "") + "\n";
        answer_command(ticket, out);
        return;
    }
    if (args.size() < 2)
    {
        answer_command(ticket, "error: idp-user " + action + " needs a username");
        return;
    }
    const std::string user = args[1];
    // A mail runtime asking whether an address is a user's, and whether a password it was given is theirs: by the
    // username, the address being an e-mail this provider vouches for, or its name being a username.
    const auto named = [this](std::string_view name) -> const account* {
        if (const account* a = m_accounts.by_name(name))
            return a;
        const size_t at = name.find('@');
        if (at == std::string_view::npos)
            return nullptr;
        for (const account* a : m_accounts.by_email(name))
            if (email_trusted(*a))
                return a;
        return m_accounts.by_name(name.substr(0, at));
    };
    if (action == "lookup")
    {
        const account* who = named(user);
        // The user, the email and the mail quota a mail runtime keeps their mailbox within.
        answer_command(ticket, who && !who->disabled() ? "ok " + std::string(who->username()) + "\t" +
                                                             std::string(trusted_email(*who)) + "\t" +
                                                             std::string(who->field("mail_quota"))
                                                       : std::string("none"));
        return;
    }
    // ssh <user> <password hex> [<code>]: a storage's SFTP sign-in. Without a code the password is one of the user's
    // drive passwords (checked against their NT hashes, which stay here); with one it is the account's own password and
    // the code its authenticator app shows, the same two steps a web sign-in takes. Counted as ntlm's are. ok <account
    // id> TAB <ms> TAB <device id, empty for the account's password> TAB TAB <username>.
    if (action == "ssh")
    {
        const account* who = named(user);
        if (who && (who->disabled() || who->field("reset") == "1"))
            who = nullptr;
        std::string password;
        if (args.size() < 3 || args.size() > 4 || !hex_decode(args[2], password))
        {
            answer_command(ticket, "error: idp-user ssh <user> <password hex> [<code>]");
            return;
        }
        std::string acct = "drive:" + (who ? std::string(who->username()) : user);
        socketley::ascii::lower_in_place(acct);
        if (const int64_t now = wall::now_sec(); m_limits.wait(acct, now, account_free) > 0)
        {
            ++m_c.barred;
            answer_command(ticket, "error: wait");
            return;
        }
        const auto refused = [this, ticket, acct]()
        {
            count_failed({acct}, wall::now_sec(), [this, ticket] { answer_command(ticket, "error: no"); });
        };
        if (args.size() == 3)
        {
            const std::string nt = hex_encode(ntlm::nt_hash(password));
            std::string device;
            if (who)
                for (const drive_key& k : drive_keys_of(*who))
                    if (socketley::crypto::secure_equal(k.nt_hash, nt))
                        device = k.id;
            if (device.empty())
            {
                refused();
                return;
            }
            answer_command(ticket, "ok " + who->id + "\t" + std::to_string(wall::now_ms()) + "\t" + device + "\t\t" +
                                       std::string(who->username()));
            return;
        }
        // The account's password and its code: an account without a second step signs in here with a drive password.
        if (!who || who->field("totp").empty())
        {
            check_password(nullptr, password, [refused](bool) { refused(); });
            return;
        }
        const std::string id = who->id;
        const std::string code = args[3];
        check_password(who, password, [this, ticket, id, code, refused](bool ok)
        {
            const account* again = ok ? m_accounts.by_id(id) : nullptr;
            if (!again)
            {
                refused();
                return;
            }
            check_code(*again, code, [this, ticket, id, refused](bool code_ok)
            {
                const account* a = code_ok ? m_accounts.by_id(id) : nullptr;
                if (!a)
                {
                    refused();
                    return;
                }
                answer_command(ticket, "ok " + a->id + "\t" + std::to_string(wall::now_ms()) + "\t\t\t" +
                                           std::string(a->username()));
            });
        });
        return;
    }
    // ntlm <user> <domain> <server challenge> <NTLMv2 response> <encrypted session key> <flags>, the last four in hex
    // and decimal: a storage's network drive checking an SMB sign-in against the user's drive passwords, whose NT
    // hashes stay here. Counted as a mail app's are, under drive:<user>. ok <account id> TAB <ms> TAB <device id> TAB
    // <session key in hex> TAB <username>: the device id is the sid revoking it signs out.
    if (action == "ntlm")
    {
        const account* who = named(user);
        if (who && (who->disabled() || who->field("reset") == "1"))
            who = nullptr;
        ntlm::authenticate a;
        std::string challenge;
        uint32_t flags = 0;
        if (args.size() < 7 || !hex_decode(args[3], challenge) || challenge.size() != 8 ||
            !hex_decode(args[4], a.nt_response) || !hex_decode(args[5], a.encrypted_session_key) ||
            std::from_chars(args[6].data(), args[6].data() + args[6].size(), flags).ec != std::errc{})
        {
            answer_command(ticket, "error: idp-user ntlm <user> <domain> <challenge> <response> <session key> <flags>");
            return;
        }
        a.flags  = flags;
        a.user   = user;
        a.domain = args[2];
        std::string acct = "drive:" + (who ? std::string(who->username()) : user);
        socketley::ascii::lower_in_place(acct);
        if (const int64_t now = wall::now_sec(); m_limits.wait(acct, now, account_free) > 0)
        {
            ++m_c.barred;
            answer_command(ticket, "error: wait");
            return;
        }
        std::string key, device;
        int64_t used = 0;
        if (who)
            for (const drive_key& k : drive_keys_of(*who))
            {
                std::string nt;
                if (!hex_decode(k.nt_hash, nt))
                    continue;
                if (ntlm::verify(a, ntlm::ntowf_v2(nt, a.user, a.domain), challenge, key))
                {
                    device = k.id;
                    used = k.used;
                    break;
                }
            }
        if (device.empty())
        {
            count_failed({acct}, wall::now_sec(), [this, ticket] { answer_command(ticket, "error: no"); });
            return;
        }
        // When a device last signed in, to the hour, so a busy drive writes the account once an hour at most.
        if (const int64_t now = wall::now_sec(); now - used >= 3600)
        {
            std::vector<drive_key> keys = drive_keys_of(*who);
            for (drive_key& k : keys)
                if (k.id == device)
                    k.used = now;
            std::string why;
            if (!write_account(who->id, {{"drive_keys", drive_keys_field(keys)}}, why))
                LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": a drive password's last use is not kept: " + why).c_str());
        }
        answer_command(ticket, "ok " + who->id + "\t" + std::to_string(wall::now_ms()) + "\t" + device + "\t" +
                                   hex_encode(key) + "\t" + std::string(who->username()));
        return;
    }
    // kerberos <user>: a storage that accepted a ticket of this realm asking for the account behind its principal:
    // ok <account id> TAB <ms> TAB <username>, none for an account that is not there or may not sign in.
    // krb <request hex>: a storage carrying a client's KDC message (IAKerb) to this KDC; ok <reply hex>.
    if (action == "krb")
    {
        std::string req;
        if (!m_kdc || !hex_decode(user, req) || req.empty())
        {
            answer_command(ticket, m_kdc ? "error: krb <request in hex>" : "error: no --kerberos");
            return;
        }
        const std::string reply = m_kdc->answer(req);
        answer_command(ticket, reply.empty() ? std::string("error: no request") : "ok " + hex_encode(reply));
        return;
    }
    if (action == "kerberos")
    {
        const account* who = m_accounts.by_name(user);
        if (!who || who->disabled() || who->field("reset") == "1")
        {
            answer_command(ticket, "none");
            return;
        }
        answer_command(ticket, "ok " + who->id + "\t" + std::to_string(wall::now_ms()) + "\t" + std::string(who->username()));
        return;
    }
    if (action == "verify")
    {
        const account* who = named(user);
        // Standing as every other sign-in reads it: a password an admin set to be set again opens no mailbox until
        // its holder has set their own on the web, as it opens no session, token or certificate.
        if (who && (who->disabled() || who->field("reset") == "1"))
            who = nullptr;
        const std::string name = who ? std::string(who->username()) : std::string();
        const std::string email = who ? std::string(trusted_email(*who)) : std::string();
        const std::string quota = who ? std::string(who->field("mail_quota")) : std::string();
        // The account's id and the moment it was asked, by this provider's clock, which its standing is stamped by: a
        // mail session signed in by the password lasts only while the account's sign-ins from then on still hold.
        const std::string signed_in = who ? who->id + "\t" + std::to_string(wall::now_ms()) : std::string();
        // A client mail does not guard itself, one on its machine or behind a forwarder there, is counted at the account
        // here, under a key of mail's own so a mail app with an old password never holds up its user's web sign-in.
        const bool counted = args.size() > 3 && args[3] == "unguarded";
        std::string acct = "mail:" + (who ? std::string(who->username()) : user);
        socketley::ascii::lower_in_place(acct);
        if (const int64_t now = wall::now_sec(); counted && m_limits.wait(acct, now, account_free) > 0)
        {
            // A burst held up only by its own checks still running waits for one to end, as only an answer counts it.
            if (auto& waiting = m_mail_waiting[acct]; m_limits.held_here(acct, now, account_free) &&
                                                      waiting.size() < mail_waiting_max)
            {
                std::string again(command_marker);
                for (const auto& a : args)
                    again += a + "\n";
                waiting.push_back([this, ticket, again = std::move(again)] { command(ticket, again); });
                return;
            }
            ++m_c.barred;
            answer_command(ticket, "error: wait");
            wake_mail(acct);
            return;
        }
        if (counted)
            hold_keys({acct});
        check_mail_password(who, args.size() > 2 ? args[2] : std::string(),
                            [this, ticket, name, email, quota, signed_in, acct, counted](bool ok) {
            if (counted)
                release({acct});
            if (ok)
                answer_command(ticket, "ok " + name + "\t" + email + "\t" + quota + "\t" + signed_in);
            else if (counted)
                return count_failed({acct}, wall::now_sec(), [this, ticket, acct] {
                    answer_command(ticket, "error: no");
                    wake_mail(acct);
                });
            else
                answer_command(ticket, "error: no");
            if (counted)
                wake_mail(acct);
        });
        return;
    }
    if (action == "add")
    {
        field_list fields{{"username", user}, {"created", std::to_string(wall::now_sec())}};
        std::string password;
        for (size_t i = 2; i < args.size(); ++i)
        {
            const std::string& a = args[i];
            const bool more = i + 1 < args.size();
            if (a == "--password" && more)
                password = args[++i];
            else if (a == "--name" && more)
                fields.emplace_back("name", args[++i]);
            else if (a == "--email" && more)
                fields.emplace_back("email", args[++i]);
            else if (a == "--groups" && more)
                fields.emplace_back("groups", args[++i]);
            else if (a == "--reset")
                fields.emplace_back("reset", "1");
            else if (a == "--set" && more)
            {
                const std::string& kv = args[++i];
                const size_t eq = kv.find('=');
                if (eq == std::string::npos || eq == 0)
                {
                    answer_command(ticket, "error: --set takes name=value");
                    return;
                }
                if (kv.compare(0, eq, "username") == 0 || kv.compare(0, eq, "created") == 0)
                {
                    answer_command(ticket, "error: the field " + kv.substr(0, eq) + " is set by the provider, not by --set");
                    return;
                }
                fields.emplace_back(kv.substr(0, eq), kv.substr(eq + 1));
            }
            else
            {
                answer_command(ticket, "error: idp-user add takes --password, --name, --email, --groups, --set "
                                       "name=value and --reset, not '" + a + "'");
                return;
            }
        }
        for (const auto& [k, v] : fields)
            if (k == "password" || k == "revoked_before" || k.starts_with(passkey_prefix) || k == "passkey_second" ||
                k.starts_with(link_prefix))
            {
                answer_command(ticket, "error: the field " + k + " is set by the provider, not by --set");
                return;
            }
        if (const std::string why = admin_email(fields); !why.empty())
        {
            answer_command(ticket, "error: " + why);
            return;
        }
        if (m_accounts.by_name(user))
        {
            answer_command(ticket, "error: the username \"" + user + "\" is taken");
            return;
        }
        if (!password.empty())
            if (const std::string problem = socketley::crypto::password_problem(password, user); !problem.empty())
            {
                answer_command(ticket, "error: " + problem);
                return;
            }
        auto create = [this, ticket](field_list f)
        {
            std::string id, why;
            if (!m_accounts.create(f, id, why))
                answer_command(ticket, "error: " + why);
            else
                answer_durable(ticket, id + "\n");
        };
        if (password.empty())
            create(std::move(fields));
        else
            hash_password(password, [this, ticket, create, fields = std::move(fields)](std::string hash) mutable {
            if (hash.empty())
            {
                answer_command(ticket, "error: the password could not be hashed");
                return;
            }
                fields.emplace_back("password", std::move(hash));
                fields.emplace_back("password_set", std::to_string(wall::now_sec()));
                create(std::move(fields));
            });
        return;
    }
    const account* who = m_accounts.by_name(user);
    if (!who)
    {
        answer_command(ticket, "error: no account \"" + user + "\"");
        return;
    }
    const std::string id = who->id;
    // Through write_account, the one door every change of an account takes, so what follows a change follows these.
    auto apply = [this, ticket, id](const field_list& f, std::string_view done)
    {
        std::string why;
        if (!write_account(id, f, why))
            answer_command(ticket, "error: " + why);
        else
            answer_durable(ticket, std::string(done));
    };
    // passkey <user> list | remove <name> | remove-all: an admin takes an account's passkeys away, as for a lost phone.
    if (action == "passkey")
    {
        field_list change;
        const std::string out = passkey_command(*who, args, change);
        if (change.empty())
            answer_command(ticket, out);
        else
            apply(change, out);
        return;
    }
    // totp <user> on|off: a second step of signing in, its key given once to put into an authenticator app.
    if (action == "totp")
    {
        const std::string how = args.size() > 2 ? args[2] : std::string();
        if (how == "off")
        {
            apply({{"totp", ""}}, "ok");
            return;
        }
        if (how != "on")
        {
            answer_command(ticket, "error: idp-user totp <user> on|off");
            return;
        }
        const std::string seed = random_string(20);
        if (seed.empty())
        {
            answer_command(ticket, "error: no randomness for a key");
            return;
        }
        const std::string key = base32_encode(seed);
        apply({{"totp", key}}, totp_uri(url_host(m_issuer), user, key) + "\nkey: " + key);
        return;
    }
    // drive-password <user> add <label> | revoke <label> | list: a password each device signs in to a storage's
    // network drives with (SMB's NTLMv2), kept as its NT hash only, which never leaves this process: a storage asks
    // `ntlm` to check a sign-in. Revoking one ends the device's open sessions by the sid it signed in under.
    if (action == "drive-password")
    {
        const std::string how = args.size() > 2 ? args[2] : std::string(), label = args.size() > 3 ? args[3] : std::string();
        std::vector<drive_key> keys = drive_keys_of(*who);
        if (how == "list")
        {
            std::string out;
            for (const drive_key& k : keys)
                out += k.label + "\t" + k.id + "\tcreated " + std::to_string(k.created) + "\tlast used " +
                       (k.used ? std::to_string(k.used) : std::string("never")) + "\n";
            answer_command(ticket, out);
            return;
        }
        if (label.empty() || label.find_first_of("\t\n") != std::string::npos || label.size() > 64 ||
            (how != "add" && how != "revoke"))
        {
            answer_command(ticket, "error: idp-user drive-password <user> add <label> | revoke <label> | list");
            return;
        }
        const auto at = std::find_if(keys.begin(), keys.end(), [&](const drive_key& k) { return k.label == label; });
        if (how == "revoke")
        {
            if (at == keys.end())
            {
                answer_command(ticket, "error: " + user + " has no drive password named " + label);
                return;
            }
            // The device's sessions end by its sid, for as long as a drive's check of them takes to see it.
            const int64_t now = wall::now_sec();
            field_list f = sign_out_fields(*who, at->id, now + drive_ended_secs, now);
            keys.erase(at);
            f.emplace_back("drive_keys", drive_keys_field(keys));
            apply(f, "ok");
            return;
        }
        if (at != keys.end() || keys.size() >= 10)
        {
            answer_command(ticket, at != keys.end() ? "error: " + user + " has a drive password named " + label + " already"
                                                    : "error: " + user + " has ten drive passwords; revoke one first");
            return;
        }
        // 24 letters and digits of base32, about 120 bits, in groups of four as a mount dialog takes them.
        const std::string raw = random_string(24), id_raw = random_string(8);
        if (raw.size() != 24 || id_raw.size() != 8)
        {
            answer_command(ticket, "error: no randomness for a password");
            return;
        }
        static constexpr char alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";
        std::string pw;
        for (size_t i = 0; i < 24; ++i)
            pw += std::string(i && i % 4 == 0 ? "-" : "") + alphabet[static_cast<unsigned char>(raw[i]) % 32];
        drive_key k;
        k.label   = label;
        k.id      = hex_encode(id_raw);
        k.nt_hash = hex_encode(ntlm::nt_hash(pw));
        // Its Kerberos keys too, while the password is known: the realm of the idp's first domain.
        k.krb = drive_kerberos_keys(pw, realm_of(m_owner.get_domains()), who->username());
        k.created = wall::now_sec();
        keys.push_back(std::move(k));
        apply({{"drive_keys", drive_keys_field(keys)}}, pw);
        return;
    }
    // app-password <user> add <label> | remove <label> | list: passwords a mail app signs in with, each its own.
    if (action == "app-password")
    {
        const std::string how = args.size() > 2 ? args[2] : std::string(), label = args.size() > 3 ? args[3] : std::string();
        const auto parse_lines = [](const account* a) {
            std::vector<std::string> out;
            for (std::string_view rest = a ? a->field("app_passwords") : std::string_view{}; !rest.empty();)
            {
                const size_t nl = rest.find('\n');
                if (const std::string_view l = rest.substr(0, nl); !l.empty())
                    out.emplace_back(l);
                rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
            }
            return out;
        };
        std::vector<std::string> lines = parse_lines(who);
        const auto label_of = [](const std::string& l) { return l.substr(0, l.find('\t')); };
        if (how == "list")
        {
            std::string out;
            for (const auto& l : lines)
                out += label_of(l) + "\n";
            answer_command(ticket, out);
            return;
        }
        if (label.empty() || label.find_first_of("\t\n") != std::string::npos || label.size() > 64 ||
            (how != "add" && how != "remove"))
        {
            answer_command(ticket, "error: idp-user app-password <user> add <label> | remove <label> | list");
            return;
        }
        const bool had = std::any_of(lines.begin(), lines.end(), [&](const std::string& l) { return label_of(l) == label; });
        if (how == "remove")
        {
            if (!had)
            {
                answer_command(ticket, "error: " + user + " has no app password named " + label);
                return;
            }
            std::erase_if(lines, [&](const std::string& l) { return label_of(l) == label; });
            std::string joined;
            for (const auto& l : lines)
                joined += l + "\n";
            apply({{"app_passwords", joined}}, "ok");
            return;
        }
        if (had || lines.size() >= 10)
        {
            answer_command(ticket, had ? "error: " + user + " has an app password named " + label + " already"
                                       : "error: " + user + " has ten app passwords; remove one first");
            return;
        }
        // Four groups of four letters, typed on a phone without a mistake, about 75 bits.
        const std::string raw = random_string(16);
        if (raw.size() != 16)
        {
            answer_command(ticket, "error: no randomness for a password");
            return;
        }
        std::string pw;
        for (size_t i = 0; i < 16; ++i)
            pw += std::string(i && i % 4 == 0 ? "-" : "") + static_cast<char>('a' + static_cast<unsigned char>(raw[i]) % 26);
        hash_password(pw, [this, apply, parse_lines, ticket, id, user, label, pw](std::string hash) {
            if (hash.empty())
            {
                answer_command(ticket, "error: the password could not be hashed");
                return;
            }
            // Read again here, since another change to the list may have landed while the hash ran.
            const std::vector<std::string> lines = parse_lines(m_accounts.by_id(id));
            const auto label_of = [](const std::string& l) { return l.substr(0, l.find('\t')); };
            if (lines.size() >= 10 || std::any_of(lines.begin(), lines.end(), [&](const std::string& l) { return label_of(l) == label; }))
            {
                answer_command(ticket, "error: " + user + " has ten app passwords or one named " + label + " already");
                return;
            }
            std::string joined;
            for (const auto& l : lines)
                joined += l + "\n";
            joined += label + "\t" + hash + "\t" + std::to_string(wall::now_sec()) + "\n";
            apply({{"app_passwords", joined}}, pw);
        });
        return;
    }
    if (action == "passwd")
    {
        std::string password;
        bool reset = false;
        for (size_t i = 2; i < args.size(); ++i)
            if (args[i] == "--password" && i + 1 < args.size())
                password = args[++i];
            else if (args[i] == "--reset")
                reset = true;
            else
            {
                answer_command(ticket, "error: idp-user passwd takes --password and --reset, not '" + args[i] + "'");
                return;
            }
        if (const std::string problem = socketley::crypto::password_problem(password, user); !problem.empty())
        {
            answer_command(ticket, "error: " + problem);
            return;
        }
        hash_password(password, [this, ticket, apply, reset](std::string hash) {
            if (hash.empty())
            {
                answer_command(ticket, "error: the password could not be hashed");
                return;
            }
            const std::string now = std::to_string(wall::now_sec());
            apply({{"password", std::move(hash)}, {"password_set", now}, {"revoked_before", std::to_string(wall::now_ms())},
                   {"reset", reset ? "1" : ""}, {"app_passwords", ""}, {"drive_keys", ""}},
                  "");
        });
        return;
    }
    if (action == "set")
    {
        field_list f;
        for (size_t i = 2; i < args.size(); ++i)
        {
            const size_t eq = args[i].find('=');
            if (eq == std::string::npos || eq == 0)
            {
                answer_command(ticket, "error: set takes name=value, an empty value to remove the field");
                return;
            }
            std::string k = args[i].substr(0, eq);
            if (k == "password" || k == "revoked_before")
            {
                answer_command(ticket, "error: the field " + k + " is set by the provider; use passwd or logout");
                return;
            }
            // A passkey is made by its authenticator on the account page, so a field of one is no text to give.
            if (k.starts_with(passkey_prefix) || k == "passkey_second")
            {
                answer_command(ticket, "error: the field " + k + " is set by the provider; use idp-user passkey");
                return;
            }
            // A provider's link is made by a sign-in there, which alone shows whose it is; it can only be taken away.
            if (k.starts_with(link_prefix) && eq + 1 != args[i].size())
            {
                answer_command(ticket, "error: the field " + k + " is made by a sign-in through that provider; "
                                       "only " + k + "= (empty) unlinks it");
                return;
            }
            f.emplace_back(std::move(k), args[i].substr(eq + 1));
        }
        if (f.empty())
        {
            answer_command(ticket, "error: set needs name=value");
            return;
        }
        if (const std::string why = admin_email(f); !why.empty())
        {
            answer_command(ticket, "error: " + why);
            return;
        }
        // A runtime that takes a sign-in knows the account by the username it carries, so a new one ends the old.
        if (std::any_of(f.begin(), f.end(),
                        [&](const auto& kv) { return kv.first == "username" && kv.second != who->username(); }))
            f.emplace_back("revoked_before", std::to_string(wall::now_ms()));
        apply(f, "");
        return;
    }
    if (action == "disable" || action == "enable")
    {
        apply({{"disabled", action == "disable" ? "1" : ""}}, "");
        return;
    }
    if (action == "logout")
    {
        // Its app and drive passwords too, as signing out everywhere on the account page ends them.
        apply({{"revoked_before", std::to_string(wall::now_ms())}, {"app_passwords", ""}, {"drive_keys", ""}}, "");
        return;
    }
    if (action == "remove")
    {
        std::string why;
        if (!m_accounts.remove(id, why))
            answer_command(ticket, "error: " + why);
        else if (revoke_ssh([&](const auto& c) { return c.sub == id; }, why) < 0)
            answer_command(ticket, "error: the account is removed, but its SSH certificates are not revoked: " + why);
        else
            answer_durable(ticket, "");
        return;
    }
    if (action == "show")
    {
        std::string out = "id: " + id + "\n";
        // A drive password's NT hash signs in as the password does, so it is said by its devices only.
        for (const auto& [k, v] : who->fields)
        {
            // A provider's link: its id of the person, and the address it vouched for where it did.
            std::string link;
            if (k.starts_with(link_prefix))
            {
                const std::string_view sub = std::string_view(v).substr(0, v.find('\t'));
                const std::string shown = link_shown(v);
                link = std::string(sub) + (shown != sub ? " (" + shown + ")" : std::string());
            }
            out += k + ": " +
                   (k == "password"                ? std::string("(set)")
                    : k == "drive_keys"            ? std::to_string(drive_keys_of(*who).size()) + " device(s)"
                    : k.starts_with(link_prefix)   ? link
                                                   : v) +
                   "\n";
        }
        answer_command(ticket, out);
        return;
    }
    answer_command(ticket, "error: unknown action '" + action +
                               "'; idp-user takes add, passwd, set, disable, enable, logout, remove, show, list, "
                               "import, totp, passkey, app-password and drive-password");
}

void idp_run::import_page(uint64_t ticket, std::string_view reply)
{
    storage_rpc::reply r;
    if (!storage_rpc::decode(reply, storage_rpc::op::users, r))
    {
        answer_command(ticket, "error: the answer is not a storage's list of users");
        return;
    }
    if (!r.ok)
    {
        answer_command(ticket, "error: " + r.message);
        return;
    }
    // A user is taken with the password hash it has there, which is the same scrypt this provider checks; one whose
    // name is an account here already is left as the account is.
    size_t kept = 0;
    std::vector<field_list> fresh;
    std::string admins;
    for (const auto& u : r.objects)
    {
        if (m_accounts.by_name(u.key))
        {
            ++kept;
            continue;
        }
        field_list f{{"username", u.key}, {"created", std::to_string(wall::now_sec())}};
        for (const auto& [k, v] : u.metadata)
        {
            if (v.empty())
                continue;
            // An admin here is root by SSH certificate, more than a storage's admin may hand out, so it is only said.
            if (k == "admin")
            {
                if (v == "1")
                    admins += u.key + " was an admin of the storage and is none here; idp-user " +
                              std::string(m_owner.get_name()) + " set " + u.key + " groups=admins makes it one\n";
            }
            // A storage user's e-mail is taken as one nobody here vouched for.
            else if (k == "name" || (k == "email" && email_problem(v).empty()) || k == "password" || k == "reset")
                f.emplace_back(k, v);
        }
        fresh.push_back(std::move(f));
    }
    std::string errors;
    const size_t added = m_accounts.create_many(fresh, errors);
    answer_durable(ticket, std::to_string(added) + " " + std::to_string(kept) + "\n" + errors + admins);
}

// ─── Shards ─────────────────────────────────────────────────────────────────

idp_run::standing_update idp_run::standing_changed()
{
    const auto line_of = [](const account& a)
    {
        std::string line;
        // An id a line cannot hold is left out, so its sessions are refused rather than misread.
        if (a.id.find_first_of(" \t\r\n") != std::string::npos)
            return line;
        standing s;
        const std::string_view before = a.field("revoked_before");
        std::from_chars(before.data(), before.data() + before.size(), s.revoked_before);
        s.admin = a.in_group("admins");
        s.disabled = a.disabled();
        s.reset = a.field("reset") == "1";
        if (const std::string_view u = a.username(); u.find_first_of(" \t\r\n") == std::string_view::npos)
            s.username = std::string(u);
        // Its groups, a word each, for the runtimes that grant by them (a stream's Group:<name>).
        for (std::string_view g = a.field("groups"); !g.empty();)
        {
            const size_t comma = g.find(',');
            const std::string_view one = g.substr(0, comma);
            if (!one.empty() && one.find_first_of(" \t\r\n,") == std::string_view::npos)
                s.groups.emplace_back(one);
            g = comma == std::string_view::npos ? std::string_view{} : g.substr(comma + 1);
        }
        for (const auto& [k, v] : a.fields)
            if (k.starts_with(signed_out_prefix) && k.size() > signed_out_prefix.size())
                s.ended.push_back(k.substr(signed_out_prefix.size()));
        append_standing(line, a.id, s);
        return line;
    };
    standing_update u;
    std::vector<std::string> dirty;
    u.all = m_accounts.take_standing_dirty(dirty);
    if (u.all)
        m_accounts.each([&](const account& a) { u.lines.emplace_back(a.id, line_of(a)); });
    else
        for (std::string& id : dirty)
        {
            const account* a = m_accounts.by_id(id);
            u.lines.emplace_back(std::move(id), a ? std::optional<std::string>(line_of(*a)) : std::nullopt);
        }
    return u;
}

std::string idp_run::standing_doc(standing_lines& lines, standing_update u)
{
    if (u.all)
        lines.clear();
    for (auto& [id, line] : u.lines)
    {
        if (line)
            lines[id] = std::move(*line);
        else
            lines.erase(id);
    }
    size_t bytes = standing_format.size();
    for (const auto& [id, line] : lines)
        bytes += line.size();
    std::string doc;
    doc.reserve(bytes);
    doc.append(standing_format);
    for (const auto& [id, line] : lines)
        doc.append(line);
    return doc;
}

bool idp_run::publish_standing()
{
    // Made again only after a change to what it is made of: a token refreshed or a name changed leaves it as it was.
    if (m_reader || m_accounts.standing_changes() == m_standing_at)
        return true;
    const uint64_t at = m_accounts.standing_changes();
    // Synced, since a crash that brought back the file before a sign-out would let its sessions in again.
    std::string why;
    const std::string path = idp_standing_path(m_owner.get_name());
    if (!replace_file(path, standing_doc(*m_standing_lines, standing_changed()), durability::data_and_dir, &why))
    {
        LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": " + path + " could not be written: " + why).c_str());
        return false;
    }
    m_standing_at = at;
    return true;
}

void idp_run::write_standing()
{
    if (m_standing_writing)
        return;
    const uint64_t at = m_accounts.standing_changes();
    const auto release = [this](uint64_t upto)
    {
        auto waiting = std::move(m_standing_waiters);
        m_standing_waiters.clear();
        for (auto& [need, then] : waiting)
        {
            if (need <= upto)
                then();
            else
                m_standing_waiters.emplace_back(need, std::move(then));
        }
    };
    if (at == m_standing_at || m_reader)
    {
        release(UINT64_MAX);
        return;
    }
    if (!m_standing_attached || !m_standing_pool.enabled())
    {
        publish_standing();
        release(at);
        return;
    }
    m_standing_writing = true;
    // A file of every account's line, 10 ms of the loop's at 100,000 accounts, so only the lines that changed are made
    // here and the file on the thread.
    auto update = std::make_shared<standing_update>(standing_changed());
    auto why = std::make_shared<std::string>();
    auto ok = std::make_shared<bool>(false);
    m_standing_pool.submit(0,
        [lines = m_standing_lines, update, why, ok, path = idp_standing_path(m_owner.get_name())]
        {
            *ok = replace_file(path, standing_doc(*lines, std::move(*update)), durability::data_and_dir, why.get());
        },
        [this, alive = m_alive, at, why, ok, release]
        {
            if (!*alive)
                return;
            m_standing_writing = false;
            if (*ok)
                m_standing_at = at;
            else
                LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": " + idp_standing_path(m_owner.get_name()) +
                          " could not be written: " + *why).c_str());
            // Answered either way, as the line before this took it: the next change tries the file again.
            release(at);
            write_standing();
        });
}

void idp_run::publish_accounts(std::function<void()> then)
{
    // The other shards are told where the journal ends before anyone is answered, since write_standing() answers at
    // once when no account's standing changed, and a reader asked next read the account as it was before.
    if (m_shards > 1 && !m_reader)
    {
        const uint64_t id = m_accounts.journal_id(), end = m_accounts.journal_end();
        if (id != m_told_id || end != m_told_end)
        {
            m_told_id = id;
            m_told_end = end;
            m_owner.shard_stats_table().publish_words(end, id);
        }
    }
    if (then)
        m_standing_waiters.emplace_back(m_accounts.standing_changes(), std::move(then));
    write_standing();
}

void idp_run::catch_up(std::function<void()> then)
{
    if (!m_reader)
    {
        if (then)
            then();
        return;
    }
    if (m_reloading)
    {
        if (then)
            m_reload_waiters.push_back(std::move(then));
        return;
    }
    // The length before the journal it is of, since shard 0 says the journal first.
    auto& table = m_owner.shard_stats_table();
    const uint64_t end = table.word_at(0, 0);
    const uint64_t id = table.word_at(0, 1);
    if (m_accounts.follow(id, end))
    {
        if (then)
            then();
        return;
    }
    // Shard 0 has begun a new journal behind a snapshot, which is read whole.
    ++m_c.reopened;
    const auto failed = [this](const std::string& why)
    {
        // Said once a reason, since it is tried again at the next request.
        if (why != m_follow_error)
            LOG_WARN(("idp " + std::string(m_owner.get_name()) + " shard " + std::to_string(m_shard) +
                      ": shard 0's accounts could not be read: " + why)
                         .c_str());
        m_follow_error = why;
    };
    const std::string dir = idp_accounts_dir(m_owner.get_name());
    if (!m_standing_attached || !m_standing_pool.enabled())
    {
        std::string why;
        if (!m_accounts.follow_open(dir, why))
            failed(why);
        else
        {
            m_follow_error.clear();
            m_accounts.follow(id, end);
        }
        if (then)
            then();
        return;
    }
    // Hundreds of milliseconds of the loop's at 100,000 accounts, so read on the thread into a store of its own while
    // the loop goes on with what needs no account.
    m_reloading = true;
    if (then)
        m_reload_waiters.push_back(std::move(then));
    auto fresh = std::make_shared<account_store>();
    auto why = std::make_shared<std::string>();
    auto ok = std::make_shared<bool>(false);
    m_standing_pool.submit(0, [fresh, why, ok, dir] { *ok = fresh->follow_open(dir, *why); },
        [this, alive = m_alive, fresh, why, ok, failed]
        {
            if (!*alive)
                return;
            m_reloading = false;
            auto waiting = std::move(m_reload_waiters);
            m_reload_waiters.clear();
            if (!*ok)
            {
                // Tried again at the next request, as the old store goes on serving.
                failed(*why);
                for (auto& w : waiting)
                    w();
                return;
            }
            m_follow_error.clear();
            m_accounts.take_followed(*fresh);
            // The accounts taken out are freed on the thread too, which at this size is milliseconds more.
            m_standing_pool.submit(0, [fresh] { fresh->close(); }, [] {});
            // The records written since it was read, and then whoever waited for them.
            catch_up();
            for (auto& w : waiting)
                catch_up(std::move(w));
        });
}

bool idp_run::cross(uint32_t shard, const shard_call& call, std::function<void(bool, std::string_view)> then)
{
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
        return false;
    const uint64_t cookie = m_next_cookie++;
    m_crossed.emplace(cookie, std::move(then));
    if (!mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), shard), encode_call(call)))
    {
        m_crossed.erase(cookie);
        return false;
    }
    ++m_c.crossed;
    return true;
}

std::string_view idp_run::request_from() const
{
    return m_owner.get_name();
}

void idp_run::on_request_reply(uint64_t cookie, request_status st, std::string_view reply)
{
    // An answer nobody waits for any more, since this shard stopped.
    const auto it = m_crossed.find(cookie);
    if (it == m_crossed.end())
        return;
    auto then = std::move(it->second);
    m_crossed.erase(it);
    then(st == request_status::ok, reply);
}

bool idp_run::write_account(const std::string& id, const field_list& fields, std::string& why)
{
    const account* a = m_accounts.by_id(id);
    field_list set;
    for (const auto& [k, v] : fields)
        if (!k.starts_with('?'))
            set.emplace_back(k, v);
        else if (!a || a->field(std::string_view(k).substr(1)) != v)
        {
            why = std::string(changed_meanwhile);
            return false;
        }
    // Disabled or made to reset its password ends every sign-in it had for good, as a sign-out everywhere does: what
    // `enable` or a new password lets in again is a new sign-in, never the sessions, tokens and refresh families from
    // before (Keycloak's CVE-2026-96460 class).  Stamped here, where every change of an account is written.
    if (std::any_of(set.begin(), set.end(), [](const auto& kv) {
            return (kv.first == "disabled" || kv.first == "reset") && kv.second == "1";
        }) &&
        std::none_of(set.begin(), set.end(), [](const auto& kv) { return kv.first == "revoked_before"; }))
        set.emplace_back("revoked_before", std::to_string(wall::now_ms()));
    // Disabled, its app and drive passwords go too, as a sign-out everywhere ends them: enable brings back none, and
    // the devices of whoever it was disabled against stay out.
    if (std::any_of(set.begin(), set.end(), [](const auto& kv) { return kv.first == "disabled" && kv.second == "1"; }))
    {
        for (const char* f : {"app_passwords", "drive_keys", "passkey_second"})
            if (std::none_of(set.begin(), set.end(), [f](const auto& kv) { return kv.first == f; }))
                set.emplace_back(f, "");
        // Its passkeys too, which are devices as much: one an intruder added does not come back with `enable`; and the
        // providers linked to it, for the same reason.
        if (a)
        {
            for (auto it = a->fields.lower_bound(passkey_prefix);
                 it != a->fields.end() && it->first.starts_with(passkey_prefix); ++it)
                set.emplace_back(it->first, "");
            for (auto it = a->fields.lower_bound(link_prefix); it != a->fields.end() && it->first.starts_with(link_prefix); ++it)
                if (std::none_of(set.begin(), set.end(), [&](const auto& kv) { return kv.first == it->first; }))
                    set.emplace_back(it->first, "");
        }
    }
    // A provider's person names one account, the first linked: a second link of theirs is refused, wherever it comes from.
    for (const auto& [k, v] : set)
        if (k.starts_with(link_prefix) && !v.empty())
            if (const account* other = m_accounts.by_link(std::string_view(k).substr(link_prefix.size()),
                                                          std::string_view(v).substr(0, v.find('\t')));
                other && other->id != id)
            {
                why = "that sign-in is another account's";
                return false;
            }
    if (!m_accounts.update(id, set, why))
        return false;
    // Signed out everywhere, disabled, reset, or its groups changed: its SSH certificates end now, not in hours, as one
    // made before may carry a principal it no longer has.
    const bool ends = std::any_of(set.begin(), set.end(), [](const auto& kv) {
        return (kv.first == "revoked_before" && !kv.second.empty()) || kv.first == "groups" ||
               ((kv.first == "disabled" || kv.first == "reset") && kv.second == "1");
    });
    if (std::string w; ends && revoke_ssh([&](const auto& c) { return c.sub == id; }, w) < 0)
        LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": " + w).c_str());
    return true;
}

void idp_run::update_account(const std::string& id, field_list fields,
                             std::function<void(bool, const std::string&)> then)
{
    if (!m_reader)
    {
        std::string why;
        if (!write_account(id, fields, why))
        {
            then(false, why);
            return;
        }
        // Answered, and told to the other shards, once the change is on the disk.
        m_accounts.when_durable([this, then](bool durable) {
            publish_accounts([then, durable] {
                then(durable, durable ? std::string() : std::string("the change could not be written to the disk"));
            });
        });
        return;
    }
    auto answered = [this, then](bool delivered, std::string_view reply)
    {
        bool ok = false;
        std::string why;
        if (!delivered || !decode_result(reply, ok, why))
        {
            ok = false;
            why = "shard 0, which keeps the accounts, did not answer";
        }
        // Shard 0 said the change before it answered, so it is read here before anything is answered from it.
        catch_up([then, ok, why] { then(ok, why); });
    };
    if (!cross(0, shard_call{shard_call::update, id, std::move(fields), 0}, answered))
        then(false, "shard 0, which keeps the accounts, cannot be asked");
}

void idp_run::feed_call(uint64_t ticket, std::string_view asker, std::string_view call)
{
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
        return;
    const auto refuse = [&](int status, std::string_view code, const std::string& msg) {
        std::string body = "{\"status\":" + std::to_string(status) + ",\"body\":{\"code\":";
        json::quote_into(body, code);
        body += ",\"message\":";
        json::quote_into(body, msg);
        mgr->requests().complete_deferred(ticket, request_status::ok, body + "}}");
    };
    // The accounts go to the one search runtime --search names, and to no other runtime of the daemon.
    const std::string_view to = m_owner.get_search_runtime();
    if (to.empty() || asker != to)
        return refuse(403, "forbidden", std::string(m_owner.get_name()) + " gives its accounts to " +
                                            (to.empty() ? std::string("no search runtime (--search names one)")
                                                        : "the search runtime " + std::string(to) + " alone"));
    if (m_owner.get_search_builtin())
        return refuse(403, "forbidden", std::string(m_owner.get_name()) +
                                            " keeps its people search itself (--search-builtin): --search rests");
    if (!m_feed)
        return refuse(503, "unavailable", "the accounts' changes are kept by shard 0");
    std::string reply = m_feed->answer(call);
    // What it sends is on the disk first, so a search runtime never holds an account a crash takes back.
    m_accounts.when_durable([this, ticket, reply = std::move(reply)](bool) {
        if (auto* m = m_owner.get_runtime_manager())
            m->requests().complete_deferred(ticket, request_status::ok, reply);
    });
}

void idp_run::shard_answer(uint64_t ticket, std::string_view payload)
{
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
        return;
    shard_call call;
    if (!decode_call(payload, call))
    {
        mgr->requests().complete_deferred(ticket, request_status::ok, {});
        return;
    }
    ++m_c.crossings_served;
    switch (call.op)
    {
        case shard_call::presence:
        {
            std::string sid;
            bool on = false;
            for (const auto& [k, v] : call.fields)
            {
                if (k == "sid")
                    sid = v;
                else if (k == "on")
                    on = v == "1";
            }
            note_session(call.key, sid, call.at, on);
            mgr->requests().complete_deferred(ticket, request_status::ok, {});
            return;
        }
        case shard_call::command:
        {
            // A change another shard's admin page asks for, made here as `socketley idp-user` would make it.
            if (m_reader)
            {
                mgr->requests().complete_deferred(ticket, request_status::ok, "error: the accounts are written by shard 0");
                return;
            }
            std::vector<std::string> args;
            for (auto& [k, v] : call.fields)
                if (k == "a")
                    args.push_back(std::move(v));
            run_command(std::move(args), [mgr, ticket](std::string text) {
                mgr->requests().complete_deferred(ticket, request_status::ok, text);
            });
            return;
        }
        case shard_call::kdc:
        {
            std::string req, reply;
            for (const auto& [k, v] : call.fields)
                if (k == "req" && !hex_decode(v, req))
                    req.clear();
            if (m_kdc && !req.empty())
                reply = m_kdc->answer(req);
            mgr->requests().complete_deferred(ticket, request_status::ok, hex_encode(reply));
            return;
        }
        case shard_call::ceremony_take:
        {
            // Taken whole, so a passkey's answer is checked once, whichever shard it lands on.
            ceremony c;
            const bool live = take_local_ceremony(call.key, c);
            mgr->requests().complete_deferred(ticket, request_status::ok, encode_ceremony(live ? &c : nullptr));
            return;
        }
        case shard_call::flow_take:
        {
            // Taken whole, so a provider's answer is taken once, whichever shard it lands on.
            upstream_flow f;
            const bool live = take_local_flow(call.key, f);
            mgr->requests().complete_deferred(ticket, request_status::ok, encode_flow(live ? &f : nullptr));
            return;
        }
        case shard_call::create:
        {
            // An account a provider's sign-in makes, under a username free here; its id is the answer.
            std::string id, why;
            const bool ok = !m_reader && create_account_here(call.key, call.fields, id, why);
            if (!ok)
            {
                mgr->requests().complete_deferred(ticket, request_status::ok,
                                                  encode_result(false, m_reader ? "the accounts are written by shard 0" : why));
                return;
            }
            m_accounts.when_durable([this, ticket, id](bool durable) {
                publish_accounts([this, ticket, durable, id] {
                    if (auto* m = m_owner.get_runtime_manager())
                        m->requests().complete_deferred(ticket, request_status::ok,
                            encode_result(durable, durable ? id : "the account could not be written to the disk"));
                });
            });
            return;
        }
        case shard_call::pending_take:
        {
            // Taken whole, so one shard at a time keeps it and a second step taken twice finds it once.
            const auto it = m_pending.find(call.key);
            const bool live = it != m_pending.end() && it->second.until_s >= wall::now_sec();
            const std::string reply = encode_pending(live ? &it->second : nullptr);
            if (it != m_pending.end())
                m_pending.erase(it);
            mgr->requests().complete_deferred(ticket, request_status::ok, reply);
            return;
        }
        case shard_call::redeem:
        {
            // Good once, whatever the exchange at the asking shard comes to; a second asks that shard to revoke the first's.
            std::string_view client_id;
            for (const auto& [k, v] : call.fields)
                if (k == "client")
                    client_id = v;
            code_entry e;
            const code_use use = take_code(call.key, client_id, e);
            mgr->requests().complete_deferred(ticket, request_status::ok, encode_code(use, &e));
            return;
        }
        case shard_call::update:
        {
            std::string why;
            const bool ok = !m_reader && write_account(call.key, call.fields, why);
            if (m_reader)
                why = "the accounts are written by shard 0";
            if (!ok)
            {
                mgr->requests().complete_deferred(ticket, request_status::ok, encode_result(false, why));
                return;
            }
            m_accounts.when_durable([this, ticket](bool durable) {
                publish_accounts([this, ticket, durable] {
                    if (auto* m = m_owner.get_runtime_manager())
                        m->requests().complete_deferred(ticket, request_status::ok,
                            encode_result(durable, durable ? "" : "the change could not be written to the disk"));
                });
            });
            return;
        }
        case shard_call::miss:
            for_each_key(call, [&](const std::string& k) { m_limits.failed(k, call.at); });
            arm_tick();
            mgr->requests().complete_deferred(ticket, request_status::ok, {});
            return;
        case shard_call::hold:
            for_each_key(call, [&](const std::string& k) { m_limits.begun_elsewhere(k, call.at); });
            arm_tick();
            mgr->requests().complete_deferred(ticket, request_status::ok, {});
            return;
        case shard_call::let_go:
            for_each_key(call, [&](const std::string& k) { m_limits.ended_elsewhere(k); });
            mgr->requests().complete_deferred(ticket, request_status::ok, {});
            return;
        case shard_call::device_decide:
        {
            std::string allow, sub;
            for (const auto& [k, v] : call.fields)
            {
                if (k == "allow")
                    allow = v;
                else if (k == "sub")
                    sub = v;
            }
            const bool ok = !sub.empty() && decide_device(call.key, allow == "1", sub, call.at);
            mgr->requests().complete_deferred(ticket, request_status::ok, encode_result(ok, {}));
            return;
        }
        case shard_call::device_peek:
        {
            const auto u = m_user_codes.find(call.key);
            const auto d = u == m_user_codes.end() ? m_devices.end() : m_devices.find(u->second);
            const bool waiting = d != m_devices.end() && d->second.expires > call.at && d->second.state == device_entry::pending;
            mgr->requests().complete_deferred(ticket, request_status::ok,
                                              encode_device(waiting ? device_poll::pending : device_poll::gone,
                                                            waiting ? &d->second : nullptr));
            return;
        }
        case shard_call::device_ask:
        {
            std::string client_id;
            for (const auto& [k, v] : call.fields)
                if (k == "client_id")
                    client_id = v;
            device_entry e;
            const device_poll what = poll_device(call.key, client_id, call.at, e);
            mgr->requests().complete_deferred(ticket, request_status::ok,
                                              encode_device(what, what == device_poll::approved ? &e : nullptr));
            return;
        }
    }
    mgr->requests().complete_deferred(ticket, request_status::ok, {});
}

}   // namespace socketley::idp
