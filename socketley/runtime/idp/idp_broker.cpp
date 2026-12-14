// Signing in through another provider: a person sent to Google, Microsoft, Apple, GitHub, Discord, Steam or any
// OpenID provider, or mailed a code, and on their way back signed in to the account that provider's id of them is
// linked to, linked to an account that confirmed the same address, or given a new account.
//
// A flow is kept by the shard that began it under the token its `state` carries, for ten minutes, and taken once by
// the first answer at any shard (flow_take), as a passkey's ceremony is. It is bound to the browser by a cookie of its
// own, sent on the provider's way back (SameSite=None over https, as Apple posts its answer from its own site), and a
// link's or a proof's to the session that asked. An ID token is checked against the provider's JWK Set, fetched with
// its discovery document and kept an hour, again at once for a kid it lacks: its signature, iss, aud (azp beside
// others), exp, iat, the flow's nonce, and for a proof auth_time.

#include "idp_run.h"

#include <algorithm>
#include <charconv>
#include <memory>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/stat.h>

#include "idp_instance.h"
#include "idp_passkeys.h"
#include "../../shared/crypto/jws.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/crypto/oidc_token.h"
#include "../../shared/http/cookie.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/http/https_client.h"
#include "../../shared/ipc/mail_command.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/util/ascii.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/text_list.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::idp
{

namespace js = socketley::json;

namespace
{

constexpr int64_t flow_secs = 600;
// Flows a shard keeps, and those of one address or IPv6 site, the oldest of which a new one replaces.
constexpr size_t max_flows = 20000;
constexpr size_t max_flows_from = 64;
// New flows an address may begin: two a second, twenty at once, as passkey ceremonies.
constexpr double flow_rate = 2, flow_burst = 20;
// The browser's cookie a flow is bound to, of the provider's host alone.
constexpr std::string_view flow_binder_secure = "__Host-skl_idp_up";
constexpr std::string_view flow_binder_plain = "skl_idp_up";
// A fresh sign-in at a linked provider, which an account without a password proves itself again with.
constexpr std::string_view again_secure = "__Host-skl_idp_again";
constexpr std::string_view again_plain = "skl_idp_again";
constexpr int64_t again_secs = 600;
// How old a provider's auth_time may be for a proof, and an ID token's iat for any sign-in.
constexpr int64_t fresh_auth_secs = 300;
constexpr int64_t token_age_secs = 600;
// How long a discovery document and a JWK Set are kept, and how often a kid one lacks fetches the set again.
constexpr int64_t discovery_secs = 86400;
constexpr int64_t keys_secs = 3600;
constexpr int64_t keys_refetch_secs = 60;
constexpr size_t keys_refetches = 6;
// Codes mailed to one address, and from one address of a browser, within attempt_limits' window.
constexpr int mail_address_free = 5;
constexpr int mail_ip_free = 20;
constexpr int email_code_tries = 3;
// The answers read from a provider: its JSON and its documents.
constexpr size_t max_answer = 256 * 1024;

std::string claim_text(const claims& c, std::string_view k)
{
    const auto it = c.find(k);
    return it == c.end() ? std::string() : it->second;
}

bool all_hex(std::string_view s)
{
    return std::all_of(s.begin(), s.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}

// `n` decimal digits from the kernel's generator, uniform, empty where it gave none.
std::string fresh_digits(size_t n)
{
    std::string out;
    while (out.size() < n)
    {
        unsigned char b[16];
        if (!socketley::random_bytes(b, sizeof b))
            return {};
        for (const unsigned char x : b)
            if (x < 250 && out.size() < n)
                out += static_cast<char>('0' + x % 10);
    }
    return out;
}

// One exchange with a provider, on a pool thread: a client a thread, its roots loaded once.
struct fetched
{
    int status{0};
    std::string body;
    std::string why;
};

fetched fetch(std::string_view method, const std::string& url, std::string_view type, std::string_view body,
              const std::vector<std::pair<std::string, std::string>>& headers)
{
    thread_local std::unique_ptr<https_client::client> cl;
    thread_local std::string cl_why;
    fetched out;
    if (!cl)
    {
        cl = std::make_unique<https_client::client>();
        if (!cl->init(cl_why))
            cl_why = cl_why.empty() ? "no TLS" : cl_why;
        else
            cl_why.clear();
    }
    if (!cl_why.empty())
    {
        out.why = cl_why;
        return out;
    }
    https_client::reply rep;
    if (!cl->request(method, url, type, body, rep, out.why, 10, max_answer, headers))
        return out;
    out.status = rep.status;
    out.body = std::move(rep.body);
    return out;
}

std::string form_field(std::string_view k, std::string_view v)
{
    return std::string(k) + "=" + url_encode(v);
}

// An address a provider's addresses are made from: given (a test's mock, an enterprise server) or its own.
std::string base_of(const upstream& u)
{
    std::string b = u.issuer.empty() ? std::string(spec_of(u.name)->base) : u.issuer;
    while (!b.empty() && b.back() == '/')
        b.pop_back();
    return b;
}

std::string github_api(const upstream& u)
{
    return u.issuer.empty() ? std::string("https://api.github.com") : base_of(u) + "/api/v3";
}

std::string discord_authorize(const upstream& u)
{
    return u.issuer.empty() ? std::string("https://discord.com/oauth2/authorize") : base_of(u) + "/oauth2/authorize";
}

std::string steam_endpoint(const upstream& u)
{
    return base_of(u) + "/openid/login";
}

std::string steam_id_prefix(const upstream& u)
{
    return base_of(u) + "/openid/id/";
}

}   // namespace

// ─── The providers file ─────────────────────────────────────────────────────

void idp_run::load_providers()
{
    const int64_t now = wall::now_sec();
    if (now == m_providers_checked)
        return;
    m_providers_checked = now;
    const std::string path = idp_providers_path(m_owner.get_name());
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0)
    {
        m_upstreams.clear();
        m_providers_stamp.reset();
        return;
    }
    const socketley::file_stamp stamp = socketley::file_stamp::of(st);
    if (m_providers_stamp && *m_providers_stamp == stamp)
        return;
    m_providers_stamp = stamp;
    std::string text, why;
    std::vector<upstream> list;
    if (!socketley::read_file(path, text) || !parse_providers(text, list, why))
    {
        // A file that does not read keeps what was read last; the CLI writes it whole, so this is a hand's edit.
        LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": " + path + " is not taken: " +
                  (why.empty() ? std::string("it cannot be read") : why)).c_str());
        return;
    }
    std::vector<std::unique_ptr<upstream_state>> next;
    for (upstream& u : list)
    {
        auto st2 = std::make_unique<upstream_state>();
        // What was fetched of a provider whose settings stayed is kept.
        for (auto& old : m_upstreams)
            if (old && old->cfg.name == u.name && old->cfg.issuer == u.issuer && old->cfg.tenant == u.tenant)
            {
                st2->disc = std::move(old->disc);
                st2->disc_until = old->disc_until;
                st2->keys = std::move(old->keys);
                st2->keys_until = old->keys_until;
                break;
            }
        st2->cfg = std::move(u);
        next.push_back(std::move(st2));
    }
    m_upstreams = std::move(next);
}

idp_run::upstream_state* idp_run::find_upstream(std::string_view name)
{
    load_providers();
    bool on = false;
    for (std::string_view rest = m_owner.get_providers(); !rest.empty() && !on;)
        on = http_trim_ows(take_item(rest, ',')) == name;
    if (!on)
        return nullptr;
    for (auto& u : m_upstreams)
        if (u->cfg.name == name)
            return upstream_problem(u->cfg).empty() ? u.get() : nullptr;
    return nullptr;
}

std::vector<const idp_run::upstream_state*> idp_run::enabled_upstreams()
{
    std::vector<const upstream_state*> out;
    for (std::string_view rest = m_owner.get_providers(); !rest.empty();)
        if (const upstream_state* u = find_upstream(http_trim_ows(take_item(rest, ','))))
            if (std::find(out.begin(), out.end(), u) == out.end())
                out.push_back(u);
    return out;
}

// ─── What is fetched of a provider ──────────────────────────────────────────

void idp_run::with_discovery(const std::string& name, std::function<void(std::string)> then)
{
    upstream_state* u = find_upstream(name);
    if (!u)
        return then("the provider is not set up");
    if (spec_of(name)->kind != upstream_kind::oidc || u->disc_until > wall::now_sec())
        return then({});
    if (!m_upstream_attached)
        return then("the provider cannot be asked");
    auto& waits = m_upstream_waits[name + "\ndisc"];
    waits.push_back(std::move(then));
    if (waits.size() > 1)
        return;
    const std::string issuer = upstream_issuer(u->cfg);
    auto out = std::make_shared<fetched>();
    m_upstream_pool.submit(
        m_upstream_pool.next_lane(),
        [out, issuer] { *out = fetch("GET", issuer + "/.well-known/openid-configuration", {}, {}, {{"Accept", "application/json"}}); },
        [this, name, issuer, out, alive = m_alive] {
            if (!*alive)
                return;
            std::string why = out->why;
            upstream_discovery d;
            if (why.empty() && out->status != 200)
                why = "its discovery document answered " + std::to_string(out->status);
            if (why.empty())
                parse_discovery(out->body, issuer, d, why);
            if (upstream_state* u2 = why.empty() ? find_upstream(name) : nullptr)
            {
                u2->disc = std::move(d);
                u2->disc_until = wall::now_sec() + discovery_secs;
            }
            if (!why.empty())
                LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": the provider " + name + " is not reached: " + why).c_str());
            auto waiting = std::move(m_upstream_waits[name + "\ndisc"]);
            m_upstream_waits.erase(name + "\ndisc");
            for (auto& w : waiting)
                w(why);
        });
}

void idp_run::with_keys(const std::string& name, std::string_view fresh_kid, std::function<void(std::string)> then)
{
    upstream_state* u = find_upstream(name);
    if (!u)
        return then("the provider is not set up");
    const int64_t now = wall::now_sec();
    const bool fresh = !fresh_kid.empty();
    if (!fresh && u->keys_until > now)
        return then({});
    // A kid the set lacks fetches it again: each kid once a minute, and any a few times a minute, so made-up kids cost
    // little and still leave the key a provider rotated in to be fetched.
    if (fresh)
    {
        while (!u->refetched.empty() && u->refetched.front() + keys_refetch_secs <= now)
            u->refetched.pop_front();
        std::erase_if(u->kids_asked, [now](const auto& kv) { return kv.second + keys_refetch_secs <= now; });
        if (u->refetched.size() >= keys_refetches || u->kids_asked.contains(fresh_kid) ||
            u->kids_asked.size() >= keys_refetches)
            return then("no key of the provider's JWK Set signed it");
        u->kids_asked.emplace(std::string(fresh_kid), now);
        u->refetched.push_back(now);
    }
    auto& waits = m_upstream_waits[name + "\nkeys"];
    waits.push_back(std::move(then));
    if (waits.size() > 1)
        return;
    const std::string uri = u->disc.jwks_uri;
    auto out = std::make_shared<fetched>();
    m_upstream_pool.submit(
        m_upstream_pool.next_lane(), [out, uri] { *out = fetch("GET", uri, {}, {}, {{"Accept", "application/json"}}); },
        [this, name, out, alive = m_alive] {
            if (!*alive)
                return;
            std::string why = out->why;
            socketley::jwt::jwks_keys keys;
            if (why.empty() && out->status != 200)
                why = "its JWK Set answered " + std::to_string(out->status);
            if (why.empty())
                socketley::jwt::parse_jwks(out->body, keys, why);
            if (upstream_state* u2 = why.empty() ? find_upstream(name) : nullptr)
            {
                u2->keys = std::move(keys);
                u2->keys_until = wall::now_sec() + keys_secs;
            }
            if (!why.empty())
                LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": the keys of " + name + " are not read: " + why).c_str());
            auto waiting = std::move(m_upstream_waits[name + "\nkeys"]);
            m_upstream_waits.erase(name + "\nkeys");
            for (auto& w : waiting)
                w(why);
        });
}

// ─── Flows ──────────────────────────────────────────────────────────────────

std::string idp_run::begin_flow(const std::string& ip, upstream_flow f)
{
    const int64_t now = wall::now_sec();
    sockaddr_storage sa{};
    if (::inet_pton(AF_INET, ip.c_str(), &reinterpret_cast<sockaddr_in&>(sa).sin_addr) == 1)
        sa.ss_family = AF_INET;
    else if (::inet_pton(AF_INET6, ip.c_str(), &reinterpret_cast<sockaddr_in6&>(sa).sin6_addr) == 1)
        sa.ss_family = AF_INET6;
    if (!ip.empty() && !m_flow_rate.take(socketley::client_key::of(sa), flow_rate, flow_burst, socketley::rate_clock_ms()))
        return {};
    // A flow kept again (a wrong e-mail code) stays counted where it began.
    if (f.from.empty())
    {
        const std::string net = network_key(ip);
        f.from = net.empty() ? address_key(ip) : net;
    }
    if (f.until_s == 0)
        f.until_s = now + flow_secs;
    const std::string token = pending_token();
    if (token.empty())
        return {};
    auto& order = m_flows_from[f.from];
    while (order.size() >= max_flows_from)
    {
        m_flows.erase(order.front());
        order.pop_front();
    }
    if (m_flows.size() >= max_flows)
        expire_flows(now);
    while (m_flows.size() >= max_flows && !m_flow_order.empty())
    {
        const std::string oldest = std::move(m_flow_order.front());
        m_flow_order.pop_front();
        if (const auto it = m_flows.find(oldest); it != m_flows.end())
        {
            forget_flow_order(it->second.from, oldest);
            m_flows.erase(it);
        }
    }
    order.push_back(token);
    m_flow_order.push_back(token);
    m_flows.emplace(token, std::move(f));
    arm_tick();
    return token;
}

void idp_run::forget_flow_order(const std::string& from, const std::string& token)
{
    const auto it = m_flows_from.find(from);
    if (it == m_flows_from.end())
        return;
    std::erase(it->second, token);
    if (it->second.empty())
        m_flows_from.erase(it);
}

void idp_run::expire_flows(int64_t now)
{
    for (auto it = m_flows.begin(); it != m_flows.end();)
    {
        if (it->second.until_s >= now)
        {
            ++it;
            continue;
        }
        forget_flow_order(it->second.from, it->first);
        it = m_flows.erase(it);
    }
    while (!m_flow_order.empty() && !m_flows.contains(m_flow_order.front()))
        m_flow_order.pop_front();
    // Flows taken leave their place in the order behind; it is swept once those outnumber the flows kept.
    if (m_flow_order.size() > 2 * m_flows.size() + 1024)
        std::erase_if(m_flow_order, [this](const std::string& t) { return !m_flows.contains(t); });
}

bool idp_run::take_local_flow(const std::string& token, upstream_flow& out)
{
    const auto it = m_flows.find(token);
    if (it == m_flows.end())
        return false;
    out = std::move(it->second);
    forget_flow_order(out.from, it->first);
    m_flows.erase(it);
    return out.until_s >= wall::now_sec();
}

std::string idp_run::encode_flow(const upstream_flow* f)
{
    socketley::bytes::writer w;
    w.flag(f);
    if (f)
    {
        w.u8(f->intent);
        w.bytes(f->provider);
        w.bytes(f->binder);
        w.bytes(f->nonce);
        w.bytes(f->verifier);
        w.bytes(f->account);
        w.bytes(f->sid);
        w.u32(static_cast<uint32_t>(f->p.size()));
        for (const auto& [k, v] : f->p)
        {
            w.bytes(k);
            w.bytes(v);
        }
        w.flag(f->remember);
        w.bytes(f->email);
        w.bytes(f->code);
        w.u32(static_cast<uint32_t>(f->misses));
        w.bytes(f->from);
        w.u64(static_cast<uint64_t>(f->until_s));
    }
    return w.take();
}

bool idp_run::decode_flow(std::string_view in, bool& found, upstream_flow& out)
{
    socketley::bytes::reader r(in);
    if (!r.flag(found))
        return false;
    if (!found)
        return true;
    uint8_t intent = 0;
    uint32_t n = 0, misses = 0;
    uint64_t until = 0;
    if (!r.u8(intent) || intent < upstream_flow::sign_in || intent > upstream_flow::prove || !r.bytes(out.provider, 64) ||
        !r.bytes(out.binder, 64) || !r.bytes(out.nonce, 128) || !r.bytes(out.verifier, 128) ||
        !r.bytes(out.account, 256) || !r.bytes(out.sid, 64) || !r.u32(n) || n > 64)
        return false;
    out.p.resize(n);
    for (auto& [k, v] : out.p)
        if (!r.bytes(k, 256) || !r.bytes(v, 8192))
            return false;
    if (!r.flag(out.remember) || !r.bytes(out.email, 320) || !r.bytes(out.code, 16) || !r.u32(misses) ||
        !r.bytes(out.from, 256) || !r.u64(until) || r.left() != 0)
        return false;
    out.intent = static_cast<upstream_flow::intent_t>(intent);
    out.misses = static_cast<int>(misses);
    out.until_s = static_cast<int64_t>(until);
    return true;
}

bool idp_run::take_flow(const std::string& token, std::function<void(bool, upstream_flow)> then)
{
    uint32_t keeper = m_shard;
    if (code_shard(token, m_shards, keeper) && keeper != m_shard)
    {
        // Taken whole from the shard that began it, so an answer is taken once wherever it lands.
        if (cross(keeper, shard_call{shard_call::flow_take, token, {}, 0}, [then](bool answered, std::string_view reply) {
                bool found = false;
                upstream_flow f;
                const bool ok = answered && decode_flow(reply, found, f) && found && f.until_s >= wall::now_sec();
                then(ok, std::move(f));
            }))
            return true;
        then(false, {});
        return false;
    }
    upstream_flow f;
    const bool found = take_local_flow(token, f);
    then(found, std::move(f));
    return false;
}

std::string idp_run::flow_binder(std::string_view cookies, std::string& set_cookie) const
{
    const std::string_view name = m_secure_cookie ? flow_binder_secure : flow_binder_plain;
    std::string value;
    http::for_each_cookie(cookies, name, [&](std::string_view v) {
        if (v.size() == 32 && all_hex(v))
        {
            value.assign(v);
            return true;
        }
        return false;
    });
    if (!value.empty())
        return value;
    value = socketley::random_hex(16);
    if (value.empty())
        return {};
    // Sent on the provider's way back, a redirect or a form Apple posts from its own site; plain http is this machine.
    set_cookie = "Set-Cookie: " + std::string(name) + "=" + value + "; Path=/; HttpOnly; Max-Age=" +
                 std::to_string(flow_secs) + (m_secure_cookie ? "; SameSite=None; Secure" : "; SameSite=Lax") + "\r\n";
    return value;
}

// ─── Off to the provider ────────────────────────────────────────────────────

void idp_run::upstream_begin(const std::shared_ptr<conn>& c, const request& rq, params p, upstream_flow::intent_t intent,
                             const std::string& name, const account* who, const std::string& sid)
{
    const auto back = [&](std::string_view why) {
        if (intent == upstream_flow::sign_in)
            login_page(c, p, why, 400, &rq);
        else
            account_page(c, rq, {}, why, 400);
    };
    upstream_state* u = find_upstream(name);
    if (!u)
    {
        back("That provider is not one to sign in with here.");
        return;
    }
    if (spec_of(name)->kind == upstream_kind::email)
    {
        email_begin(c, rq, std::move(p), intent, who, sid);
        return;
    }
    if (!m_upstream_attached)
    {
        back("That provider cannot be asked now.");
        return;
    }
    // The discovery document first, fetched while the request waits.
    if (spec_of(name)->kind == upstream_kind::oidc && u->disc_until <= wall::now_sec())
    {
        std::weak_ptr<conn> weak = c;
        c->waiting = true;
        const std::string who_id = who ? who->id : std::string();
        with_discovery(name, [this, weak, rq, p, intent, name, who_id, sid](std::string why) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            cc->waiting = false;
            const account* w = who_id.empty() ? nullptr : m_accounts.by_id(who_id);
            if (!why.empty())
            {
                if (intent == upstream_flow::sign_in)
                    login_page(cc, p, provider_label(name) + " cannot be reached now; try again in a moment.", 502, &rq);
                else
                    account_page(cc, rq, {}, provider_label(name) + " cannot be reached now; try again in a moment.", 502);
            }
            else if (!who_id.empty() && !w)
                account_page(cc, rq, {}, "Sign in again.", 401);
            else
                upstream_begin(cc, rq, p, intent, name, w, sid);
            if (!cc->waiting)
                m_http.resume(cc);
        });
        return;
    }
    std::string set_cookie;
    upstream_flow f;
    f.intent = intent;
    f.provider = name;
    f.binder = flow_binder(rq.cookie, set_cookie);
    f.nonce = socketley::random_b64url(24);
    f.verifier = spec_of(name)->pkce ? socketley::random_b64url(48) : std::string();
    if (who)
    {
        f.account = who->id;
        f.sid = sid;
    }
    for (const auto n : carried_params())
        if (const std::string_view v = param(p, n); !v.empty())
            f.p.emplace_back(std::string(n), std::string(v));
    f.remember = param(p, "remember") == "1";
    const std::string token = f.binder.empty() || f.nonce.empty() ? std::string() : begin_flow(client_ip(*c, rq), std::move(f));
    if (token.empty())
    {
        back("Too many sign-ins were begun from here; try again in a minute.");
        return;
    }
    const upstream& cfg = u->cfg;
    const upstream_spec& spec = *spec_of(name);
    const std::string cb = callback_url(m_issuer, name);
    std::string to;
    if (spec.kind == upstream_kind::steam)
        to = openid_login_url(steam_endpoint(cfg), cb + "?state=" + url_encode(token), origin_of(m_issuer) + "/");
    else
    {
        // The flow was moved into the table; its nonce and verifier are read back from there.
        const upstream_flow& kept = m_flows[token];
        to = spec.kind == upstream_kind::oidc      ? u->disc.authorization_endpoint
           : spec.kind == upstream_kind::github    ? base_of(cfg) + "/login/oauth/authorize"
                                                   : discord_authorize(cfg);
        to += to.find('?') == std::string::npos ? '?' : '&';
        to += "response_type=code&" + form_field("client_id", cfg.client_id) + "&" + form_field("redirect_uri", cb) + "&" +
              form_field("scope", spec.scope) + "&" + form_field("state", token);
        if (spec.kind == upstream_kind::oidc)
            to += "&" + form_field("nonce", kept.nonce);
        if (spec.pkce)
            to += "&" + form_field("code_challenge", base64url::encode(socketley::jws::sha256(kept.verifier))) +
                  "&code_challenge_method=S256";
        if (spec.form_post)
            to += "&response_mode=form_post";
        // A proof is a sign-in there now, not a session it kept.
        if (intent == upstream_flow::prove)
            to += spec.kind == upstream_kind::oidc ? "&prompt=login&max_age=0"
                : spec.kind == upstream_kind::discord ? "&prompt=consent" : "";
    }
    redirect(c, to, set_cookie);
}

// ─── Back from the provider ─────────────────────────────────────────────────

void idp_run::upstream_callback(const std::shared_ptr<conn>& c, const request& rq)
{
    const std::string name(std::string_view(rq.path).substr(std::string_view("/callback/").size()));
    params answer = parse_form(rq.query);
    // Apple's form_post comes in the body.
    if (rq.method == "POST")
        for (auto& kv : parse_form(rq.body))
            answer.push_back(std::move(kv));
    if (!valid_provider_name(name))
    {
        respond(c, 404, "text/plain", "not found\n");
        return;
    }
    if (spec_of(name)->kind == upstream_kind::email)
    {
        email_answer(c, rq, std::move(answer));
        return;
    }
    const std::string token(param(answer, "state"));
    if (token.empty() || token.size() > 128)
    {
        upstream_refused(c, rq, {}, "The answer carries no sign-in of this provider's.", 400);
        return;
    }
    std::weak_ptr<conn> weak = c;
    const bool waits = take_flow(token, [this, weak, rq, answer, name](bool found, upstream_flow f) {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        const bool was_waiting = cc->waiting;
        cc->waiting = false;
        if (found && f.provider != name)
            found = false;
        upstream_answered(cc, rq, answer, found, std::move(f));
        if (was_waiting && !cc->waiting)
            m_http.resume(cc);
    });
    if (waits)
        c->waiting = true;
}

void idp_run::upstream_answered(const std::shared_ptr<conn>& c, const request& rq, const params& answer, bool found,
                                upstream_flow f)
{
    if (!found)
    {
        upstream_refused(c, rq, {}, "This sign-in took too long or was finished already; start it again.", 400);
        return;
    }
    // The browser that began it, and none other.
    std::string ignored;
    const std::string binder = flow_binder(rq.cookie, ignored);
    if (binder.empty() || !socketley::crypto::secure_equal(binder, f.binder))
    {
        ++m_c.upstream_refused;
        upstream_refused(c, rq, f, "This sign-in was begun in another browser; start it again here.", 400);
        return;
    }
    upstream_state* u = find_upstream(f.provider);
    if (!u)
    {
        upstream_refused(c, rq, f, "That provider is not one to sign in with here any more.", 400);
        return;
    }
    const upstream_spec& spec = *spec_of(f.provider);
    // The provider's document as this shard knows it: the answer may land on another shard than the one that began it.
    if (spec.kind == upstream_kind::oidc && u->disc_until <= wall::now_sec())
    {
        std::weak_ptr<conn> weak = c;
        c->waiting = true;
        with_discovery(f.provider, [this, weak, rq, answer, f](std::string why) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            cc->waiting = false;
            if (!why.empty())
                upstream_refused(cc, rq, f, provider_label(f.provider) + " cannot be reached now; try again in a moment.", 502);
            else if (const upstream_state* u2 = find_upstream(f.provider); !u2 || u2->disc_until <= wall::now_sec())
                upstream_refused(cc, rq, f, "That provider is not one to sign in with here any more.", 400);
            else
                upstream_answered(cc, rq, answer, true, f);
            if (!cc->waiting)
                m_http.resume(cc);
        });
        return;
    }
    if (const std::string_view e = param(answer, "error"); !e.empty() || param(answer, "openid.mode") == "cancel")
    {
        upstream_refused(c, rq, f, "The sign-in at " + provider_label(f.provider) + " did not go through" +
                                       (e == "access_denied" || e.empty() ? std::string(".") : " (" + std::string(e.substr(0, 64)) + ")."),
                         401);
        return;
    }
    const upstream cfg = u->cfg;
    const std::string cb = callback_url(m_issuer, f.provider);
    struct work
    {
        fetched token, profile, emails;
        std::string why;
    };
    auto out = std::make_shared<work>();
    std::function<void()> job;
    if (spec.kind == upstream_kind::steam)
    {
        std::string steam_id, why;
        if (!openid_response(answer, cb + "?state=" + url_encode(param(answer, "state")), steam_endpoint(cfg),
                             steam_id_prefix(cfg), steam_id, why))
        {
            ++m_c.upstream_refused;
            upstream_refused(c, rq, f, "Steam's answer is not taken: " + why + ".", 401);
            return;
        }
        // Steam is asked whether it made the assertion, which nothing else here can check.
        job = [out, url = steam_endpoint(cfg), body = openid_check_body(answer)] {
            out->token = fetch("POST", url, "application/x-www-form-urlencoded", body, {});
        };
        upstream_identity id;
        id.provider = f.provider;
        id.sub = steam_id;
        id.username = "steam-" + steam_id.substr(steam_id.size() - 6);
        std::weak_ptr<conn> weak = c;
        c->waiting = true;
        m_upstream_pool.submit(m_upstream_pool.next_lane(), std::move(job), [this, weak, rq, f, out, id, alive = m_alive] {
            if (!*alive)
                return;
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            cc->waiting = false;
            if (!out->token.why.empty() || out->token.status != 200 || !openid_valid(out->token.body))
            {
                ++m_c.upstream_refused;
                upstream_refused(cc, rq, f, "Steam did not confirm the sign-in.", 401);
            }
            else
                upstream_signed(cc, rq, f, id);
            if (!cc->waiting)
                m_http.resume(cc);
        });
        return;
    }
    const std::string code(param(answer, "code"));
    if (code.empty() || code.size() > 4096)
    {
        upstream_refused(c, rq, f, "The answer carries no code.", 400);
        return;
    }
    // RFC 9207: an issuer the answer names is the one asked, so a code another provider gave is not sent here.
    if (const std::string_view iss = param(answer, "iss");
        spec.kind == upstream_kind::oidc && !iss.empty() && !u->disc.tenant_issuer && iss != u->disc.issuer)
    {
        ++m_c.upstream_refused;
        upstream_refused(c, rq, f, "The answer is of another provider.", 400);
        return;
    }
    std::string secret = cfg.secret;
    if (f.provider == "apple")
    {
        std::string why;
        secret = apple_client_secret(cfg, upstream_issuer(cfg), wall::now_sec(), why);
        if (secret.empty())
        {
            LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": Apple's client secret is not made: " + why).c_str());
            upstream_refused(c, rq, f, "Apple cannot be asked now.", 502);
            return;
        }
    }
    std::string body = "grant_type=authorization_code&" + form_field("code", code) + "&" + form_field("redirect_uri", cb) +
                       "&" + form_field("client_id", cfg.client_id) + "&" + form_field("client_secret", secret);
    if (!f.verifier.empty())
        body += "&" + form_field("code_verifier", f.verifier);
    const std::vector<std::pair<std::string, std::string>> json_accept{{"Accept", "application/json"}};
    if (spec.kind == upstream_kind::oidc)
        job = [out, url = u->disc.token_endpoint, body, json_accept] {
            out->token = fetch("POST", url, "application/x-www-form-urlencoded", body, json_accept);
        };
    else
    {
        const std::string token_url = spec.kind == upstream_kind::github ? base_of(cfg) + "/login/oauth/access_token"
                                                                          : base_of(cfg) + "/oauth2/token";
        const std::string api = spec.kind == upstream_kind::github ? github_api(cfg) : base_of(cfg);
        const bool github = spec.kind == upstream_kind::github;
        job = [out, token_url, api, body, json_accept, github] {
            out->token = fetch("POST", token_url, "application/x-www-form-urlencoded", body, json_accept);
            std::string access, id_token;
            if (!out->token.why.empty() || out->token.status != 200 || !token_answer(out->token.body, access, id_token, out->why))
                return;
            const std::vector<std::pair<std::string, std::string>> h{
                {"Authorization", "Bearer " + access},
                {"Accept", github ? "application/vnd.github+json" : "application/json"}};
            out->profile = fetch("GET", api + (github ? "/user" : "/users/@me"), {}, {}, h);
            if (github && out->profile.status == 200)
                out->emails = fetch("GET", api + "/user/emails", {}, {}, h);
        };
    }
    std::weak_ptr<conn> weak = c;
    c->waiting = true;
    const std::string apple_user(param(answer, "user"));
    m_upstream_pool.submit(m_upstream_pool.next_lane(), std::move(job), [this, weak, rq, f, out, apple_user, alive = m_alive] {
        if (!*alive)
            return;
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        const upstream_spec& sp = *spec_of(f.provider);
        const std::string label = provider_label(f.provider);
        std::string why = out->token.why.empty() ? out->why : out->token.why;
        std::string access, id_token;
        if (why.empty() && out->token.status != 200)
            why = "its token endpoint answered " + std::to_string(out->token.status);
        if (why.empty() && sp.kind == upstream_kind::oidc && token_answer(out->token.body, access, id_token, why) &&
            id_token.empty())
            why = "it gave no ID token";
        upstream_identity id;
        id.provider = f.provider;
        if (why.empty() && sp.kind != upstream_kind::oidc)
        {
            if (!out->profile.why.empty() || out->profile.status != 200)
                why = "its profile answered " + (out->profile.why.empty() ? std::to_string(out->profile.status) : out->profile.why);
            else if (sp.kind == upstream_kind::github && github_user(out->profile.body, id, why))
                github_emails(out->emails.status == 200 ? out->emails.body : std::string(), id);
            else if (sp.kind == upstream_kind::discord)
                discord_user(out->profile.body, id, why);
        }
        if (!why.empty())
        {
            ++m_c.upstream_refused;
            LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": a sign-in through " + f.provider + " failed: " + why).c_str());
            upstream_refused(cc, rq, f, "The sign-in at " + label + " did not go through.", 502);
            if (!cc->waiting)
                m_http.resume(cc);
            return;
        }
        if (sp.kind != upstream_kind::oidc)
        {
            upstream_signed(cc, rq, f, std::move(id));
            if (!cc->waiting)
                m_http.resume(cc);
            return;
        }
        upstream_token(cc, rq, f, id_token, apple_user, false);
        if (!cc->waiting)
            m_http.resume(cc);
    });
}

void idp_run::upstream_token(const std::shared_ptr<conn>& c, const request& rq, upstream_flow f, std::string id_token,
                             std::string apple_user, bool again)
{
    std::weak_ptr<conn> weak = c;
    c->waiting = true;
    // A token that names no kid asks again as one kid of its own.
    std::string kid = again ? socketley::oidc::token_kid(id_token) : std::string();
    if (again && kid.empty())
        kid = " ";
    with_keys(f.provider, kid,
              [this, weak, rq, f, id_token, apple_user, again](std::string kwhy) {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        upstream_state* u = find_upstream(f.provider);
        std::string why = kwhy;
        socketley::oidc::verified_token t;
        if (why.empty() && !u)
            why = "the provider is set up no more";
        if (why.empty())
        {
            socketley::oidc::token_rules rules;
            rules.issuer = u->disc.issuer;
            rules.tenant_issuer = u->disc.tenant_issuer;
            rules.audiences = {u->cfg.client_id};
            const int64_t now = wall::now_sec();
            const std::string client = u->cfg.client_id;
            socketley::oidc::verify(rules, u->keys, id_token, now, t, why, [&](const js::jvalue& body, std::string& w) {
                if (f.nonce.empty() || js::string_of(body, "nonce") != f.nonce)
                {
                    w = "the token's nonce is not this sign-in's";
                    return false;
                }
                // A token for several audiences names this client as the one it was given to.
                if (const js::jvalue* aud = js::member(body, "aud");
                    aud && aud->k == js::jvalue::kind::array && aud->items.size() > 1 && js::string_of(body, "azp") != client)
                {
                    w = "the token was given to another client";
                    return false;
                }
                int64_t iat = 0;
                const js::jvalue* iv = js::member(body, "iat");
                if (!iv || !socketley::oidc::numeric_date(*iv, iat) || now - iat > token_age_secs)
                {
                    w = "the token was issued too long ago";
                    return false;
                }
                return true;
            });
            // A kid the keys lack: the set fetched again once, as a provider rotates its keys.
            if (!why.empty() && !again && why.find("no key") != std::string::npos)
            {
                upstream_token(cc, rq, f, id_token, apple_user, true);
                if (!cc->waiting)
                    m_http.resume(cc);
                return;
            }
        }
        if (!why.empty())
        {
            ++m_c.upstream_refused;
            LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": an ID token of " + f.provider + " is not taken: " + why).c_str());
            upstream_refused(cc, rq, f, "The sign-in at " + provider_label(f.provider) + " is not taken.", 401);
        }
        else
        {
            upstream_identity id;
            id.provider = f.provider;
            id.sub = t.subject;
            identity_from_claims(t.body, id);
            if (id.name.empty())
                id.name = apple_user_name(apple_user);
            if (f.intent == upstream_flow::prove && (id.auth_time == 0 || wall::now_sec() - id.auth_time > fresh_auth_secs))
            {
                ++m_c.upstream_refused;
                upstream_refused(cc, rq, f, provider_label(f.provider) + " did not ask for your password again; try once more.", 401);
            }
            else if (id.sub.empty() || id.sub.size() > 255)
                upstream_refused(cc, rq, f, "The sign-in at " + provider_label(f.provider) + " is not taken.", 401);
            else
                upstream_signed(cc, rq, f, std::move(id));
        }
        if (!cc->waiting)
            m_http.resume(cc);
    });
}

void idp_run::upstream_refused(const std::shared_ptr<conn>& c, const request& rq, const upstream_flow& f,
                               std::string_view why, int status)
{
    if (f.intent == upstream_flow::link || f.intent == upstream_flow::prove)
        account_page(c, rq, {}, why, status);
    else
        login_page(c, f.p, why, status, &rq);
}

// ─── Who the provider vouched for ───────────────────────────────────────────

void idp_run::upstream_signed(const std::shared_ptr<conn>& c, const request& rq, const upstream_flow& f,
                              upstream_identity id)
{
    // An address a provider vouches for only where its word is taken: it then links, confirms and is kept.
    if (!vouches_for_email(f.provider))
        id.email_verified = false;
    const std::string field = std::string(link_prefix) + f.provider;
    const std::string value = id.sub + "\t" + (id.email_verified ? id.email : std::string()) + "\t" +
                              std::to_string(wall::now_sec());
    const account* linked = m_accounts.by_link(f.provider, id.sub);
    std::weak_ptr<conn> weak = c;
    if (f.intent == upstream_flow::link || f.intent == upstream_flow::prove)
    {
        const account* who = m_accounts.by_id(f.account);
        // The session that asked, still signed in.
        if (!who || who->disabled() || (!f.sid.empty() && !who->field(std::string(signed_out_prefix) + f.sid).empty()))
        {
            upstream_refused(c, rq, f, "Sign in again.", 401);
            return;
        }
        if (f.intent == upstream_flow::prove)
        {
            if (linked != who)
            {
                ++m_c.upstream_refused;
                upstream_refused(c, rq, f, "That is not the " + provider_label(f.provider) + " account linked to yours.", 401);
                return;
            }
            signed_in(*who, client_ip(*c, rq), "again through " + f.provider);
            respond(c, 303, "text/plain", "", "Location: /account\r\n" + proof_cookie(*who, f.sid));
            return;
        }
        if (linked && linked != who)
        {
            upstream_refused(c, rq, f, "That " + provider_label(f.provider) + " account is linked to another account here.", 409);
            return;
        }
        field_list change{{"?" + field, std::string(who->field(field))}, {field, value}};
        // An address the provider vouches for and the account has confirms it.
        if (id.email_verified && socketley::ascii::iequals(who->field("email"), id.email))
            change.emplace_back("email_verified", "1");
        c->waiting = true;
        update_account(who->id, std::move(change), [this, weak, rq, label = provider_label(f.provider)](bool ok, const std::string& why) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            cc->waiting = false;
            if (ok)
            {
                ++m_c.upstream_links;
                respond(cc, 303, "text/plain", "", "Location: /account\r\n");
            }
            else
                account_page(cc, rq, {}, why == "that sign-in is another account's" ? "That " + label + " account is linked to another account here." : why, 409);
            m_http.resume(cc);
        });
        return;
    }
    if (linked)
    {
        upstream_sign_in(c, rq, f, *linked);
        return;
    }
    // An account that confirmed the address the provider vouches for is linked to it; Steam vouches for none.
    if (id.email_verified && !id.email.empty())
    {
        const account* match = nullptr;
        size_t matches = 0;
        for (const account* a : m_accounts.by_email(id.email))
            if (!a->disabled() && email_trusted(*a) && a->field(field).empty())
            {
                match = a;
                ++matches;
            }
        if (matches == 1)
        {
            c->waiting = true;
            update_account(match->id, {{"?" + field, ""}, {field, value}},
                           [this, weak, rq, f, id = match->id](bool ok, const std::string&) {
                auto cc = weak.lock();
                if (!cc || cc->dead)
                    return;
                cc->waiting = false;
                const account* a = ok ? m_accounts.by_id(id) : nullptr;
                if (!a)
                    login_page(cc, f.p, "The sign-in could not be kept; try again.", 500);
                else
                {
                    ++m_c.upstream_links;
                    upstream_sign_in(cc, rq, f, *a);
                }
                if (!cc->waiting)
                    m_http.resume(cc);
            });
            return;
        }
    }
    const upstream_state* u = find_upstream(f.provider);
    if (!u || !u->cfg.signup)
    {
        ++m_c.upstream_refused;
        upstream_refused(c, rq, f, "No account here signs in with that " + provider_label(f.provider) +
                                       " account. Sign in another way and link it on your account page.", 403);
        return;
    }
    c->waiting = true;
    create_upstream_account(id, [this, weak, rq, f](bool ok, std::string id_or_why) {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        const account* a = ok ? m_accounts.by_id(id_or_why) : nullptr;
        if (!a)
        {
            LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": no account made for a sign-in through " + f.provider +
                      ": " + id_or_why).c_str());
            login_page(cc, f.p, "No account could be made; try again.", 500);
        }
        else
        {
            ++m_c.upstream_signups;
            LOG_INFO(("idp " + std::string(m_owner.get_name()) + ": the account " + std::string(a->username()) +
                      " was made by a sign-in through " + f.provider).c_str());
            upstream_sign_in(cc, rq, f, *a);
        }
        if (!cc->waiting)
            m_http.resume(cc);
    });
}

void idp_run::upstream_sign_in(const std::shared_ptr<conn>& c, const request& rq, const upstream_flow& f, const account& a)
{
    if (a.disabled())
    {
        ++m_c.upstream_refused;
        login_page(c, f.p, "This account is disabled.", 403, &rq);
        return;
    }
    // The second step the account chose holds whichever way the first was made.
    if (two_step(a))
    {
        const int64_t now = wall::now_sec();
        std::erase_if(m_pending, [now](const auto& kv) { return kv.second.until_s < now; });
        if (m_pending.size() >= 10000)
        {
            login_page(c, f.p, "Too many sign-ins are waiting for their code; try again in a minute.", 429);
            return;
        }
        const std::string token = pending_token();
        m_pending[token] = {a.id, f.remember, f.p, now + 300};
        code_page(c, token, {}, 200);
        return;
    }
    if (a.field("reset") == "1")
    {
        reset_after_sign_in(c, a, f.p, f.remember);
        return;
    }
    ++m_c.upstream_sign_ins;
    signed_in(a, client_ip(*c, rq), "through " + f.provider);
    grant(c, f.p, a, session_cookie(a, f.remember));
}

bool idp_run::create_account_here(const std::string& base, const field_list& fields, std::string& id, std::string& why)
{
    // A second answer of one person finds the account the first made.
    for (const auto& [k, v] : fields)
        if (k.starts_with(link_prefix))
            if (const account* a = m_accounts.by_link(std::string_view(k).substr(link_prefix.size()),
                                                      std::string_view(v).substr(0, v.find('\t'))))
            {
                id = a->id;
                return true;
            }
    std::string name;
    const std::string stem = base.empty() || reserved_username(base) ? std::string("user") : base;
    for (int i = 1; i < 100 && name.empty(); ++i)
    {
        const std::string n = i == 1 ? stem : stem + "-" + std::to_string(i);
        if (!m_accounts.by_name(n) && !reserved_username(n) && account_store::valid_username(n))
            name = n;
    }
    if (name.empty())
        name = stem + "-" + socketley::random_hex(4);
    field_list all{{"username", name}, {"created", std::to_string(wall::now_sec())}};
    for (const auto& kv : fields)
        all.push_back(kv);
    return m_accounts.create(all, id, why);
}

void idp_run::create_upstream_account(const upstream_identity& id, std::function<void(bool, std::string)> then)
{
    field_list fields{{std::string(link_prefix) + id.provider,
                       id.sub + "\t" + (id.email_verified ? id.email : std::string()) + "\t" + std::to_string(wall::now_sec())}};
    if (!id.name.empty())
        fields.emplace_back("name", id.name);
    // An address the provider vouches for, and no other account's, is the account's and confirmed.
    if (!id.email.empty() && id.email_verified)
    {
        account none;
        if (self_email_problem(none, id.email).empty())
        {
            fields.emplace_back("email", id.email);
            fields.emplace_back("email_verified", "1");
        }
    }
    const std::string base = username_base(id);
    if (!m_reader)
    {
        std::string made, why;
        if (!create_account_here(base, fields, made, why))
        {
            then(false, why);
            return;
        }
        m_accounts.when_durable([this, then, made](bool durable) {
            publish_accounts([then, made, durable] {
                then(durable, durable ? made : std::string("the account could not be written to the disk"));
            });
        });
        return;
    }
    if (!cross(0, shard_call{shard_call::create, base, std::move(fields), 0}, [this, then](bool answered, std::string_view reply) {
            bool ok = false;
            std::string made;
            if (!answered || !decode_result(reply, ok, made))
            {
                ok = false;
                made = "shard 0, which keeps the accounts, did not answer";
            }
            catch_up([then, ok, made] { then(ok, made); });
        }))
        then(false, "shard 0, which keeps the accounts, cannot be asked");
}

// ─── A code by e-mail ───────────────────────────────────────────────────────

void idp_run::email_begin(const std::shared_ptr<conn>& c, const request& rq, params p, upstream_flow::intent_t intent,
                          const account* who, const std::string& sid)
{
    upstream_state* u = find_upstream("email");
    std::string address(param(p, "email"));
    while (!address.empty() && address.back() == ' ')
        address.pop_back();
    const auto back = [&](std::string_view why, int status) {
        if (intent == upstream_flow::sign_in)
            login_page(c, p, why, status, &rq);
        else
            account_page(c, rq, {}, why, status);
    };
    // A proof goes to the address the account linked, and nowhere else.
    if (intent == upstream_flow::prove && who)
        address = std::string(link_shown(who->field(std::string(link_prefix) + "email")));
    if (!u || address.empty() || address.size() > 254 || !email_problem(address).empty())
    {
        back("Give an e-mail address.", 400);
        return;
    }
    std::string lower = address;
    socketley::ascii::lower_in_place(lower);
    const std::string ip = client_ip(*c, rq);
    const int64_t now = wall::now_sec();
    const std::string addr_key = "mailcode:" + lower, ip_key = "mailcode-ip:" + address_key(ip);
    if (m_limits.wait(addr_key, now, mail_address_free) > 0 || m_limits.wait(ip_key, now, mail_ip_free) > 0)
    {
        back("Too many codes were asked for; try again in a few minutes.", 429);
        return;
    }
    std::string set_cookie;
    upstream_flow f;
    f.intent = intent;
    f.provider = "email";
    f.binder = flow_binder(rq.cookie, set_cookie);
    f.email = address;
    f.code = fresh_digits(6);
    if (who)
    {
        f.account = who->id;
        f.sid = sid;
    }
    for (const auto n : carried_params())
        if (const std::string_view v = param(p, n); !v.empty())
            f.p.emplace_back(std::string(n), std::string(v));
    const std::string code = f.code;
    const std::string token = f.binder.empty() || code.empty() ? std::string() : begin_flow(ip, std::move(f));
    if (token.empty())
    {
        back("Too many sign-ins were begun from here; try again in a minute.", 429);
        return;
    }
    // Mailed only where it can lead somewhere: to an account's address, a new account, or the person signed in; the
    // page says the same either way, so it tells nobody whether the address is someone's here.
    bool send = intent != upstream_flow::sign_in || u->cfg.signup || m_accounts.by_link("email", lower);
    for (const account* a : m_accounts.by_email(address))
        send = send || (email_trusted(*a) && !a->disabled());
    // Each one mailed counts, at every shard, against the address and against the browser's address.
    count_failed({addr_key, ip_key}, now, [] {});
    if (send)
        send_code_mail(u->cfg, address, code, token);
    email_page(c, token, address, {}, 200, set_cookie);
}

void idp_run::send_code_mail(const upstream& u, const std::string& to, const std::string& code, const std::string& token)
{
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
        return;
    const std::string host = url_host(m_issuer);
    socketley::mail::compose m;
    m.from = u.from;
    m.to.push_back(to);
    m.subject = code + " is your sign-in code for " + host;
    m.text = "Your sign-in code for " + host + " is\n\n    " + code + "\n\nor open this link in the browser you asked "
             "in:\n\n    " + m_issuer + "/callback/email?state=" + url_encode(token) + "&code=" + code +
             "\n\nIt holds ten minutes. If you did not ask for it, nothing happens: ignore this mail.\n";
    const uint64_t cookie = m_next_cookie++;
    m_crossed.emplace(cookie, [this, to](bool answered, std::string_view reply) {
        if (!answered || reply.starts_with("error"))
            LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": a sign-in code to " + to + " was not sent: " +
                      (answered ? std::string(reply) : std::string("the mail runtime did not answer"))).c_str());
    });
    if (!mgr->requests().post(this, cookie, u.mail, socketley::mail::command_send(m)))
    {
        m_crossed.erase(cookie);
        LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": a sign-in code was not sent: the mail runtime " + u.mail +
                  " cannot be asked").c_str());
        return;
    }
    ++m_c.mail_codes;
}

void idp_run::email_page(const std::shared_ptr<conn>& c, const std::string& token, std::string_view address,
                         std::string_view error, int status, std::string_view set_cookie)
{
    const std::string body =
        "<h1>Check your mail</h1><p class=\"mut\">If <b>" + html_escape(address) + "</b> can sign in here, a code is on its "
        "way to it. It holds ten minutes.</p><form method=\"post\" action=\"/callback/email\"><input type=\"hidden\" "
        "name=\"state\" value=\"" + html_escape(token) + "\"><label for=\"ec\">Code</label><input class=\"inp\" id=\"ec\" "
        "type=\"text\" name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" pattern=\"[0-9 ]{6,7}\" autofocus "
        "required>" + (error.empty() ? std::string() : "<p class=\"err\">" + html_escape(error) + "</p>") +
        "<button class=\"btn pri\" type=\"submit\">Sign in</button></form>";
    respond(c, status, "text/html; charset=utf-8", page("Check your mail", body), set_cookie);
}

void idp_run::email_answer(const std::shared_ptr<conn>& c, const request& rq, params p)
{
    const std::string token(param(p, "state"));
    std::string typed(param(p, "code"));
    std::erase(typed, ' ');
    const std::string ip = client_ip(*c, rq);
    if (token.empty() || token.size() > 128)
    {
        login_page(c, {}, "This code is of no sign-in here; ask for a new one.", 400, &rq);
        return;
    }
    if (barred(ip, wall::now_sec()))
    {
        ++m_c.barred;
        login_page(c, {}, "Too many failed sign-ins from here; try again in a quarter of an hour.", 429, &rq);
        return;
    }
    std::weak_ptr<conn> weak = c;
    const bool waits = take_flow(token, [this, weak, rq, typed, ip](bool found, upstream_flow f) {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        const bool was_waiting = cc->waiting;
        cc->waiting = false;
        std::string ignored;
        const std::string binder = flow_binder(rq.cookie, ignored);
        if (!found || f.provider != "email")
            upstream_refused(cc, rq, {}, "The code took too long or was used already; ask for a new one.", 400);
        else if (binder.empty() || !socketley::crypto::secure_equal(binder, f.binder))
            upstream_refused(cc, rq, f, "Open the link in the browser you asked for the code in, or type the code there.", 400);
        else if (typed.size() != f.code.size() || !socketley::crypto::secure_equal(typed, f.code))
        {
            ++m_c.upstream_refused;
            // A few wrong codes end it; until then it is kept again here, under a token of this shard's.
            std::string lower = f.email;
            socketley::ascii::lower_in_place(lower);
            const std::string address = f.email;
            const upstream_flow back = f;
            std::string again;
            if (++f.misses < email_code_tries)
            {
                // The time the code was given stays the time it holds.
                const int64_t until = f.until_s;
                f.until_s = until;
                again = begin_flow({}, std::move(f));
            }
            missed(ip, "code:email:" + lower, wall::now_sec(), [this, weak, rq, again, address, back] {
                auto c2 = weak.lock();
                if (!c2 || c2->dead)
                    return;
                c2->waiting = false;
                if (again.empty())
                    upstream_refused(c2, rq, back, "That code was wrong too many times; ask for a new one.", 401);
                else
                    email_page(c2, again, address, "That code is not the one we mailed.", 401);
                m_http.resume(c2);
            });
            cc->waiting = true;
            return;
        }
        else
        {
            upstream_identity id;
            id.provider = "email";
            id.email = f.email;
            id.email_verified = true;
            id.sub = f.email;
            socketley::ascii::lower_in_place(id.sub);
            upstream_signed(cc, rq, f, std::move(id));
        }
        if (was_waiting && !cc->waiting)
            m_http.resume(cc);
    });
    if (waits)
        c->waiting = true;
}

// ─── Pages ──────────────────────────────────────────────────────────────────

std::string idp_run::providers_login_part(const params& carried)
{
    const auto list = enabled_upstreams();
    if (list.empty())
        return {};
    std::string hidden;
    for (const auto& [k, v] : carried)
        hidden += "<input type=\"hidden\" name=\"" + html_escape(k) + "\" value=\"" + html_escape(v) + "\">";
    std::string out = "<p class=\"mut\" style=\"text-align:center;margin:14px 0 0\">or</p>";
    for (const upstream_state* u : list)
    {
        const std::string& n = u->cfg.name;
        if (n == "email")
            out += "<form method=\"post\" class=\"up\">" + hidden + "<input type=\"hidden\" name=\"provider\" value=\"email\">"
                   "<label for=\"upe\">E-mail</label><input class=\"inp\" id=\"upe\" type=\"email\" name=\"email\" "
                   "autocomplete=\"email\" required><button class=\"btn\" type=\"submit\">Mail me a code</button></form>";
        else
            out += "<form method=\"post\" class=\"up\">" + hidden + "<input type=\"hidden\" name=\"provider\" value=\"" +
                   html_escape(n) + "\"><button class=\"btn\" type=\"submit\">Sign in with " +
                   html_escape(provider_label(n)) + "</button></form>";
    }
    return out;
}

std::string idp_run::link_shown(std::string_view value)
{
    const size_t t1 = value.find('\t');
    const std::string_view sub = value.substr(0, t1);
    const std::string_view rest = t1 == std::string_view::npos ? std::string_view{} : value.substr(t1 + 1);
    const std::string_view email = rest.substr(0, rest.find('\t'));
    return std::string(email.empty() ? sub : email);
}

size_t idp_run::ways_in(const account& a)
{
    size_t n = a.field("password").empty() ? 0 : 1;
    n += passkeys_of(a).size();
    for (auto it = a.fields.lower_bound(link_prefix); it != a.fields.end() && it->first.starts_with(link_prefix); ++it)
        ++n;
    return n;
}

std::string idp_run::again_field(const account& who, std::string_view id, std::string_view what) const
{
    if (!who.field("totp").empty())
        return "<label for=\"" + std::string(id) + "\">The code your authenticator app shows, " + std::string(what) +
               "</label><input class=\"inp\" id=\"" + std::string(id) + "\" type=\"text\" name=\"code\" inputmode=\"numeric\" "
               "autocomplete=\"one-time-code\" required>";
    if (!who.field("password").empty())
        return "<label for=\"" + std::string(id) + "\">Your password, " + std::string(what) + "</label><input class=\"inp\" "
               "id=\"" + std::string(id) + "\" type=\"password\" name=\"password\" autocomplete=\"current-password\" required>";
    // An account without either proves itself by a fresh sign-in at a provider it linked (see providers_html).
    return {};
}

std::string idp_run::proof_cookie(const account& who, std::string_view sid) const
{
    const int64_t now = wall::now_sec();
    const std::string body = "\"iss\":" + m_issuer_json + ",\"aud\":\"again\",\"sub\":" + js::quote(who.id) +
                             ",\"sid\":" + js::quote(sid) + ",\"iat\":" + std::to_string(now) +
                             ",\"exp\":" + std::to_string(now + again_secs);
    std::string h = "Set-Cookie: " + std::string(m_secure_cookie ? again_secure : again_plain) + "=" +
                    sign_secret_token(m_secret, "again+jwt", body) + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" +
                    std::to_string(again_secs);
    if (m_secure_cookie)
        h += "; Secure";
    return h + "\r\n";
}

bool idp_run::proved(const request& rq, const account& who) const
{
    std::string sid;
    if (session_of(rq, nullptr, &sid) != &who || sid.empty())
        return false;
    const int64_t now = wall::now_sec();
    bool ok = false;
    socketley::http::for_each_cookie(rq.cookie, m_secure_cookie ? again_secure : again_plain, [&](std::string_view v) {
        claims c;
        std::string why;
        if (!verify_secret_token(m_secret, "again+jwt", m_issuer, v, now, c, why))
            return false;
        ok = claim_text(c, "aud") == "again" && claim_text(c, "sub") == who.id && claim_text(c, "sid") == sid;
        return ok;
    });
    return ok;
}

std::string idp_run::providers_html(const account& who, const request& rq)
{
    const auto list = enabled_upstreams();
    std::string out;
    const bool no_secret = who.field("password").empty() && who.field("totp").empty();
    if (no_secret)
    {
        // The account's proof again: a fresh sign-in at a provider it linked.
        out += "<h2>Confirm it is you</h2>";
        if (proved(rq, who))
            out += "<p class=\"mut\">Confirmed: changes below are taken for ten minutes.</p>";
        else
        {
            out += "<p class=\"mut\">Your account has no password: sign in again at a provider you linked before you "
                   "change how you sign in.</p>";
            for (const upstream_state* u : list)
                if (!who.field(std::string(link_prefix) + u->cfg.name).empty())
                    out += "<form method=\"post\" action=\"/account/provider\"><input type=\"hidden\" name=\"do\" "
                           "value=\"prove\"><input type=\"hidden\" name=\"provider\" value=\"" + html_escape(u->cfg.name) +
                           "\"><button class=\"btn pri\" type=\"submit\">Confirm with " + html_escape(provider_label(u->cfg.name)) +
                           "</button></form>";
        }
    }
    if (list.empty() && who.fields.lower_bound(link_prefix) == who.fields.end())
        return out;
    out += "<h2>Sign in with</h2>";
    const size_t ways = ways_in(who);
    for (auto it = who.fields.lower_bound(link_prefix); it != who.fields.end() && it->first.starts_with(link_prefix); ++it)
    {
        const std::string name = it->first.substr(link_prefix.size());
        out += "<form method=\"post\" action=\"/account/provider\" class=\"row\"><input type=\"hidden\" name=\"do\" "
               "value=\"unlink\"><input type=\"hidden\" name=\"provider\" value=\"" + html_escape(name) + "\"><span>" +
               html_escape(provider_label(name)) + ": " + html_escape(link_shown(it->second)) + "</span>" +
               (ways > 1 ? "<button class=\"btn sm bad\" type=\"submit\">Unlink</button>" : std::string()) + "</form>";
    }
    for (const upstream_state* u : list)
    {
        const std::string& n = u->cfg.name;
        if (!who.field(std::string(link_prefix) + n).empty())
            continue;
        out += "<form method=\"post\" action=\"/account/provider\"><input type=\"hidden\" name=\"do\" value=\"link\">"
               "<input type=\"hidden\" name=\"provider\" value=\"" + html_escape(n) + "\">";
        if (n == "email")
            out += "<label for=\"lke\">E-mail to sign in with</label><input class=\"inp\" id=\"lke\" type=\"email\" "
                   "name=\"email\" value=\"" + html_escape(who.field("email")) + "\" required>";
        out += again_field(who, "lk-" + n, "to link it") + "<button class=\"btn\" type=\"submit\">Link " +
               html_escape(provider_label(n)) + "</button></form>";
    }
    return out;
}

void idp_run::provider_post(const std::shared_ptr<conn>& c, const request& rq)
{
    std::string sid;
    const account* who = session_of(rq, nullptr, &sid);
    if (!who)
    {
        redirect(c, "/login?rd=" + url_encode("/account"));
        return;
    }
    const params p = parse_form(rq.body);
    const std::string what(param(p, "do")), name(param(p, "provider")), id = who->id;
    if (!valid_provider_name(name))
    {
        account_page(c, rq, {}, "That is no provider.", 400);
        return;
    }
    const std::string field = std::string(link_prefix) + name;
    std::weak_ptr<conn> weak = c;
    if (what == "unlink")
    {
        if (who->field(field).empty())
        {
            account_page(c, rq, {}, "That provider is not linked.", 400);
            return;
        }
        // The last way in is never taken away.
        if (ways_in(*who) <= 1)
        {
            account_page(c, rq, {}, "This is your only way to sign in; add another before you unlink it.", 400);
            return;
        }
        c->waiting = true;
        update_account(id, {{"?" + field, std::string(who->field(field))}, {field, ""}}, [this, weak, rq](bool ok, const std::string& why) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            cc->waiting = false;
            if (ok)
                account_page(cc, rq, "Unlinked.", {}, 200);
            else
                account_page(cc, rq, {}, why, 400);
            m_http.resume(cc);
        });
        return;
    }
    if (what == "prove")
    {
        if (who->field(field).empty())
        {
            account_page(c, rq, {}, "That provider is not linked.", 400);
            return;
        }
        upstream_begin(c, rq, {}, upstream_flow::prove, name, who, sid);
        return;
    }
    if (what != "link")
    {
        account_page(c, rq, {}, "Nothing was asked.", 400);
        return;
    }
    if (!who->field(field).empty())
    {
        account_page(c, rq, {}, "That provider is linked already.", 400);
        return;
    }
    // A way in is added only once the person proves again who they are, as a stolen session must plant none.
    c->waiting = true;
    prove_again(c, rq, *who, p, [this, weak, rq, p, name, id, sid](int status, std::string_view why) {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        const account* w = m_accounts.by_id(id);
        if (status != 0 || !w)
            account_page(cc, rq, {}, status != 0 ? why : std::string_view("Sign in again."), status != 0 ? status : 401);
        else
            upstream_begin(cc, rq, p, upstream_flow::link, name, w, sid);
        if (!cc->waiting)
            m_http.resume(cc);
    });
}

}   // namespace socketley::idp
