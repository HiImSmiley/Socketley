// Passkeys: an account's WebAuthn credentials, registered on its account page and signed in with -- with no username
// (the browser's own choice of passkey, or its autofill on the login page), after a username, or after the password
// as the second step in place of an authenticator app's code.
//
// A ceremony's challenge is 32 random bytes, kept by the shard that gave it, under a token naming that shard as a code's
// does, for five minutes and taken once: a sign-in's bound to the browser by a cookie of its own, a registration's to
// the session that began it, a second step's to the waiting sign-in. The RP ID is the issuer's host, and the origins
// a ceremony may run at are the issuer's and https on each --domain at or below that host.
#include "idp_run.h"

#include <algorithm>
#include <charconv>
#include <ctime>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/sha.h>

#include "idp_instance.h"
#include "idp_passkeys.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/http/cookie.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/json/json_escape.h"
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

namespace wa = socketley::webauthn;
namespace js = socketley::json;

namespace
{

constexpr int64_t ceremony_secs = 300;
// Ceremonies a shard keeps, and those of one address or IPv6 site (an office behind one NAT is many people), the
// oldest of which a new one replaces in each.
constexpr size_t max_ceremonies = 20000;
constexpr size_t max_ceremonies_from = 64;
// New ceremonies an address may begin: two a second, twenty at once.
constexpr double ceremony_rate = 2, ceremony_burst = 20;
// The browser's own cookie a sign-in's ceremony is bound to, of the provider's host alone.
constexpr std::string_view binder_secure = "__Host-skl_idp_pk";
constexpr std::string_view binder_plain = "skl_idp_pk";

// `n` bytes from the kernel's generator, empty where it gave none.
std::string fresh_bytes(size_t n)
{
    std::string b(n, '\0');
    return socketley::random_bytes(b.data(), n) ? b : std::string();
}

std::string sha256_raw(std::string_view s)
{
    unsigned char md[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(s.data()), s.size(), md);
    return std::string(reinterpret_cast<const char*>(md), sizeof md);
}

bool all_hex(std::string_view s)
{
    return std::all_of(s.begin(), s.end(), [](char ch) { return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'); });
}

// The fields of a tab-separated value, in order.
std::vector<std::string_view> tabs(std::string_view v)
{
    std::vector<std::string_view> f;
    for (std::string_view rest = v;;)
    {
        const size_t t = rest.find('\t');
        f.push_back(rest.substr(0, t));
        if (t == std::string_view::npos)
            break;
        rest = rest.substr(t + 1);
    }
    return f;
}

template <class T>
bool number(std::string_view s, T& out)
{
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), out);
    return ec == std::errc{} && p == s.data() + s.size();
}

std::string when(int64_t s)
{
    if (!s)
        return "never";
    const time_t t = static_cast<time_t>(s);
    tm g{};
    gmtime_r(&t, &g);
    char b[32];
    strftime(b, sizeof b, "%Y-%m-%d %H:00 UTC", &g);
    return b;
}

constexpr std::string_view script_text = R"JS((()=>{
const f=document.getElementById('pka');if(!f)return;
const o=JSON.parse(f.dataset.pk),err=document.getElementById('pke'),btn=document.getElementById('pkb');
const b2u=b=>{let s='';for(const x of new Uint8Array(b))s+=String.fromCharCode(x);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')};
const u2b=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const say=t=>{if(err){err.textContent=t;err.hidden=false}};
if(!window.PublicKeyCredential||!navigator.credentials){if(btn)btn.hidden=true;if(o.mode==='create'||o.auto)say('This browser cannot use passkeys.');return}
const pk=o.publicKey;pk.challenge=u2b(pk.challenge);
for(const l of ['allowCredentials','excludeCredentials'])if(pk[l])pk[l]=pk[l].map(c=>Object.assign({},c,{id:u2b(c.id)}));
if(pk.user)pk.user.id=u2b(pk.user.id);
const put=(n,v)=>{if(f.elements[n])f.elements[n].value=v};
let ac=null;
function done(c){
put('pk_id',b2u(c.rawId));put('pk_client',b2u(c.response.clientDataJSON));
if(o.mode==='create'){put('pk_att',b2u(c.response.attestationObject));put('pk_transports',(c.response.getTransports?c.response.getTransports():[]).join(','))}
else{put('pk_auth',b2u(c.response.authenticatorData));put('pk_sig',b2u(c.response.signature));put('pk_user',c.response.userHandle?b2u(c.response.userHandle):'')}
const r=document.querySelector('input[type=checkbox][name=remember]');if(r)put('remember',r.checked?'1':'');
f.submit()}
async function run(how){
if(ac)ac.abort();ac=new AbortController();
const a={publicKey:pk,signal:ac.signal};if(how==='conditional')a.mediation='conditional';
try{const c=o.mode==='create'?await navigator.credentials.create(a):await navigator.credentials.get(a);if(c)done(c)}
catch(e){if(how!=='click'||(e&&e.name==='AbortError'))return;say(e&&e.name==='NotAllowedError'?'The passkey was not used, or the time ran out.':e&&e.name==='InvalidStateError'?'This passkey is on your account already.':'The passkey did not work: '+((e&&e.message)||e))}}
if(btn)btn.addEventListener('click',ev=>{ev.preventDefault();
const u=document.getElementById('u'),lf=document.getElementById('lf');
if(o.named&&u&&lf&&u.value.trim()){if(ac)ac.abort();const h=document.createElement('input');h.type='hidden';h.name='passkey';h.value='1';lf.append(h);lf.submit();return}
run('click')});
if(o.conditional&&PublicKeyCredential.isConditionalMediationAvailable)PublicKeyCredential.isConditionalMediationAvailable().then(y=>{if(y)run('conditional')}).catch(()=>{});
if(o.auto)run('auto');
})();)JS";

// A JSON array of credentials as the options name them.
std::string refs_json(const std::vector<credential_ref>& refs)
{
    std::string out = "[";
    for (size_t i = 0; i < refs.size(); ++i)
    {
        out += i ? ",{" : "{";
        out += "\"type\":\"public-key\",\"id\":" + js::quote(base64url::encode(refs[i].id));
        if (!refs[i].transports.empty())
        {
            out += ",\"transports\":[";
            bool first = true;
            for (std::string_view rest = refs[i].transports; !rest.empty();)
            {
                const std::string_view t = take_item(rest, ',');
                if (t.empty())
                    continue;
                out += (first ? "" : ",") + js::quote(t);
                first = false;
            }
            out += "]";
        }
        out += "}";
    }
    return out + "]";
}

}   // namespace

// ─── Kept with the account ─────────────────────────────────────────────────

std::string passkey_field(std::string_view cred_id)
{
    return std::string(passkey_prefix) + hex_encode(sha256_raw(cred_id).substr(0, 16));
}

std::string passkey_value(const passkey& k)
{
    std::string flags;
    if (k.be)
        flags += 'e';
    if (k.bs)
        flags += 's';
    if (k.uv)
        flags += 'v';
    return "1\t" + base64url::encode(k.cred_id) + "\t" + k.name + "\t" + std::to_string(k.key.alg) + "\t" +
           base64url::encode(k.key.spki) + "\t" + std::to_string(k.sign_count) + "\t" + flags + "\t" +
           std::to_string(k.created) + "\t" + std::to_string(k.used) + "\t" + k.transports + "\t" + k.aaguid;
}

bool parse_passkey(std::string_view field, std::string_view value, passkey& out)
{
    const std::vector<std::string_view> f = tabs(value);
    if (f.size() != 11 || f[0] != "1" || !field.starts_with(passkey_prefix))
        return false;
    out.field.assign(field);
    if (!base64url::decode(f[1], out.cred_id) || out.cred_id.empty() || passkey_field(out.cred_id) != field)
        return false;
    out.name.assign(f[2]);
    if (!number(f[3], out.key.alg) || !base64url::decode(f[4], out.key.spki) || !number(f[5], out.sign_count) ||
        !number(f[7], out.created) || !number(f[8], out.used))
        return false;
    out.be = f[6].find('e') != std::string_view::npos;
    out.bs = f[6].find('s') != std::string_view::npos;
    out.uv = f[6].find('v') != std::string_view::npos;
    out.transports.assign(f[9]);
    out.aaguid.assign(f[10]);
    return true;
}

std::vector<passkey> passkeys_of(const account& a)
{
    std::vector<passkey> out;
    for (auto it = a.fields.lower_bound(passkey_prefix); it != a.fields.end() && it->first.starts_with(passkey_prefix);
         ++it)
        if (passkey k; parse_passkey(it->first, it->second, k))
            out.push_back(std::move(k));
    std::sort(out.begin(), out.end(), [](const passkey& x, const passkey& y) {
        return x.created != y.created ? x.created < y.created : x.field < y.field;
    });
    return out;
}

bool has_passkeys(const account& a)
{
    const auto it = a.fields.lower_bound(passkey_prefix);
    return it != a.fields.end() && it->first.starts_with(passkey_prefix);
}

bool valid_passkey_name(std::string_view name)
{
    return !name.empty() && name.size() <= 64 &&
           std::none_of(name.begin(), name.end(), [](char ch) { return static_cast<unsigned char>(ch) < 0x20 || ch == 0x7f; });
}

bool two_step(const account& a)
{
    return !a.field("totp").empty() || (a.field("passkey_second") == "1" && has_passkeys(a));
}

std::string request_options(std::string_view ceremony, std::string_view challenge, std::string_view rp_id,
                            bool require_uv, const std::vector<credential_ref>& allow, bool conditional, bool named,
                            bool automatic)
{
    std::string pk = "{\"challenge\":" + js::quote(base64url::encode(challenge)) + ",\"rpId\":" + js::quote(rp_id) +
                     ",\"timeout\":" + std::to_string(ceremony_secs * 1000) + ",\"userVerification\":" +
                     (require_uv ? "\"required\"" : "\"preferred\"");
    if (!allow.empty())
        pk += ",\"allowCredentials\":" + refs_json(allow);
    pk += "}";
    return "{\"mode\":\"get\",\"ceremony\":" + js::quote(ceremony) + ",\"conditional\":" + (conditional ? "true" : "false") +
           ",\"named\":" + (named ? "true" : "false") + ",\"auto\":" + (automatic ? "true" : "false") +
           ",\"publicKey\":" + pk + "}";
}

std::string creation_options(std::string_view ceremony, std::string_view challenge, std::string_view rp_id,
                             std::string_view rp_name, std::string_view user_id, std::string_view user_name,
                             std::string_view display_name, bool require_uv, const std::vector<credential_ref>& exclude)
{
    return "{\"mode\":\"create\",\"ceremony\":" + js::quote(ceremony) + ",\"publicKey\":{\"challenge\":" +
           js::quote(base64url::encode(challenge)) + ",\"rp\":{\"id\":" + js::quote(rp_id) + ",\"name\":" +
           js::quote(rp_name) + "},\"user\":{\"id\":" + js::quote(base64url::encode(user_id)) + ",\"name\":" +
           js::quote(user_name) + ",\"displayName\":" + js::quote(display_name) +
           "},\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":-7},{\"type\":\"public-key\",\"alg\":-8},"
           "{\"type\":\"public-key\",\"alg\":-257}],\"timeout\":" + std::to_string(ceremony_secs * 1000) +
           ",\"attestation\":\"none\",\"excludeCredentials\":" + refs_json(exclude) +
           ",\"authenticatorSelection\":{\"residentKey\":\"preferred\",\"requireResidentKey\":false,"
           "\"userVerification\":" + (require_uv ? "\"required\"" : "\"preferred\"") + "}}}";
}

std::string_view passkey_script()
{
    return script_text;
}

const std::string& passkey_script_source()
{
    static const std::string s = "'sha256-" + base64::encode(sha256_raw(script_text)) + "'";
    return s;
}

std::string origin_of(std::string_view url)
{
    const bool https = url.starts_with("https://");
    if (!https && !url.starts_with("http://"))
        return {};
    const size_t start = https ? 8 : 7;
    const size_t end = url.find_first_of("/?#", start);
    std::string out(url.substr(0, end));
    if (out.size() == start || out.find('@') != std::string::npos)
        return {};
    socketley::ascii::lower_in_place(out);
    // The default port is the origin without it.
    if (https && out.ends_with(":443"))
        out.resize(out.size() - 4);
    else if (!https && out.ends_with(":80"))
        out.resize(out.size() - 3);
    return out;
}

// ─── Ceremonies ─────────────────────────────────────────────────────────────

void idp_run::passkey_setup()
{
    m_rp_id = url_host(m_issuer);
    m_origins.clear();
    if (std::string o = origin_of(m_issuer); !o.empty())
        m_origins.push_back(std::move(o));
    // Each --domain at or below the RP ID, as the entrance serves this provider on it; one beside it cannot be.
    for (std::string_view rest = m_owner.get_domains(); !rest.empty();)
    {
        std::string d(http_trim_ows(take_item(rest, ',')));
        socketley::ascii::lower_in_place(d);
        if (d.empty() || (d != m_rp_id && !d.ends_with("." + m_rp_id)))
            continue;
        if (std::string o = "https://" + d; std::find(m_origins.begin(), m_origins.end(), o) == m_origins.end())
            m_origins.push_back(std::move(o));
    }
}

std::string idp_run::begin_ceremony(const std::string& ip, ceremony c, std::string& challenge)
{
    const int64_t now = wall::now_sec();
    // An address that begins them faster than a person can is given none, and its oldest is replaced past its share.
    sockaddr_storage sa{};
    if (::inet_pton(AF_INET, ip.c_str(), &reinterpret_cast<sockaddr_in&>(sa).sin_addr) == 1)
        sa.ss_family = AF_INET;
    else if (::inet_pton(AF_INET6, ip.c_str(), &reinterpret_cast<sockaddr_in6&>(sa).sin6_addr) == 1)
        sa.ss_family = AF_INET6;
    if (!m_ceremony_rate.take(socketley::client_key::of(sa), ceremony_rate, ceremony_burst, socketley::rate_clock_ms()))
        return {};
    const std::string net = network_key(ip);
    c.from = net.empty() ? address_key(ip) : net;
    c.until_s = now + ceremony_secs;
    challenge = fresh_bytes(32);
    const std::string token = pending_token();
    if (challenge.size() != 32 || token.empty())
        return {};
    auto& order = m_ceremonies_from[c.from];
    while (order.size() >= max_ceremonies_from)
    {
        m_ceremonies.erase(order.front());
        order.pop_front();
    }
    if (m_ceremonies.size() >= max_ceremonies)
        expire_ceremonies(now);
    // Full of live ones, the oldest goes: many addresses begun at once shorten the time a page has to be answered
    // in, and take passkeys from nobody.
    while (m_ceremonies.size() >= max_ceremonies && !m_ceremony_order.empty())
    {
        const std::string oldest = std::move(m_ceremony_order.front());
        m_ceremony_order.pop_front();
        if (const auto it = m_ceremonies.find(oldest); it != m_ceremonies.end())
        {
            forget_ceremony_order(it->second.from, oldest);
            m_ceremonies.erase(it);
        }
    }
    c.challenge = challenge;
    order.push_back(token);
    m_ceremony_order.push_back(token);
    m_ceremonies.emplace(token, std::move(c));
    arm_tick();
    return token;
}

void idp_run::forget_ceremony_order(const std::string& from, const std::string& token)
{
    const auto it = m_ceremonies_from.find(from);
    if (it == m_ceremonies_from.end())
        return;
    std::erase(it->second, token);
    if (it->second.empty())
        m_ceremonies_from.erase(it);
}

void idp_run::expire_ceremonies(int64_t now)
{
    for (auto it = m_ceremonies.begin(); it != m_ceremonies.end();)
    {
        if (it->second.until_s >= now)
        {
            ++it;
            continue;
        }
        forget_ceremony_order(it->second.from, it->first);
        it = m_ceremonies.erase(it);
    }
    // Begun in order and all of one lifetime, so those taken or gone are found at the front within five minutes.
    while (!m_ceremony_order.empty() && !m_ceremonies.contains(m_ceremony_order.front()))
        m_ceremony_order.pop_front();
}

bool idp_run::take_local_ceremony(const std::string& token, ceremony& out)
{
    const auto it = m_ceremonies.find(token);
    if (it == m_ceremonies.end())
        return false;
    out = std::move(it->second);
    forget_ceremony_order(out.from, it->first);
    m_ceremonies.erase(it);
    return out.until_s >= wall::now_sec();
}

std::string idp_run::encode_ceremony(const ceremony* c)
{
    socketley::bytes::writer w;
    w.flag(c);
    if (c)
    {
        w.u8(c->kind);
        w.bytes(c->challenge);
        w.bytes(c->binder);
        w.bytes(c->account);
        w.bytes(c->name);
        w.bytes(c->from);
        w.u64(static_cast<uint64_t>(c->until_s));
        w.flag(c->uv);
        w.flag(c->named);
    }
    return w.take();
}

bool idp_run::decode_ceremony(std::string_view in, bool& found, ceremony& out)
{
    socketley::bytes::reader r(in);
    if (!r.flag(found))
        return false;
    if (!found)
        return true;
    uint8_t kind = 0;
    uint64_t until = 0;
    if (!r.u8(kind) || (kind != ceremony::sign_in && kind != ceremony::enroll) || !r.bytes(out.challenge, 64) ||
        !r.bytes(out.binder, 256) || !r.bytes(out.account, 256) || !r.bytes(out.name, 256) || !r.bytes(out.from, 256) ||
        !r.u64(until) || !r.flag(out.uv) || !r.flag(out.named) || r.left() != 0)
        return false;
    out.kind = static_cast<ceremony::kind_t>(kind);
    out.until_s = static_cast<int64_t>(until);
    return true;
}

bool idp_run::take_ceremony(const std::string& token, std::function<void(bool, ceremony)> then)
{
    uint32_t keeper = m_shard;
    if (code_shard(token, m_shards, keeper) && keeper != m_shard)
    {
        // Taken whole from the shard that gave it, so it is taken once wherever the answer lands.
        if (cross(keeper, shard_call{shard_call::ceremony_take, token, {}, 0},
                  [then](bool answered, std::string_view reply) {
                      bool found = false;
                      ceremony c;
                      const bool ok = answered && decode_ceremony(reply, found, c) && found &&
                                      c.until_s >= wall::now_sec();
                      then(ok, std::move(c));
                  }))
            return true;
        then(false, {});
        return false;
    }
    ceremony c;
    const bool found = take_local_ceremony(token, c);
    then(found, std::move(c));
    return false;
}

std::string idp_run::binder_cookie(std::string_view cookies, std::string& set_cookie) const
{
    const std::string_view name = m_secure_cookie ? binder_secure : binder_plain;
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
    set_cookie = "Set-Cookie: " + std::string(name) + "=" + value + "; Path=/; HttpOnly; SameSite=Strict" +
                 (m_secure_cookie ? "; Secure" : "") + "\r\n";
    return value;
}

// ─── Pages ──────────────────────────────────────────────────────────────────

std::string idp_run::passkey_form(std::string_view options, const params& carried, std::string_view action,
                                  std::string_view button, std::string_view extra_fields) const
{
    static constexpr std::string_view sent[] = {"pk_id", "pk_client", "pk_auth", "pk_sig", "pk_user", "pk_att",
                                                "pk_transports"};
    std::string hidden;
    for (const auto& [k, v] : carried)
        hidden += "<input type=\"hidden\" name=\"" + html_escape(k) + "\" value=\"" + html_escape(v) + "\">";
    for (const auto n : sent)
        hidden += "<input type=\"hidden\" name=\"" + std::string(n) + "\">";
    // The ceremony's token from the options, so the answer names it.
    std::string ceremony;
    if (const size_t at = options.find("\"ceremony\":\""); at != std::string_view::npos)
        ceremony = std::string(options.substr(at + 12, options.find('"', at + 12) - at - 12));
    return "<p class=\"err\" id=\"pke\" hidden></p><button class=\"btn\" id=\"pkb\" type=\"button\">" +
           html_escape(button) + "</button><form method=\"post\" id=\"pka\"" +
           (action.empty() ? std::string() : " action=\"" + html_escape(action) + "\"") + " data-pk=\"" +
           html_escape(options) + "\" hidden><input type=\"hidden\" name=\"pk_ceremony\" value=\"" +
           html_escape(ceremony) + "\"><input type=\"hidden\" name=\"remember\">" + hidden + std::string(extra_fields) +
           "</form><script>" + std::string(passkey_script()) + "</script>";
}

std::string idp_run::passkey_login_part(const std::string& ip, std::string_view cookies, const params& carried,
                                        std::string& set_cookie)
{
    const std::string binder = binder_cookie(cookies, set_cookie);
    if (binder.empty())
        return {};
    ceremony c;
    c.kind = ceremony::sign_in;
    c.binder = binder;
    c.uv = m_owner.get_user_verification();
    std::string challenge;
    const std::string token = begin_ceremony(ip, std::move(c), challenge);
    if (token.empty())
    {
        set_cookie.clear();
        return {};
    }
    return "<p class=\"mut\" style=\"text-align:center;margin:14px 0 0\">or</p>" +
           passkey_form(request_options(token, challenge, m_rp_id, m_owner.get_user_verification(), {}, true, true,
                                        false),
                        carried, {}, "Sign in with a passkey");
}

void idp_run::passkey_named_page(const std::shared_ptr<conn>& c, const request& rq, params p)
{
    const std::string user(param(p, "username"));
    const std::string ip = client_ip(*c, rq);
    const account* who = m_accounts.by_name(user);
    if (!known_device(rq, who) && barred(ip, wall::now_sec()))
    {
        ++m_c.barred;
        login_page(c, p, "Too many failed sign-ins from here; try again in a quarter of an hour.", 429, &rq);
        return;
    }
    // An account's passkeys, or for a name that is none, or has none, one or two ids that stand for passkeys nobody
    // has: always the same for the name, and none with its transports, so the answer says nothing of who exists.
    std::vector<credential_ref> allow;
    if (who && !who->disabled())
        for (const passkey& k : passkeys_of(*who))
            allow.push_back({k.cred_id, {}});
    if (allow.empty())
    {
        std::string lower = user;
        socketley::ascii::lower_in_place(lower);
        const std::string first = socketley::crypto::hmac_sha256(m_secret, "passkey:" + lower);
        allow.push_back({first, {}});
        if (static_cast<uint8_t>(first.back()) & 1)
            allow.push_back({socketley::crypto::hmac_sha256(m_secret, "passkey2:" + lower), {}});
    }
    std::string set_cookie;
    const std::string binder = binder_cookie(rq.cookie, set_cookie);
    ceremony cm;
    cm.kind = ceremony::sign_in;
    cm.binder = binder;
    cm.named = true;
    cm.account = who && !who->disabled() && has_passkeys(*who) ? who->id : std::string();
    cm.uv = m_owner.get_user_verification();
    std::string challenge;
    const std::string token = binder.empty() ? std::string() : begin_ceremony(ip, std::move(cm), challenge);
    if (token.empty())
    {
        login_page(c, p, "Too many sign-ins were begun from here; try again in a minute.", 429, &rq);
        return;
    }
    params carried;
    std::string again = rq.path == "/authorize" ? "/authorize" : "/login";
    for (const auto name : carried_params())
        if (const std::string_view v = param(p, name); !v.empty())
        {
            again += (carried.empty() ? "?" : "&") + std::string(name) + "=" + url_encode(v);
            carried.emplace_back(std::string(name), std::string(v));
        }
    const std::string body =
        "<h1>Sign in</h1><p class=\"mut\">As <b>" + html_escape(user) + "</b>, with your passkey: your fingerprint, "
        "face, screen lock or security key.</p>" +
        passkey_form(request_options(token, challenge, m_rp_id, m_owner.get_user_verification(), allow, false, false,
                                     true),
                     carried, {}, "Use your passkey") +
        "<p class=\"mut\" style=\"margin-top:18px\"><a href=\"" + html_escape(again) + "\">Sign in another way</a></p>";
    respond(c, 200, "text/html; charset=utf-8", page("Sign in", body), set_cookie);
}

bool idp_run::read_assertion(const params& p, assertion_in& out)
{
    return base64url::decode(param(p, "pk_id"), out.cred_id) && !out.cred_id.empty() &&
           out.cred_id.size() <= wa::max_credential_id && base64url::decode(param(p, "pk_client"), out.client) &&
           base64url::decode(param(p, "pk_auth"), out.auth) && base64url::decode(param(p, "pk_sig"), out.sig) &&
           base64url::decode(param(p, "pk_user"), out.user) && out.user.size() <= 64;
}

bool idp_run::check_passkey(const account& who, const assertion_in& in, std::string_view challenge, bool require_uv,
                            field_list& update, std::string& why)
{
    passkey k;
    const std::string field = passkey_field(in.cred_id);
    if (!parse_passkey(field, who.field(field), k) || k.cred_id != in.cred_id)
    {
        why = "the passkey is not one of the account's";
        return false;
    }
    // A user handle, where the authenticator gives one, is the account's id, as it was made with.
    if (!in.user.empty() && in.user != who.id)
    {
        why = "the passkey was made for another account";
        return false;
    }
    const wa::expected e{challenge, m_rp_id, m_origins, require_uv};
    wa::assertion a;
    if (!wa::check_assertion(e, in.client, in.auth, in.sig, k.key, a, why))
        return false;
    // Whether a credential may be backed up is fixed when it is made (WebAuthn 7.2 step 17).
    if (static_cast<bool>(a.flags & wa::flag_be) != k.be)
    {
        why = "the passkey's backup eligibility changed";
        return false;
    }
    // A counter that does not move on, where either is kept, is a copy of the authenticator signing (WebAuthn 6.1.1).
    if ((a.sign_count || k.sign_count) && a.sign_count <= k.sign_count)
    {
        why = "the passkey's counter went back, as a copied authenticator's does";
        LOG_WARN(("idp " + std::string(m_owner.get_name()) + ": the passkey \"" + k.name + "\" of \"" +
                  std::string(who.username()) + "\" signed with counter " + std::to_string(a.sign_count) +
                  " after " + std::to_string(k.sign_count) + "; it may have been copied").c_str());
        return false;
    }
    const int64_t now = wall::now_sec();
    passkey n = k;
    n.sign_count = a.sign_count;
    n.bs = a.flags & wa::flag_bs;
    n.uv = a.flags & wa::flag_uv;
    n.used = now;
    // Written when the counter or the backup state moved, and its last use to the hour, which is all it shows.
    update.clear();
    if (n.sign_count != k.sign_count || n.bs != k.bs || n.uv != k.uv || now / 3600 != k.used / 3600)
    {
        update.emplace_back("?" + field, std::string(who.field(field)));
        update.emplace_back(field, passkey_value(n));
    }
    return true;
}

void idp_run::passkey_sign_in(const std::shared_ptr<conn>& c, const request& rq, params p)
{
    assertion_in in;
    if (!read_assertion(p, in))
    {
        login_page(c, p, "The passkey's answer could not be read; try again.", 400, &rq);
        return;
    }
    const std::string token(param(p, "pk_ceremony"));
    std::weak_ptr<conn> weak = c;
    auto taken = [this, weak, rq, p, in](bool found, ceremony cm) mutable {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        const bool was_waiting = cc->waiting;
        cc->waiting = false;
        passkey_signed(cc, rq, std::move(p), in, found, std::move(cm));
        if (was_waiting && !cc->waiting)
            m_http.resume(cc);
    };
    if (take_ceremony(token, taken))
        c->waiting = true;
}

void idp_run::passkey_signed(const std::shared_ptr<conn>& c, const request& rq, params p, const assertion_in& in,
                             bool found, ceremony cm)
{
    const std::string ip = client_ip(*c, rq);
    const int64_t now = wall::now_sec();
    // The ceremony this browser began: its cookie the one it was bound to.
    bool bound = false;
    if (found && cm.kind == ceremony::sign_in)
        http::for_each_cookie(rq.cookie, m_secure_cookie ? binder_secure : binder_plain, [&](std::string_view v) {
            bound = bound || socketley::crypto::secure_equal(v, cm.binder);
            return bound;
        });
    if (!bound)
    {
        login_page(c, p, "The sign-in took too long, or began in another browser; try again.", 401, &rq);
        return;
    }
    const account* who = cm.named ? m_accounts.by_id(cm.account) : m_accounts.by_id(in.user);
    if (!known_device(rq, who) && barred(ip, now))
    {
        ++m_c.barred;
        login_page(c, p, "Too many failed sign-ins from here; try again in a quarter of an hour.", 429, &rq);
        return;
    }
    const std::string acct = who ? account_key(rq, {}, who, {}) : std::string();
    if (const int64_t wait = acct.empty() ? 0 : m_limits.wait(acct, now, account_free_count); wait > 0)
    {
        ++m_c.barred;
        login_page(c, p, "Too many failed sign-ins as this user; try again in " + std::to_string(wait) + " seconds.",
                   429, &rq);
        return;
    }
    std::string why;
    field_list update;
    // A passkey alone is all the sign-in, so where the account asks for two steps it must have verified the user.
    const bool need_uv = cm.uv || (who && two_step(*who));
    if (!who || who->disabled() || !check_passkey(*who, in, cm.challenge, need_uv, update, why))
    {
        ++m_c.passkey_refused;
        if (who && why == "the authenticator did not verify the user")
            why = "Your passkey did not verify you (a PIN, fingerprint or face); use one that does, or your password.";
        else
            why = "That passkey does not sign in here.";
        LOG_INFO(("idp " + std::string(m_owner.get_name()) + ": a passkey sign-in" +
                  (who ? " as \"" + std::string(who->username()) + "\"" : std::string()) + " from " + ip +
                  " was refused").c_str());
        std::weak_ptr<conn> weak = c;
        c->waiting = true;
        missed(ip, acct, now, [this, weak, p, rq, why] {
            auto c2 = weak.lock();
            if (!c2 || c2->dead)
                return;
            c2->waiting = false;
            login_page(c2, p, why, 401, &rq);
            m_http.resume(c2);
        });
        return;
    }
    passkey_done(c, rq, who->id, update, param(p, "remember") == "1", p, ip, "with a passkey");
}

void idp_run::passkey_done(const std::shared_ptr<conn>& c, const request& rq, const std::string& id,
                           const field_list& update, bool remember, const params& p, const std::string& ip,
                           std::string_view how)
{
    params carried;
    for (const auto name : carried_params())
        if (const std::string_view v = param(p, name); !v.empty())
            carried.emplace_back(std::string(name), std::string(v));
    auto finish = [this, id, remember, carried, ip, how = std::string(how)](const std::shared_ptr<conn>& cc) {
        const account* who = m_accounts.by_id(id);
        if (!who || who->disabled())
        {
            login_page(cc, carried, "That passkey does not sign in here.", 401);
            return;
        }
        ++m_c.passkey_sign_ins;
        if (who->field("reset") == "1")
        {
            reset_after_sign_in(cc, *who, carried, remember);
            return;
        }
        signed_in(*who, ip, how);
        grant(cc, carried, *who, session_cookie(*who, remember));
    };
    if (update.empty())
    {
        finish(c);
        return;
    }
    // The counter kept before the sign-in is answered, and only while it is the one checked, so two assertions of
    // one counter value never both sign in.
    std::weak_ptr<conn> weak = c;
    c->waiting = true;
    update_account(id, update, [this, weak, finish, carried, rq](bool ok, const std::string&) {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        if (ok)
            finish(cc);
        else
            login_page(cc, carried, "The passkey was used twice at once; sign in again.", 409, &rq);
        m_http.resume(cc);
    });
}

std::string idp_run::passkey_step_part(pending_sign_in& e, const std::string& token)
{
    const account* who = m_accounts.by_id(e.id);
    if (!who || !has_passkeys(*who))
        return {};
    // A new challenge for each showing of the page, taken by the first answer that names it.
    e.challenge = fresh_bytes(32);
    if (e.challenge.size() != 32)
        return {};
    std::vector<credential_ref> allow;
    for (const passkey& k : passkeys_of(*who))
        allow.push_back({k.cred_id, k.transports});
    const bool only = who->field("totp").empty();
    params carried{{"pending", token}};
    return std::string(only ? "" : "<p class=\"mut\" style=\"text-align:center;margin:14px 0 0\">or</p>") +
           passkey_form(request_options(token, e.challenge, m_rp_id, m_owner.get_user_verification(), allow, false,
                                        false, only),
                        carried, {}, only ? "Use your passkey" : "Use a passkey instead");
}

void idp_run::passkey_second(const std::shared_ptr<conn>& c, const request& rq, const std::string& token,
                             const params& p)
{
    const auto it = m_pending.find(token);
    const std::string ip = client_ip(*c, rq);
    const int64_t now = wall::now_sec();
    const account* a = it == m_pending.end() ? nullptr : m_accounts.by_id(it->second.id);
    if (!a)
    {
        login_page(c, {}, "The sign-in took too long; sign in again.", 401, &rq);
        return;
    }
    // Taken by this answer, right or wrong, so it is answered once.
    const std::string challenge = std::move(it->second.challenge);
    it->second.challenge.clear();
    const std::string acct = account_key(rq, "code:", a, {});
    assertion_in in;
    std::string why;
    field_list update;
    if (challenge.empty() || !read_assertion(p, in) ||
        !check_passkey(*a, in, challenge, m_owner.get_user_verification(), update, why))
    {
        ++m_c.passkey_refused;
        const bool ended = ++it->second.misses >= code_tries_count;
        const params back = it->second.p;
        if (ended)
            m_pending.erase(it);
        std::weak_ptr<conn> weak = c;
        c->waiting = true;
        missed(ip, acct, now, [this, weak, token, ended, back, rq] {
            auto c2 = weak.lock();
            if (!c2 || c2->dead)
                return;
            c2->waiting = false;
            if (ended)
                login_page(c2, back, "That passkey was not right too many times; sign in again.", 401, &rq);
            else
                code_page(c2, token, "That passkey is not one of this account's.", 401);
            m_http.resume(c2);
        });
        return;
    }
    const params carried = it->second.p;
    const bool remember = it->second.remember;
    const std::string id = it->second.id;
    m_pending.erase(it);
    passkey_done(c, rq, id, update, remember, carried, ip, "with password and passkey");
}

// ─── The account page ───────────────────────────────────────────────────────

std::string idp_run::passkeys_html(const account& who) const
{
    std::string out = "<h2>Passkeys</h2><p class=\"mut\">Sign in with your fingerprint, face, screen lock or a "
                      "security key instead of a password.</p>";
    for (const passkey& k : passkeys_of(who))
        out += "<form method=\"post\" action=\"/account/passkey\" class=\"row\"><input type=\"hidden\" name=\"key\" "
               "value=\"" + html_escape(k.field) + "\"><input class=\"inp\" type=\"text\" name=\"name\" value=\"" +
               html_escape(k.name) + "\" maxlength=\"64\" aria-label=\"Name\" required><span class=\"mut\">" +
               (k.bs ? "synced, " : "") + "used " + html_escape(when(k.used)) +
               "</span><button class=\"btn sm\" type=\"submit\" name=\"do\" value=\"rename\">Rename</button>"
               "<button class=\"btn sm bad\" type=\"submit\" name=\"do\" value=\"remove\" formnovalidate>Remove"
               "</button></form>";
    out += "<form method=\"post\" action=\"/account/passkey\"><input type=\"hidden\" name=\"do\" value=\"begin\">"
           "<label for=\"pkn\">Name it</label><input class=\"inp\" id=\"pkn\" type=\"text\" name=\"name\" "
           "placeholder=\"Phone\" maxlength=\"64\" required>";
    // Made only once the person proves again who they are, as a session alone would otherwise give itself a way back.
    if (who.field("totp").empty())
        out += "<label for=\"pkp\">Your password, to add one</label><input class=\"inp\" id=\"pkp\" type=\"password\" "
               "name=\"password\" autocomplete=\"current-password\" required>";
    else
        out += "<label for=\"pkc\">The code your authenticator app shows, to add one</label><input class=\"inp\" "
               "id=\"pkc\" type=\"text\" name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" required>";
    out += "<button class=\"btn pri\" type=\"submit\">Add a passkey</button></form>";
    if (has_passkeys(who) && who.field("totp").empty())
    {
        const bool on = who.field("passkey_second") == "1";
        out += std::string("<p class=\"mut\">") +
               (on ? "After your password, a passkey is asked for; mail apps sign in with an app password."
                   : "A passkey can also be asked for after your password, as a second step.") +
               "</p><form method=\"post\" action=\"/account/passkey\"><input type=\"hidden\" name=\"do\" value=\"" +
               (on ? "second-off" : "second-on") + "\"><label for=\"pks\">Your password, to turn it " +
               (on ? "off" : "on") + "</label><input class=\"inp\" id=\"pks\" type=\"password\" name=\"password\" "
               "autocomplete=\"current-password\" required><button class=\"btn" + (on ? " bad" : " pri") +
               "\" type=\"submit\">" + (on ? "Stop asking for a passkey" : "Ask for a passkey after my password") +
               "</button></form>";
    }
    return out;
}

void idp_run::passkey_post(const std::shared_ptr<conn>& c, const request& rq)
{
    std::string sid;
    const account* who = session_of(rq, nullptr, &sid);
    if (!who)
    {
        redirect(c, "/login?rd=" + url_encode("/account"));
        return;
    }
    const params p = parse_form(rq.body);
    const std::string what(param(p, "do")), id = who->id;
    std::weak_ptr<conn> weak = c;
    const auto saved = [this, weak, rq](std::string note) {
        return [this, weak, rq, note = std::move(note)](bool ok, const std::string& why) {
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
    const auto refused = [this, weak, rq](int status, std::string_view why) {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        account_page(cc, rq, {}, why, status);
        m_http.resume(cc);
    };
    if (what == "begin")
    {
        const std::string name(param(p, "name"));
        const std::vector<passkey> have = passkeys_of(*who);
        if (!valid_passkey_name(name) ||
            std::any_of(have.begin(), have.end(), [&](const passkey& k) { return k.name == name; }) ||
            have.size() >= max_passkeys)
        {
            account_page(c, rq, {},
                         have.size() >= max_passkeys ? "Twenty passkeys are the most; remove one first."
                         : valid_passkey_name(name) ? "A passkey of that name is there already."
                                                    : "Name the passkey: what it is on, such as Phone.",
                         400);
            return;
        }
        c->waiting = true;
        prove_again(c, rq, *who, p, [this, weak, rq, id, sid, name, refused](int status, std::string_view why) {
            if (status != 0)
            {
                refused(status, why);
                return;
            }
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            cc->waiting = false;
            const account* me = m_accounts.by_id(id);
            ceremony cm;
            cm.kind = ceremony::enroll;
            cm.account = id;
            cm.binder = sid;
            cm.name = name;
            cm.uv = m_owner.get_user_verification();
            std::string challenge;
            const std::string token = me ? begin_ceremony(client_ip(*cc, rq), cm, challenge) : std::string();
            if (token.empty())
            {
                account_page(cc, rq, {}, "A passkey could not be begun; try again in a minute.", 503);
                m_http.resume(cc);
                return;
            }
            std::vector<credential_ref> exclude;
            for (const passkey& k : passkeys_of(*me))
                exclude.push_back({k.cred_id, k.transports});
            const std::string_view display = me->field("name").empty() ? me->username() : me->field("name");
            const std::string body =
                "<h1>Add a passkey</h1><p class=\"mut\">Named <b>" + html_escape(name) + "</b>. Your browser asks "
                "where to keep it: this device, your phone, or a security key.</p>" +
                passkey_form(creation_options(token, challenge, m_rp_id, m_rp_id, me->id, me->username(), display,
                                              m_owner.get_user_verification(), exclude),
                             {{"do", "finish"}}, "/account/passkey", "Create the passkey") +
                "<p class=\"mut\" style=\"margin-top:18px\"><a href=\"/account\">Back to your account</a></p>";
            respond(cc, 200, "text/html; charset=utf-8", page("Add a passkey", body));
            m_http.resume(cc);
        });
        return;
    }
    if (what == "finish")
    {
        const std::string token(param(p, "pk_ceremony"));
        std::string client, att;
        if (!base64url::decode(param(p, "pk_client"), client) || !base64url::decode(param(p, "pk_att"), att))
        {
            account_page(c, rq, {}, "The passkey's answer could not be read; add it again.", 400);
            return;
        }
        std::string transports;
        for (std::string_view rest = param(p, "pk_transports"); !rest.empty();)
        {
            const std::string_view t = take_item(rest, ',');
            // The transports WebAuthn names, as the browser said them, so a page cannot write another field's text.
            if (t == "usb" || t == "nfc" || t == "ble" || t == "internal" || t == "hybrid" || t == "smart-card")
                transports += (transports.empty() ? "" : ",") + std::string(t);
        }
        auto taken = [this, weak, rq, id, sid, client, att, transports, saved](bool found, ceremony cm) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            const bool was_waiting = cc->waiting;
            cc->waiting = false;
            passkey_made(cc, rq, id, sid, client, att, transports, found, std::move(cm));
            if (was_waiting && !cc->waiting)
                m_http.resume(cc);
        };
        if (take_ceremony(token, taken))
            c->waiting = true;
        return;
    }
    const std::string key(param(p, "key"));
    if (what == "rename" || what == "remove")
    {
        passkey k;
        const std::string was(who->field(key));
        if (!key.starts_with(passkey_prefix) || !parse_passkey(key, was, k))
        {
            account_page(c, rq, {}, "No such passkey.", 400);
            return;
        }
        if (what == "rename")
        {
            const std::string name(param(p, "name"));
            const std::vector<passkey> have = passkeys_of(*who);
            if (!valid_passkey_name(name) ||
                std::any_of(have.begin(), have.end(), [&](const passkey& o) { return o.name == name && o.field != key; }))
            {
                account_page(c, rq, {}, valid_passkey_name(name) ? "A passkey of that name is there already."
                                                                 : "Name the passkey: what it is on, such as Phone.",
                             400);
                return;
            }
            k.name = name;
            c->waiting = true;
            update_account(id, {{"?" + key, was}, {key, passkey_value(k)}}, saved("Renamed."));
            return;
        }
        // The last way in is never taken away: an account without a password keeps its last passkey, and one whose
        // second step is a passkey keeps one while that step is on.
        const size_t count = passkeys_of(*who).size();
        if (count == 1 && who->field("password").empty())
        {
            account_page(c, rq, {}, "This is your only way to sign in; add another passkey before you remove it.", 400);
            return;
        }
        if (count == 1 && who->field("passkey_second") == "1")
        {
            account_page(c, rq, {}, "Your second step is a passkey; stop asking for one before you remove the last.",
                         400);
            return;
        }
        c->waiting = true;
        update_account(id, {{"?" + key, was}, {"?passkey_second", std::string(who->field("passkey_second"))}, {key, ""}},
                       saved("Removed."));
        return;
    }
    if (what == "second-on" || what == "second-off")
    {
        const bool on = what == "second-on";
        if (on && (!has_passkeys(*who) || !who->field("totp").empty()))
        {
            account_page(c, rq, {}, who->field("totp").empty() ? "Add a passkey first."
                                                               : "Your second step is your authenticator app's code.", 400);
            return;
        }
        c->waiting = true;
        prove_again(c, rq, *who, p, [this, id, on, saved, refused](int status, std::string_view why) {
            if (status != 0)
            {
                refused(status, why);
                return;
            }
            // Only while it still has a passkey, so the step is never on with nothing to take it with.
            const account* me = m_accounts.by_id(id);
            const std::vector<passkey> have = me ? passkeys_of(*me) : std::vector<passkey>{};
            field_list f{{"passkey_second", on ? "1" : ""}};
            if (on && !have.empty())
                f.emplace(f.begin(), "?" + have.front().field, std::string(me->field(have.front().field)));
            update_account(id, f, saved(on ? "A passkey is asked for after your password." : "Only your password is asked for."));
        });
        return;
    }
    respond(c, 400, "text/plain", "no such change\n");
}

void idp_run::passkey_made(const std::shared_ptr<conn>& c, const request& rq, const std::string& id,
                           const std::string& sid, const std::string& client, const std::string& att,
                           const std::string& transports, bool found, ceremony cm)
{
    // The ceremony this session began for this account.
    if (!found || cm.kind != ceremony::enroll || cm.account != id || sid.empty() ||
        !socketley::crypto::secure_equal(cm.binder, sid))
    {
        account_page(c, rq, {}, "The passkey took too long to make; add it again.", 400);
        return;
    }
    const wa::expected e{cm.challenge, m_rp_id, m_origins, cm.uv};
    wa::registration r;
    std::string why;
    if (!wa::check_registration(e, client, att, r, why))
    {
        LOG_INFO(("idp " + std::string(m_owner.get_name()) + ": a passkey was refused: " + why).c_str());
        account_page(c, rq, {}, "The passkey was not made right: " + why + ".", 400);
        return;
    }
    // A credential id is one account's: an id registered anywhere already is refused (WebAuthn 7.1 step 26).
    const std::string field = passkey_field(r.cred_id);
    bool taken = false;
    m_accounts.each([&](const account& a) { taken = taken || !a.field(field).empty(); });
    if (taken)
    {
        account_page(c, rq, {}, "That passkey is registered already.", 400);
        return;
    }
    const account* me = m_accounts.by_id(id);
    const std::vector<passkey> have = me ? passkeys_of(*me) : std::vector<passkey>{};
    if (!me || have.size() >= max_passkeys ||
        std::any_of(have.begin(), have.end(), [&](const passkey& k) { return k.name == cm.name; }))
    {
        account_page(c, rq, {}, "Twenty passkeys are the most, or one of that name is there already.", 400);
        return;
    }
    passkey k;
    k.field = field;
    k.cred_id = r.cred_id;
    k.name = cm.name;
    k.key = std::move(r.key);
    k.sign_count = r.sign_count;
    k.be = r.flags & wa::flag_be;
    k.bs = r.flags & wa::flag_bs;
    k.uv = r.flags & wa::flag_uv;
    k.created = k.used = wall::now_sec();
    k.transports = transports;
    k.aaguid = hex_encode(r.aaguid);
    ++m_c.passkeys_made;
    LOG_INFO(("idp " + std::string(m_owner.get_name()) + ": \"" + std::string(me->username()) + "\" added the passkey \"" +
              k.name + "\" (" + (r.fmt.empty() ? std::string("none") : r.fmt) + ")").c_str());
    std::weak_ptr<conn> weak = c;
    c->waiting = true;
    update_account(id, {{"?" + field, ""}, {field, passkey_value(k)}},
                   [this, weak, rq, name = k.name](bool ok, const std::string& w) {
                       auto cc = weak.lock();
                       if (!cc || cc->dead)
                           return;
                       cc->waiting = false;
                       if (ok)
                           account_page(cc, rq, "The passkey " + name + " was added.", {}, 200);
                       else
                           account_page(cc, rq, {}, w, 400);
                       m_http.resume(cc);
                   });
}

// ─── The command ────────────────────────────────────────────────────────────

std::string idp_run::passkey_command(const account& who, const std::vector<std::string>& args, field_list& change)
{
    // passkey <user> list | remove <name> | remove-all
    const std::string how = args.size() > 2 ? args[2] : std::string();
    const std::vector<passkey> have = passkeys_of(who);
    if (how == "list" && args.size() == 3)
    {
        std::string out;
        for (const passkey& k : have)
            out += k.name + "\t" + (k.key.alg == wa::es256 ? "ES256" : k.key.alg == wa::eddsa ? "EdDSA" : "RS256") +
                   "\t" + (k.be ? (k.bs ? "synced" : "may sync") : "this device") + "\tcreated " + when(k.created) +
                   "\tlast used " + when(k.used) + "\n";
        return out;
    }
    if (how == "remove" && args.size() == 4)
    {
        const auto at = std::find_if(have.begin(), have.end(), [&](const passkey& k) { return k.name == args[3]; });
        if (at == have.end())
            return "error: " + std::string(who.username()) + " has no passkey named " + args[3];
        change.emplace_back(at->field, "");
        if (have.size() == 1)
            change.emplace_back("passkey_second", "");
        return have.size() == 1 && who.field("password").empty()
                   ? "ok; " + std::string(who.username()) + " has no password: give one with passwd"
                   : std::string("ok");
    }
    if (how == "remove-all" && args.size() == 3)
    {
        for (const passkey& k : have)
            change.emplace_back(k.field, "");
        // A field that is no passkey's any more, as an older or broken value, goes too.
        for (auto it = who.fields.lower_bound(passkey_prefix);
             it != who.fields.end() && it->first.starts_with(passkey_prefix); ++it)
            if (std::none_of(change.begin(), change.end(), [&](const auto& kv) { return kv.first == it->first; }))
                change.emplace_back(it->first, "");
        change.emplace_back("passkey_second", "");
        return have.empty() || !who.field("password").empty()
                   ? std::string("ok")
                   : "ok; " + std::string(who.username()) + " has no password: give one with passwd";
    }
    return "error: idp-user passkey <user> list | remove <name> | remove-all";
}

}   // namespace socketley::idp
