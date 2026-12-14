#include "idp_upstream.h"

#include <algorithm>
#include <array>
#include <charconv>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "../../shared/crypto/jws.h"
#include "../../shared/crypto/oidc_token.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/util/ascii.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/text_list.h"

namespace socketley::idp
{

using socketley::json::json_policy;
using socketley::json::json_reader;
using socketley::json::jvalue;

namespace
{

constexpr upstream_spec google_spec{upstream_kind::oidc, "Google", "https://accounts.google.com", "openid email profile",
                                    true, false};
constexpr upstream_spec outlook_spec{upstream_kind::oidc, "Microsoft", "https://login.microsoftonline.com",
                                     "openid email profile", true, false};
constexpr upstream_spec apple_spec{upstream_kind::oidc, "Apple", "https://appleid.apple.com", "openid email name", false,
                                   true};
constexpr upstream_spec github_spec{upstream_kind::github, "GitHub", "https://github.com", "read:user user:email", true,
                                    false};
constexpr upstream_spec discord_spec{upstream_kind::discord, "Discord", "https://discord.com/api", "identify email",
                                     false, false};
constexpr upstream_spec steam_spec{upstream_kind::steam, "Steam", "https://steamcommunity.com", "", false, false};
constexpr upstream_spec email_spec{upstream_kind::email, "E-mail", "", "", false, false};
constexpr upstream_spec oidc_spec{upstream_kind::oidc, "", "", "openid email profile", true, false};

constexpr std::string_view oidc_prefix = "oidc:";

bool lower_word(std::string_view s, size_t most)
{
    return !s.empty() && s.size() <= most && std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
    });
}

// An address the issuer's document may name: https, or the scheme and host the issuer itself was asked at.
bool endpoint_ok(std::string_view url, std::string_view issuer)
{
    if (url.empty() || url.size() > 2048 || url.find_first_of(" \t\r\n#") != std::string_view::npos)
        return false;
    if (url.starts_with("https://"))
        return !url_host(url).empty();
    return url.starts_with("http://") && !url_host(url).empty() && issuer.starts_with("http://") &&
           url_host(url) == url_host(issuer);
}

// A boolean claim as providers spell it: true, or the string "true" (Apple's).
bool truthy(const jvalue* v)
{
    return v && ((v->k == jvalue::kind::boolean && v->b) || (v->k == jvalue::kind::string && v->s == "true"));
}

// An address's scheme, host and port as written, up to the path; empty when it has no "://".
std::string_view origin_written(std::string_view url)
{
    const size_t s = url.find("://");
    if (s == std::string_view::npos)
        return {};
    return url.substr(0, url.find_first_of("/?#", s + 3));
}

std::string text_of(const jvalue& o, std::string_view name, size_t most = 256)
{
    const std::string_view v = socketley::json::string_of(o, name);
    if (v.size() > most || std::any_of(v.begin(), v.end(), [](char c) { return static_cast<unsigned char>(c) < 0x20; }))
        return {};
    return std::string(v);
}

// A number or a string of digits, as GitHub's and Discord's ids come.
std::string id_of(const jvalue& o, std::string_view name)
{
    const jvalue* v = member(o, name);
    if (!v || (v->k != jvalue::kind::number && v->k != jvalue::kind::string) || v->s.empty() || v->s.size() > 32 ||
        !std::all_of(v->s.begin(), v->s.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return {};
    return v->s;
}

}   // namespace

const upstream_spec* spec_of(std::string_view name)
{
    if (name == "google")
        return &google_spec;
    if (name == "outlook")
        return &outlook_spec;
    if (name == "apple")
        return &apple_spec;
    if (name == "github")
        return &github_spec;
    if (name == "discord")
        return &discord_spec;
    if (name == "steam")
        return &steam_spec;
    if (name == "email")
        return &email_spec;
    if (name.starts_with(oidc_prefix) && lower_word(name.substr(oidc_prefix.size()), 32))
        return &oidc_spec;
    return nullptr;
}

bool valid_provider_name(std::string_view name)
{
    return spec_of(name) != nullptr;
}

std::string provider_label(std::string_view name)
{
    const upstream_spec* s = spec_of(name);
    if (!s)
        return std::string(name);
    if (!s->label.empty())
        return std::string(s->label);
    std::string n(name.substr(oidc_prefix.size()));
    if (!n.empty() && n[0] >= 'a' && n[0] <= 'z')
        n[0] = static_cast<char>(n[0] - 'a' + 'A');
    return n;
}

std::string callback_url(std::string_view issuer, std::string_view name)
{
    return std::string(issuer) + "/callback/" + std::string(name);
}

std::string upstream_issuer(const upstream& u)
{
    std::string i = u.issuer;
    if (i.empty())
    {
        const upstream_spec* s = spec_of(u.name);
        if (!s)
            return {};
        i = s->base;
        // Microsoft's issuer is its tenant's, common being any.
        if (u.name == "outlook")
            i += "/" + (u.tenant.empty() ? std::string("common") : u.tenant) + "/v2.0";
    }
    while (!i.empty() && i.back() == '/')
        i.pop_back();
    return i;
}

std::string upstream_problem(const upstream& u)
{
    const upstream_spec* s = spec_of(u.name);
    if (!s)
        return u.name + " is no provider: google, outlook, apple, github, discord, steam, email or oidc:<name>";
    // Plain http only to this machine, as a test's mock is; a secret and a code go nowhere else unencrypted.
    const auto loopback = [](std::string_view url) {
        for (const std::string_view h : {"http://127.0.0.1", "http://localhost", "http://[::1]"})
            if (url.starts_with(h) && (url.size() == h.size() || url[h.size()] == ':' || url[h.size()] == '/'))
                return true;
        return false;
    };
    if (!u.issuer.empty() && !u.issuer.starts_with("https://") && !loopback(u.issuer))
        return "the issuer is no https address";
    switch (s->kind)
    {
        case upstream_kind::email:
            return u.mail.empty() ? "the mail runtime that sends the codes is not given (--mail)" : std::string();
        case upstream_kind::steam:
            return {};
        case upstream_kind::oidc:
            if (u.name.starts_with(oidc_prefix) && u.issuer.empty())
                return "the issuer is not given (--issuer)";
            if (u.client_id.empty())
                return "the client id is not given (--client-id)";
            if (u.name == "apple")
            {
                if (u.team_id.empty())
                    return "the team id is not given (--team-id)";
                if (u.key_id.empty())
                    return "the key id is not given (--key-id)";
                if (u.key.empty())
                    return "the .p8 key is not given (--key-file)";
                return {};
            }
            return u.secret.empty() ? "the client secret is not given (--secret-file)" : std::string();
        case upstream_kind::github:
        case upstream_kind::discord:
            if (u.client_id.empty())
                return "the client id is not given (--client-id)";
            return u.secret.empty() ? "the client secret is not given (--secret-file)" : std::string();
    }
    return {};
}

bool provider_word(std::string_view v)
{
    return v.size() <= 2048 && std::none_of(v.begin(), v.end(), [](char c) {
        return static_cast<unsigned char>(c) <= 0x20 || c == 0x7f;
    });
}

bool parse_providers(std::string_view text, std::vector<upstream>& out, std::string& why)
{
    out.clear();
    size_t line_no = 0;
    upstream* cur = nullptr;
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        ++line_no;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
            line.remove_suffix(1);
        while (!line.empty() && (line.front() == ' ' || line.front() == '\t'))
            line.remove_prefix(1);
        if (line.empty() || line.front() == '#')
            continue;
        const size_t sp = line.find(' ');
        const std::string_view key = line.substr(0, sp);
        std::string_view value = sp == std::string_view::npos ? std::string_view{} : line.substr(sp + 1);
        while (!value.empty() && value.front() == ' ')
            value.remove_prefix(1);
        const auto bad = [&](std::string_view what) {
            why = "line " + std::to_string(line_no) + ": " + std::string(what);
            return false;
        };
        if (key == providers_header.substr(0, providers_header.find(' ')))
        {
            if (value != providers_header.substr(providers_header.find(' ') + 1))
                return bad("a providers file of another version");
            continue;
        }
        if (key == "provider")
        {
            if (!valid_provider_name(value))
                return bad("'" + std::string(value) + "' is no provider");
            if (std::any_of(out.begin(), out.end(), [&](const upstream& u) { return u.name == value; }))
                return bad(std::string(value) + " is named twice");
            if (out.size() >= 64)
                return bad("more than 64 providers");
            out.emplace_back();
            cur = &out.back();
            cur->name.assign(value);
            continue;
        }
        if (!cur)
            return bad("a field before the first `provider` line");
        if (key == "no-signup" && value.empty())
        {
            cur->signup = false;
            continue;
        }
        if (value.empty() || !provider_word(value))
            return bad(std::string(key) + " takes one word");
        std::string* field = key == "client-id" ? &cur->client_id
                           : key == "issuer"    ? &cur->issuer
                           : key == "tenant"    ? &cur->tenant
                           : key == "team-id"   ? &cur->team_id
                           : key == "key-id"    ? &cur->key_id
                           : key == "mail"      ? &cur->mail
                           : key == "from"      ? &cur->from
                                                : nullptr;
        if (field)
        {
            field->assign(value);
            continue;
        }
        if (key == "secret" || key == "key")
        {
            std::string& f = key == "secret" ? cur->secret : cur->key;
            if (!socketley::base64::decode(value, f) || f.empty())
                return bad(std::string(key) + " is no base64");
            continue;
        }
        return bad("'" + std::string(key) + "' is no field of a provider");
    }
    return true;
}

std::string providers_text(const std::vector<upstream>& list, bool header)
{
    std::string out;
    if (header)
        out.append(providers_header).append("\n");
    const auto put = [&out](std::string_view k, std::string_view v) {
        if (!v.empty())
            out.append(k).append(" ").append(v).append("\n");
    };
    for (const upstream& u : list)
    {
        out += "provider " + u.name + "\n";
        put("client-id", u.client_id);
        put("secret", u.secret.empty() ? std::string() : socketley::base64::encode(u.secret));
        put("issuer", u.issuer);
        put("tenant", u.tenant);
        put("team-id", u.team_id);
        put("key-id", u.key_id);
        put("key", u.key.empty() ? std::string() : socketley::base64::encode(u.key));
        put("mail", u.mail);
        put("from", u.from);
        if (!u.signup)
            out += "no-signup\n";
    }
    return out;
}

bool parse_discovery(std::string_view json, std::string_view asked_issuer, upstream_discovery& out, std::string& why)
{
    out = upstream_discovery{};
    jvalue doc;
    if (json.size() > 256 * 1024 || !json_reader(json).document(doc))
    {
        why = "the discovery document is no JSON object";
        return false;
    }
    out.issuer = text_of(doc, "issuer", 2048);
    // Microsoft's common endpoint names its issuer by a template the token's tenant fills; the host stays its own.
    out.tenant_issuer = out.issuer.find("{tenantid}") != std::string::npos;
    // The template's origin is the one asked, as written: another port, or a host spelt otherwise, is another issuer.
    if (out.issuer != asked_issuer &&
        !(out.tenant_issuer && out.issuer.starts_with("https://") && !origin_written(asked_issuer).empty() &&
          origin_written(out.issuer) == origin_written(asked_issuer)))
    {
        why = "the discovery document's issuer \"" + out.issuer + "\" is not " + std::string(asked_issuer);
        return false;
    }
    out.authorization_endpoint = text_of(doc, "authorization_endpoint", 2048);
    out.token_endpoint = text_of(doc, "token_endpoint", 2048);
    out.userinfo_endpoint = text_of(doc, "userinfo_endpoint", 2048);
    out.jwks_uri = text_of(doc, "jwks_uri", 2048);
    for (const auto& [name, v] : {std::pair<std::string_view, const std::string*>{"authorization_endpoint", &out.authorization_endpoint},
                                  {"token_endpoint", &out.token_endpoint}, {"jwks_uri", &out.jwks_uri}})
        if (!endpoint_ok(*v, asked_issuer))
        {
            why = "the discovery document's " + std::string(name) + " is no https address";
            return false;
        }
    if (!out.userinfo_endpoint.empty() && !endpoint_ok(out.userinfo_endpoint, asked_issuer))
        out.userinfo_endpoint.clear();
    return true;
}

bool vouches_for_email(std::string_view provider)
{
    return provider != "outlook" && provider != "steam";
}

void identity_from_claims(const jvalue& body, upstream_identity& out)
{
    out.email = text_of(body, "email");
    if (!email_problem(out.email).empty())
        out.email.clear();
    out.email_verified = !out.email.empty() && truthy(member(body, "email_verified"));
    out.name = text_of(body, "name");
    if (out.name.empty())
    {
        const std::string given = text_of(body, "given_name"), family = text_of(body, "family_name");
        out.name = given + (given.empty() || family.empty() ? "" : " ") + family;
    }
    out.username = text_of(body, "preferred_username");
    if (const jvalue* at = member(body, "auth_time"))
        if (int64_t t = 0; socketley::oidc::numeric_date(*at, t))
            out.auth_time = t;
}

bool token_answer(std::string_view json, std::string& access, std::string& id_token, std::string& why)
{
    jvalue doc;
    if (json.size() > 64 * 1024 || !json_reader(json).document(doc))
    {
        why = "the token endpoint's answer is no JSON object";
        return false;
    }
    if (const std::string e = text_of(doc, "error"); !e.empty())
    {
        why = "the token endpoint refused the code: " + e;
        return false;
    }
    access = text_of(doc, "access_token", 8192);
    id_token = text_of(doc, "id_token", socketley::oidc::max_token_bytes);
    if (access.empty() && id_token.empty())
    {
        why = "the token endpoint gave no token";
        return false;
    }
    return true;
}

bool github_user(std::string_view json, upstream_identity& out, std::string& why)
{
    jvalue doc;
    if (json.size() > 64 * 1024 || !json_reader(json).document(doc))
    {
        why = "GitHub's /user is no JSON object";
        return false;
    }
    out.sub = id_of(doc, "id");
    if (out.sub.empty())
    {
        why = "GitHub's /user has no id";
        return false;
    }
    out.username = text_of(doc, "login");
    out.name = text_of(doc, "name");
    return true;
}

void github_emails(std::string_view json, upstream_identity& out)
{
    out.email.clear();
    out.email_verified = false;
    jvalue doc;
    json_policy any;
    any.object_root = false;
    if (json.size() > 256 * 1024 || !json_reader(json, any).document(doc) || doc.k != jvalue::kind::array)
        return;
    // The primary address where GitHub verified it, else the first it verified; one it did not counts for nothing.
    for (const bool primary_only : {true, false})
        for (const jvalue& e : doc.items)
        {
            if (e.k != jvalue::kind::object || !truthy(member(e, "verified")) ||
                (primary_only && !truthy(member(e, "primary"))))
                continue;
            const std::string addr = text_of(e, "email");
            if (addr.empty() || !email_problem(addr).empty())
                continue;
            out.email = addr;
            out.email_verified = true;
            return;
        }
}

bool discord_user(std::string_view json, upstream_identity& out, std::string& why)
{
    jvalue doc;
    if (json.size() > 64 * 1024 || !json_reader(json).document(doc))
    {
        why = "Discord's /users/@me is no JSON object";
        return false;
    }
    out.sub = id_of(doc, "id");
    if (out.sub.empty())
    {
        why = "Discord's /users/@me has no id";
        return false;
    }
    out.username = text_of(doc, "username");
    out.name = text_of(doc, "global_name");
    out.email = text_of(doc, "email");
    if (!email_problem(out.email).empty())
        out.email.clear();
    out.email_verified = !out.email.empty() && truthy(member(doc, "verified"));
    return true;
}

std::string apple_user_name(std::string_view json)
{
    jvalue doc;
    if (json.empty() || json.size() > 4096 || !json_reader(json).document(doc))
        return {};
    const jvalue* n = member(doc, "name");
    if (!n || n->k != jvalue::kind::object)
        return {};
    const std::string first = text_of(*n, "firstName", 128), last = text_of(*n, "lastName", 128);
    return first + (first.empty() || last.empty() ? "" : " ") + last;
}

// ─── Steam ──────────────────────────────────────────────────────────────────

namespace
{

constexpr std::string_view openid_ns = "http://specs.openid.net/auth/2.0";
constexpr std::string_view identifier_select = "http://specs.openid.net/auth/2.0/identifier_select";

}   // namespace

std::string openid_login_url(std::string_view endpoint, std::string_view return_to, std::string_view realm)
{
    return std::string(endpoint) + (endpoint.find('?') == std::string_view::npos ? "?" : "&") +
           "openid.ns=" + url_encode(openid_ns) + "&openid.mode=checkid_setup&openid.return_to=" + url_encode(return_to) +
           "&openid.realm=" + url_encode(realm) + "&openid.identity=" + url_encode(identifier_select) +
           "&openid.claimed_id=" + url_encode(identifier_select);
}

bool openid_response(const params& p, std::string_view return_to, std::string_view endpoint, std::string_view id_prefix,
                     std::string& steam_id, std::string& why)
{
    steam_id.clear();
    if (param(p, "openid.ns") != openid_ns || param(p, "openid.mode") != "id_res")
    {
        why = param(p, "openid.mode") == "cancel" ? "the sign-in was cancelled" : "the answer is no OpenID 2.0 assertion";
        return false;
    }
    if (param(p, "openid.op_endpoint") != endpoint)
    {
        why = "the assertion is of another provider";
        return false;
    }
    if (param(p, "openid.return_to") != return_to)
    {
        why = "the assertion was made for another address";
        return false;
    }
    const std::string_view claimed = param(p, "openid.claimed_id");
    if (claimed != param(p, "openid.identity") || !claimed.starts_with(id_prefix))
    {
        why = "the assertion names no Steam account";
        return false;
    }
    const std::string_view id = claimed.substr(id_prefix.size());
    if (id.size() != 17 || !std::all_of(id.begin(), id.end(), [](char c) { return c >= '0' && c <= '9'; }))
    {
        why = "the assertion names no SteamID64";
        return false;
    }
    // Every field the provider vouches for must be among those it signed.
    const std::string_view signed_list = param(p, "openid.signed");
    if (param(p, "openid.sig").empty() || param(p, "openid.assoc_handle").empty() || param(p, "openid.response_nonce").empty())
    {
        why = "the assertion is not signed";
        return false;
    }
    for (std::string_view need : {"op_endpoint", "claimed_id", "identity", "return_to", "response_nonce", "assoc_handle"})
    {
        bool found = false;
        for (std::string_view rest = signed_list; !rest.empty() && !found;)
            found = socketley::take_item(rest, ',') == need;
        if (!found)
        {
            why = "the assertion does not sign its " + std::string(need);
            return false;
        }
    }
    steam_id.assign(id);
    return true;
}

std::string openid_check_body(const params& p)
{
    std::string out = "openid.mode=check_authentication";
    for (const auto& [k, v] : p)
        if (k.starts_with("openid.") && k != "openid.mode")
            out += "&" + url_encode(k) + "=" + url_encode(v);
    return out;
}

bool openid_valid(std::string_view body)
{
    // Key-value form: a key:value a line; is_valid:true is the provider's yes.
    while (!body.empty())
    {
        const size_t nl = body.find('\n');
        std::string_view line = body.substr(0, nl);
        body = nl == std::string_view::npos ? std::string_view{} : body.substr(nl + 1);
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        if (line == "is_valid:true")
            return true;
    }
    return false;
}

// ─── Apple ──────────────────────────────────────────────────────────────────

std::string apple_client_secret(const upstream& u, std::string_view audience, int64_t now, std::string& why)
{
    BIO* bio = BIO_new_mem_buf(u.key.data(), static_cast<int>(u.key.size()));
    EVP_PKEY* key = bio ? PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr) : nullptr;
    BIO_free(bio);
    if (!key || EVP_PKEY_get_base_id(key) != EVP_PKEY_EC || EVP_PKEY_get_bits(key) != 256)
    {
        EVP_PKEY_free(key);
        why = "the .p8 key is no P-256 private key in PEM";
        return {};
    }
    const std::string header = "{\"alg\":\"ES256\",\"kid\":" + socketley::json::quote(u.key_id) + "}";
    const std::string payload = "{\"iss\":" + socketley::json::quote(u.team_id) + ",\"iat\":" + std::to_string(now) +
                                ",\"exp\":" + std::to_string(now + 86400) + ",\"aud\":" + socketley::json::quote(audience) +
                                ",\"sub\":" + socketley::json::quote(u.client_id) + "}";
    std::string out = socketley::jws::compact(key, header, payload);
    EVP_PKEY_free(key);
    if (out.empty())
        why = "the .p8 key did not sign";
    return out;
}

// ─── Usernames ──────────────────────────────────────────────────────────────

bool reserved_username(std::string_view name)
{
    static constexpr std::array<std::string_view, 24> reserved{
        "root", "admin", "administrator", "admins", "postmaster", "hostmaster", "webmaster", "abuse", "security",
        "noc", "no-reply", "noreply", "mailer-daemon", "support", "info", "system", "daemon", "nobody", "operator",
        "socketley", "www", "ftp", "mail", "dmarc"};
    return std::find(reserved.begin(), reserved.end(), name) != reserved.end();
}

std::string username_base(const upstream_identity& id)
{
    const auto clean = [](std::string_view s) {
        std::string out;
        for (const char c : s)
        {
            const char l = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
            if ((l >= 'a' && l <= 'z') || (l >= '0' && l <= '9') || l == '.' || l == '_' || l == '-')
                out += l;
            else if (l == ' ' && !out.empty() && out.back() != '.')
                out += '.';
            if (out.size() >= 32)
                break;
        }
        while (!out.empty() && (out.back() == '.' || out.back() == '-' || out.back() == '_'))
            out.pop_back();
        while (!out.empty() && (out.front() == '.' || out.front() == '-' || out.front() == '_'))
            out.erase(out.begin());
        return out;
    };
    std::string base = clean(id.username);
    if (base.empty() && !id.email.empty())
        base = clean(std::string_view(id.email).substr(0, id.email.find('@')));
    if (base.empty())
        base = clean(id.name);
    if (base.empty() || reserved_username(base))
        return {};
    return base;
}

}   // namespace socketley::idp
