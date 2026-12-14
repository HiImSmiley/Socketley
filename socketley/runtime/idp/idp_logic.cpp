#include "idp_logic.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <functional>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#include "../../shared/crypto/jws.h"
#include "../../shared/ipc/call_markers.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/http/url.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/text_list.h"
#include "../../shared/crypto/mac.h"

namespace socketley::idp
{

namespace
{

bool unreserved(char c)
{
    return socketley::http::url_keeps(static_cast<unsigned char>(c), false);
}

std::vector<std::string_view> words(std::string_view line)
{
    std::vector<std::string_view> out;
    size_t i = 0;
    while (i < line.size())
    {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t'))
            ++i;
        const size_t start = i;
        while (i < line.size() && line[i] != ' ' && line[i] != '\t')
            ++i;
        if (i > start)
            out.push_back(line.substr(start, i - start));
    }
    return out;
}

}   // namespace

namespace
{

// A loopback http address with its port taken out, empty for any other address.
std::string loopback_sans_port(std::string_view url)
{
    if (!url.starts_with("http://"))
        return {};
    std::string_view rest = url.substr(7);
    std::string_view host;
    for (const std::string_view h : {std::string_view("127.0.0.1"), std::string_view("localhost"), std::string_view("[::1]")})
        if (rest.starts_with(h))
            host = h;
    if (host.empty())
        return {};
    rest.remove_prefix(host.size());
    if (rest.starts_with(':'))
    {
        size_t i = 1;
        while (i < rest.size() && std::isdigit(static_cast<unsigned char>(rest[i])))
            ++i;
        if (i == 1)
            return {};
        rest.remove_prefix(i);
    }
    // Only a path may follow, or "localhost.evil.example" would read as this machine.
    if (!rest.empty() && rest.front() != '/')
        return {};
    return "http://" + std::string(host) + std::string(rest);
}

bool control_or_space(std::string_view s)
{
    return std::any_of(s.begin(), s.end(), [](char c) { return static_cast<unsigned char>(c) <= 0x20 || c == 0x7f; });
}

}   // namespace

bool client::allows(std::string_view redirect) const
{
    const std::string loop = loopback_sans_port(redirect);
    for (const auto& r : redirects)
        if (r == redirect || (!loop.empty() && loopback_sans_port(r) == loop))
            return true;
    return false;
}

bool metadata_client_id(std::string_view id)
{
    if (id.size() > 2048 || !id.starts_with("https://") || control_or_space(id) || url_host(id).empty() ||
        id.find_first_of("?#\\") != std::string_view::npos)
        return false;
    const size_t slash = id.find('/', 8);
    if (slash == std::string_view::npos || slash + 1 == id.size())
        return false;
    for (std::string_view path = id.substr(slash + 1); !path.empty();)
    {
        const std::string_view seg = take_item(path, '/');
        if (seg == "." || seg == "..")
            return false;
    }
    return true;
}

bool parse_client_metadata(std::string_view url, std::string_view doc, client& out, std::string& why)
{
    using socketley::json::jvalue;
    jvalue v;
    if (!socketley::json::json_reader(doc).document(v) || v.k != jvalue::kind::object)
    {
        why = "the metadata document is no JSON object";
        return false;
    }
    const auto strings = [](const jvalue& a, std::vector<std::string>& to) {
        if (a.k != jvalue::kind::array)
            return false;
        for (const auto& i : a.items)
        {
            if (i.k != jvalue::kind::string)
                return false;
            to.push_back(i.s);
        }
        return true;
    };
    client c;
    bool id_seen = false;
    std::vector<std::string> redirects;
    for (const auto& [k, m] : v.members)
    {
        std::vector<std::string> list;
        if (k == "client_id")
        {
            if (m.k != jvalue::kind::string || m.s != url)
            {
                why = "the metadata document names another client id than its own address";
                return false;
            }
            id_seen = true;
        }
        else if (k == "client_name")
        {
            if (m.k != jvalue::kind::string || m.s.empty() || m.s.size() > 200 ||
                std::any_of(m.s.begin(), m.s.end(), [](char ch) { return static_cast<unsigned char>(ch) < 0x20 || ch == 0x7f; }))
            {
                why = "client_name is no name of up to 200 bytes";
                return false;
            }
            c.name = m.s;
        }
        else if (k == "redirect_uris")
        {
            if (!strings(m, redirects) || redirects.empty() || redirects.size() > 16)
            {
                why = "redirect_uris is no list of one to sixteen addresses";
                return false;
            }
        }
        else if (k == "client_secret" || k == "client_secret_expires_at")
        {
            why = "a client known by its address has no secret";
            return false;
        }
        else if (k == "token_endpoint_auth_method")
        {
            if (m.k != jvalue::kind::string || m.s != "none")
            {
                why = "token_endpoint_auth_method is none here, a public client proving itself by PKCE";
                return false;
            }
        }
        else if (k == "token_endpoint_auth_methods_supported")
        {
            if (!strings(m, list) || std::find(list.begin(), list.end(), "none") == list.end())
            {
                why = "token_endpoint_auth_methods_supported does not hold none, a public client proving itself by PKCE";
                return false;
            }
        }
        else if (k == "grant_types" || k == "response_types")
        {
            const std::string_view want = k == "grant_types" ? "authorization_code" : "code";
            if (!strings(m, list) || std::find(list.begin(), list.end(), want) == list.end())
            {
                why = k + " does not hold " + std::string(want);
                return false;
            }
        }
    }
    if (!id_seen || c.name.empty() || redirects.empty())
    {
        why = "the metadata document lacks client_id, client_name or redirect_uris";
        return false;
    }
    for (const auto& r : redirects)
    {
        const bool local = !loopback_sans_port(r).empty();
        if (control_or_space(r) || r.find('#') != std::string::npos || (!local && (!r.starts_with("https://") || url_host(r).empty())))
        {
            why = "the redirect \"" + r + "\" is no https address (http only on this machine) without a fragment";
            return false;
        }
    }
    c.id.assign(url);
    c.redirects = std::move(redirects);
    c.metadata = true;
    out = std::move(c);
    return true;
}

int64_t metadata_keep_secs(std::string_view cache_control)
{
    std::string cc;
    for (const char ch : cache_control)
        cc += static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    if (cc.find("no-store") != std::string::npos || cc.find("no-cache") != std::string::npos)
        return 60;
    const size_t at = cc.find("max-age=");
    if (at == std::string::npos)
        return 300;
    int64_t secs = 0;
    const char* from = cc.data() + at + 8;
    if (std::from_chars(from, cc.data() + cc.size(), secs).ec != std::errc{})
        return 300;
    return std::clamp<int64_t>(secs, 60, 86400);
}

std::string canonical_resource(std::string_view url)
{
    if (url.size() > 2048 || control_or_space(url) || url.find_first_of("?#\\") != std::string_view::npos)
        return {};
    const size_t scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos)
        return {};
    const size_t path_at = std::min(url.find('/', scheme_end + 3), url.size());
    std::string out;
    for (size_t i = 0; i < path_at; ++i)
        out += static_cast<char>(std::tolower(static_cast<unsigned char>(url[i])));
    const std::string host = url_host(out);
    const bool local = local_host(host);
    if (host.empty() || !(out.starts_with("https://") || (out.starts_with("http://") && local)))
        return {};
    if (const std::string_view path = url.substr(path_at); path != "/")
        out.append(path);
    return out;
}

bool parse_clients(std::string_view text, std::vector<client>& out, std::string& why)
{
    out.clear();
    size_t line_no = 0;
    while (!text.empty())
    {
        ++line_no;
        std::string_view line = take_item(text, '\n');
        // A comment begins at a # that starts a word, so one inside an address is the address's.
        for (size_t h = line.find('#'); h != std::string_view::npos; h = line.find('#', h + 1))
            if (h == 0 || line[h - 1] == ' ' || line[h - 1] == '\t')
            {
                line = line.substr(0, h);
                break;
            }
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        const auto w = words(line);
        if (w.empty())
            continue;
        const std::string where = "line " + std::to_string(line_no) + ": ";
        if (w.size() < 3)
        {
            why = where + "a client is its id, its secret or -, and at least one redirect address, device, ssh or service";
            return false;
        }
        client c;
        c.id.assign(w[0]);
        for (const char ch : c.id)
            if (!unreserved(ch))
            {
                why = where + "the client id \"" + c.id + "\" may hold only letters, digits and -._~";
                return false;
            }
        if (w[1] != "-")
            c.secret.assign(w[1]);
        for (size_t i = 2; i < w.size(); ++i)
        {
            const std::string_view r = w[i];
            if (r == "device" || r == "ssh" || r == "service")
            {
                (r == "device" ? c.device : r == "ssh" ? c.ssh : c.service) = true;
                continue;
            }
            // An http address only on this machine, where nobody can stand between the browser and the client.
            const std::string host = url_host(r);
            const bool local = r.starts_with("http://") && local_host(host);
            if (host.empty() || (!r.starts_with("https://") && !local) || r.find('#') != std::string_view::npos)
            {
                why = where + "the redirect \"" + std::string(r) +
                      "\" is no https address (http only for localhost) without a fragment";
                return false;
            }
            c.redirects.emplace_back(r);
        }
        for (const auto& o : out)
            if (o.id == c.id)
            {
                why = where + "the client id \"" + c.id + "\" is named twice";
                return false;
            }
        out.push_back(std::move(c));
    }
    return true;
}

namespace
{

// Consonants alone, so no code spells a word, and none of the letters a person mixes up with a digit.
constexpr std::string_view user_code_letters = "BCDFGHJKLMNPQRSTVWXZ";

}   // namespace

std::string make_user_code()
{
    unsigned char raw[8];
    if (!socketley::random_bytes(raw, sizeof raw))
        return {};
    std::string out;
    for (size_t i = 0; i < sizeof raw; ++i)
    {
        if (i == 4)
            out += '-';
        // 256 is not a multiple of 20, and the bias of 16 in 256 is nothing a guess at a ten-minute code can use.
        out += user_code_letters[raw[i] % user_code_letters.size()];
    }
    return out;
}

std::string normal_user_code(std::string_view typed)
{
    std::string out;
    for (const char ch : typed)
    {
        if (ch == '-' || ch == ' ')
            continue;
        const char up = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
        if (user_code_letters.find(up) == std::string_view::npos || out.size() == 8)
            return {};
        out += up;
    }
    return out.size() == 8 ? out : std::string();
}

uint32_t user_code_shard(std::string_view normal, uint32_t shards)
{
    uint32_t h = 2166136261u;
    for (const char ch : normal)
        h = (h ^ static_cast<unsigned char>(ch)) * 16777619u;
    return shards ? h % shards : 0;
}

params parse_form(std::string_view in)
{
    // A pair whose escape spells nothing is left out rather than read as something else.
    params out;
    socketley::http::for_each_pair(in, [&out](std::string_view name, std::string_view value) {
        std::string k, v;
        if (socketley::http::percent_decode(name, k, true) && socketley::http::percent_decode(value, v, true))
            out.emplace_back(std::move(k), std::move(v));
    });
    return out;
}

std::string_view param(const params& p, std::string_view name)
{
    for (const auto& [k, v] : p)
        if (k == name)
            return v;
    return {};
}

std::string url_encode(std::string_view in)
{
    return socketley::http::url_encode(in, false);
}

std::string html_escape(std::string_view in)
{
    std::string out;
    out.reserve(in.size());
    for (const char c : in)
        switch (c)
        {
            case '&':  out += "&amp;"; break;
            case '<':  out += "&lt;"; break;
            case '>':  out += "&gt;"; break;
            case '"':  out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default:   out += c;
        }
    return out;
}

bool pkce_matches(std::string_view verifier, std::string_view challenge)
{
    if (verifier.size() < 43 || verifier.size() > 128 || challenge.empty())
        return false;
    for (const char c : verifier)
        if (!unreserved(c))
            return false;
    return base64url::encode(socketley::jws::sha256(verifier)) == challenge;
}

bool has_scope(std::string_view scope, std::string_view want)
{
    for (const auto w : words(scope))
        if (w == want)
            return true;
    return false;
}

std::string url_host(std::string_view url)
{
    size_t at = 0;
    if (url.starts_with("https://"))
        at = 8;
    else if (url.starts_with("http://"))
        at = 7;
    else
        return {};
    const std::string_view rest = url.substr(at);
    const size_t end = rest.find_first_of("/?#");
    std::string_view authority = rest.substr(0, end);
    // Credentials in an address are a way to make it read as another host.
    if (authority.find('@') != std::string_view::npos || authority.empty())
        return {};
    // A browser reads a backslash as a slash and drops tabs, so a host is held to the letters a name or address has.
    for (const char c : authority)
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '.' && c != '-' && c != '_' && c != ':' && c != '[' &&
            c != ']')
            return {};
    std::string_view host = authority;
    if (host.front() == '[')
    {
        const size_t close = host.find(']');
        if (close == std::string_view::npos)
            return {};
        // Only a port may follow the literal, or "[::1]evil.example" would read as [::1].
        if (close + 1 < host.size() && host[close + 1] != ':')
            return {};
        host = host.substr(0, close + 1);
    }
    else if (const size_t colon = host.rfind(':'); colon != std::string_view::npos)
        host = host.substr(0, colon);
    std::string out;
    for (const char c : host)
        out += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool return_allowed(std::string_view url, std::string_view issuer, std::string_view cookie_domain)
{
    // A browser drops tabs and line breaks from an address, so "/\t/evil.example" would leave as "//evil.example".
    for (const char c : url)
        if (static_cast<unsigned char>(c) <= 0x20 || c == 0x7f)
            return false;
    // A path on this provider itself.
    if (url.starts_with("/") && !url.starts_with("//") && url.find('\\') == std::string_view::npos)
        return true;
    if (!url.starts_with("https://") && !(issuer.starts_with("http://") && url.starts_with("http://")))
        return false;
    const std::string host = url_host(url);
    if (host.empty())
        return false;
    if (host == url_host(issuer))
        return true;
    if (cookie_domain.empty())
        return false;
    std::string domain;
    for (const char c : cookie_domain)
        domain += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (domain.starts_with("."))
        domain.erase(0, 1);
    return host == domain || (host.size() > domain.size() && host.ends_with(domain) &&
                              host[host.size() - domain.size() - 1] == '.');
}

std::string email_problem(std::string_view email)
{
    if (email.empty())
        return {};
    const size_t at = email.find('@');
    if (email.size() > 254 || at == std::string_view::npos || at == 0 || at > 64 || at + 1 == email.size())
        return "an e-mail address is a name, an @ and a domain, at most 254 characters";
    const std::string_view local = email.substr(0, at);
    for (const char c : local)
        if (!std::isalnum(static_cast<unsigned char>(c)) && std::string_view("!#$%&'*+-/=?^_`{|}~.").find(c) == std::string_view::npos)
            return "an e-mail address's name holds letters, digits and !#$%&'*+-/=?^_`{|}~. only";
    if (local.front() == '.' || local.back() == '.' || local.find("..") != std::string_view::npos)
        return "an e-mail address's name neither begins nor ends with a dot, nor has two together";
    for (std::string_view rest = email.substr(at + 1);;)
    {
        const size_t dot = rest.find('.');
        const std::string_view label = rest.substr(0, dot);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-' ||
            std::any_of(label.begin(), label.end(), [](char c) { return !std::isalnum(static_cast<unsigned char>(c)) && c != '-'; }))
            return "an e-mail address's domain is names of letters, digits and dashes between dots";
        if (dot == std::string_view::npos)
            return {};
        rest.remove_prefix(dot + 1);
    }
}

bool channel_request_allowed(std::string_view own_name, std::string_view from, std::string_view payload)
{
    if (payload.starts_with(cross_marker))
        return from == own_name;
    if (!payload.starts_with(command_marker) || from.empty() || from == own_name)
        return true;
    payload.remove_prefix(command_marker.size());
    const std::string_view action = payload.substr(0, payload.find('\n'));
    // A storage's network drives ask for their users too: a password over SFTP (ssh), a Kerberos sign-in's account
    // (kerberos) and its KDC proxy's request (krb), each answered of an account as verify is. And a host certificate
    // for the runtime's own SFTP key (ssh-host), which the provider gives only for names that runtime holds
    // (foreign_host_refusal).
    return action == "lookup" || action == "verify" || action == "ntlm" || action == "find-users" ||
           action == "find-groups" || action == "ssh" || action == "kerberos" || action == "krb" || action == "ssh-host";
}

namespace
{
bool same_name(std::string_view a, std::string_view b)
{
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
               return std::tolower(static_cast<unsigned char>(x)) == std::tolower(static_cast<unsigned char>(y));
           });
}
// `name` is `domain` or a name below it.
bool at_or_under(std::string_view name, std::string_view domain)
{
    if (domain.empty())
        return false;
    if (same_name(name, domain))
        return true;
    return name.size() > domain.size() + 1 && name[name.size() - domain.size() - 1] == '.' &&
           same_name(name.substr(name.size() - domain.size()), domain);
}
bool any_of_list(std::string_view list, const std::function<bool(std::string_view)>& pred)
{
    while (!list.empty())
        if (const std::string_view one = socketley::trim_blanks(socketley::take_item(list)); !one.empty() && pred(one))
            return true;
    return false;
}
}   // namespace

std::string foreign_host_refusal(std::string_view names, std::string_view asker_domains, std::string_view idp_domains,
                                 std::string_view cookie_domain)
{
    std::string_view rest = names;
    bool any = false;
    while (!rest.empty())
    {
        const std::string_view n = socketley::trim_blanks(socketley::take_item(rest));
        if (n.empty())
            continue;
        any = true;
        if (!any_of_list(asker_domains, [n](std::string_view d) { return same_name(n, d); }))
            return "error: a host certificate for another runtime names only its own --domain, and " + std::string(n) +
                   " is none of " + (asker_domains.empty() ? std::string("its (it has none)") : std::string(asker_domains));
        if (!any_of_list(idp_domains, [n](std::string_view d) { return at_or_under(n, d); }) &&
            !at_or_under(n, cookie_domain))
            return "error: " + std::string(n) + " is not under this provider's --domain" +
                   (cookie_domain.empty() ? std::string(" (a --cookie-domain lets the names below the parent domain have one)")
                                          : std::string(" nor its --cookie-domain ") + std::string(cookie_domain));
    }
    return any ? std::string() : std::string("error: a host certificate names at least one host");
}

bool form_origin_allowed(std::string_view origin, std::string_view issuer, std::string_view cookie_domain)
{
    // "null", what a browser sends for a page that hides its origin, is no page of these.
    return origin.empty() ||
           ((origin.starts_with("https://") || origin.starts_with("http://")) && return_allowed(origin, issuer, cookie_domain));
}

std::string sign_token(EVP_PKEY* key, std::string_view kid, std::string_view typ, std::string_view body)
{
    std::string header;
    header.reserve(kid.size() + typ.size() + 40);
    header.append("{\"alg\":\"ES256\",\"kid\":").append(socketley::json::quote(kid)).append(",\"typ\":").append(socketley::json::quote(typ));
    header += '}';
    std::string payload;
    payload.reserve(body.size() + 2);
    payload.append("{").append(body).append("}");
    return socketley::jws::compact(key, header, payload);
}

namespace
{


// The MAC this thread made last and its key, kept since making one looks HMAC and SHA-256 up by name every time.
struct mac_context
{
    std::string key;
    EVP_MAC_CTX* ctx{nullptr};
    ~mac_context()
    {
        EVP_MAC_CTX_free(ctx);
        OPENSSL_cleanse(key.data(), key.size());
    }
};
thread_local mac_context t_mac;

std::string hs256(std::string_view secret, std::string_view input)
{
    if (!t_mac.ctx)
    {
        EVP_MAC* mac = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
        t_mac.ctx = mac ? EVP_MAC_CTX_new(mac) : nullptr;
        EVP_MAC_free(mac);
        if (!t_mac.ctx)
            return {};
    }
    bool ready = false;
    if (t_mac.key == secret && !t_mac.key.empty())
        ready = EVP_MAC_init(t_mac.ctx, nullptr, 0, nullptr) == 1;
    else
    {
        char digest[] = "SHA256";
        const OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
                                     OSSL_PARAM_construct_end()};
        OPENSSL_cleanse(t_mac.key.data(), t_mac.key.size());
        t_mac.key.clear();
        ready = EVP_MAC_init(t_mac.ctx, reinterpret_cast<const unsigned char*>(secret.data()), secret.size(), params) == 1;
        if (ready)
            t_mac.key.assign(secret);
    }
    unsigned char md[32];
    size_t n = 0;
    if (!ready || EVP_MAC_update(t_mac.ctx, reinterpret_cast<const unsigned char*>(input.data()), input.size()) != 1 ||
        EVP_MAC_final(t_mac.ctx, md, &n, sizeof md) != 1 || n != sizeof md)
    {
        t_mac.key.clear();
        return {};
    }
    return std::string(reinterpret_cast<const char*>(md), n);
}

}   // namespace


std::string token_secret(EVP_PKEY* key)
{
    BIGNUM* priv = nullptr;
    if (EVP_PKEY_get_bn_param(key, "priv", &priv) != 1)
        return {};
    std::string scalar(32, '\0');
    const bool ok = BN_bn2binpad(priv, reinterpret_cast<unsigned char*>(scalar.data()), 32) == 32;
    BN_clear_free(priv);
    const std::string secret = ok ? hs256(scalar, "socketley idp: tokens only this provider reads") : std::string();
    OPENSSL_cleanse(scalar.data(), scalar.size());
    return secret;
}

std::string sign_secret_token(std::string_view secret, std::string_view typ, std::string_view body)
{
    const std::string header = "{\"alg\":\"HS256\",\"kid\":\"self\",\"typ\":" + socketley::json::quote(typ) + "}";
    std::string payload;
    payload.reserve(body.size() + 2);
    payload.append("{").append(body).append("}");
    std::string out = base64url::encode(header);
    out += '.';
    out += base64url::encode(payload);
    const std::string mac = hs256(secret, out);
    out += '.';
    out += base64url::encode(mac);
    return out;
}

bool verify_secret_token(std::string_view secret, std::string_view typ, std::string_view issuer, std::string_view token,
                         int64_t now, claims& out, std::string& why)
{
    return socketley::jwt::read_token("HS256", "self", typ, issuer, token, now,
                      [secret](std::string_view input, std::string_view sig) {
                          const std::string want = hs256(secret, input);
                          return !want.empty() && crypto::secure_equal(sig, want);
                      },
                      out, why);
}

attempt_limits::entry& attempt_limits::fresh(const std::string& key, int64_t now)
{
    entry& e = m_keys[key];
    std::erase_if(e.at, [now](int64_t t) { return now - t > window_s; });
    std::erase_if(e.elsewhere, [now](int64_t t) { return now - t > elsewhere_s; });
    return e;
}

int64_t attempt_limits::others(const std::string& key) const
{
    return m_shared ? shard_tally::others(*m_shared, m_shard, m_shards, shard_tally::slot_of(key)) : 0;
}

void attempt_limits::share(shard_tally::region* r, uint32_t shard, uint32_t shards)
{
    m_shared = r;
    m_shard = shard;
    m_shards = shards;
}

bool attempt_limits::barred(const std::string& key, int64_t now, int limit)
{
    const int64_t elsewhere = others(key);
    if (!m_keys.contains(key))
        return elsewhere >= limit;
    const entry& e = fresh(key, now);
    return static_cast<int64_t>(e.at.size() + e.elsewhere.size()) + e.in_flight + elsewhere >= limit;
}

int64_t attempt_limits::wait(const std::string& key, int64_t now, int free)
{
    const int64_t elsewhere = others(key);
    const entry* e = m_keys.contains(key) ? &fresh(key, now) : nullptr;
    const int64_t n = (e ? static_cast<int64_t>(e->at.size() + e->elsewhere.size()) + e->in_flight : 0) + elsewhere;
    if (n < free)
        return 0;
    const int64_t delay = std::min<int64_t>(300, int64_t{30} << std::min<int64_t>(n - free, 4));
    // One still being checked, here or at another shard, is waited for as a failure would be, so a burst sent together
    // gets one try.
    if (!e || e->in_flight > 0 || !e->elsewhere.empty() || elsewhere > 0 || e->at.empty())
        return delay;
    const int64_t last = *std::max_element(e->at.begin(), e->at.end());
    return std::max<int64_t>(0, last + delay - now);
}

bool attempt_limits::held_here(const std::string& key, int64_t now, int free)
{
    if (!m_keys.contains(key))
        return false;
    const entry& e = fresh(key, now);
    return e.in_flight > 0 && static_cast<int64_t>(e.at.size() + e.elsewhere.size()) + others(key) < free;
}

void attempt_limits::begin(const std::string& key)
{
    ++m_keys[key].in_flight;
    if (m_shared)
        shard_tally::add(*m_shared, m_shard, shard_tally::slot_of(key));
}

void attempt_limits::end(const std::string& key)
{
    const auto it = m_keys.find(key);
    if (it == m_keys.end() || it->second.in_flight == 0)
        return;
    --it->second.in_flight;
    if (m_shared)
        shard_tally::sub(*m_shared, m_shard, shard_tally::slot_of(key));
}

void attempt_limits::ended_elsewhere(const std::string& key)
{
    if (const auto it = m_keys.find(key); it != m_keys.end() && !it->second.elsewhere.empty())
        it->second.elsewhere.erase(it->second.elsewhere.begin());
}

void attempt_limits::failed(const std::string& key, int64_t at)
{
    m_keys[key].at.push_back(at);
}

void attempt_limits::age(int64_t now)
{
    // A loop rather than erase_if, whose predicate GCC 12's library hands each entry as const.
    for (auto it = m_keys.begin(); it != m_keys.end();)
    {
        std::erase_if(it->second.at, [now](int64_t t) { return now - t > window_s; });
        std::erase_if(it->second.elsewhere, [now](int64_t t) { return now - t > elsewhere_s; });
        it = it->second.at.empty() && it->second.in_flight == 0 && it->second.elsewhere.empty() ? m_keys.erase(it)
                                                                                                 : std::next(it);
    }
}


}   // namespace socketley::idp
