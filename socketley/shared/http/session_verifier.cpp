#include "session_verifier.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <fstream>
#include <sstream>

#include <sys/stat.h>

#include "../persist/paths.h"
#include "../util/logging.h"
#include "../json/json_doc.h"
#include "../persist/read_file.h"
#include "../util/wall_clock.h"
#include "cookie.h"
#include "url.h"

std::string idp_jwks_path(std::string_view runtime_name)
{
    return (socketley_paths::resolve().state_dir / "idp" / (std::string(runtime_name) + ".jwks")).string();
}

std::string idp_standing_path(std::string_view runtime_name)
{
    return (socketley_paths::resolve().state_dir / "idp" / (std::string(runtime_name) + ".standing")).string();
}

namespace socketley::idp
{

int64_t issued_ms(const claims& c)
{
    const auto read = [&](std::string_view k) {
        int64_t v = 0;
        if (const auto it = c.find(k); it != c.end())
            std::from_chars(it->second.data(), it->second.data() + it->second.size(), v);
        return v;
    };
    const int64_t ms = read("iat_ms");
    return ms ? ms : read("iat") * 1000;
}

void append_standing(std::string& out, std::string_view id, const standing& s)
{
    out.append(id).append(" ").append(std::to_string(s.revoked_before)).append(" ");
    const size_t flags = out.size();
    if (s.admin)
        out += 'a';
    if (s.disabled)
        out += 'd';
    if (s.reset)
        out += 'r';
    if (out.size() == flags)
        out += '-';
    for (const std::string& sid : s.ended)
        out.append(" ").append(sid);
    if (!s.groups.empty())
    {
        out.append(" groups=");
        for (size_t i = 0; i < s.groups.size(); ++i)
            out.append(i ? "," : "").append(s.groups[i]);
    }
    if (!s.username.empty())
        out.append(" user=").append(s.username);
    out += '\n';
}

bool parse_standing(std::string_view text, standing_table& out)
{
    if (!text.starts_with(standing_format))
        return false;
    text.remove_prefix(standing_format.size());
    standing_table read;
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        // A line cut short is a file being written, which a rename never shows, so the whole is refused.
        if (nl == std::string_view::npos)
            return false;
        const std::string_view line = text.substr(0, nl);
        text.remove_prefix(nl + 1);
        const size_t a = line.find(' ');
        const size_t b = a == std::string_view::npos ? a : line.find(' ', a + 1);
        if (b == std::string_view::npos || a == 0)
            return false;
        standing s;
        const auto [end, ec] = std::from_chars(line.data() + a + 1, line.data() + b, s.revoked_before);
        if (ec != std::errc{} || end != line.data() + b)
            return false;
        const size_t c = line.find(' ', b + 1);
        if (c != std::string_view::npos)
            for (std::string_view rest = line.substr(c + 1);;)
            {
                const size_t sp = rest.find(' ');
                const std::string_view sid = rest.substr(0, sp);
                if (sid.empty())
                    return false;
                if (sid.starts_with("groups="))
                {
                    for (std::string_view g = sid.substr(7); !g.empty();)
                    {
                        const size_t comma = g.find(',');
                        if (comma != 0)
                            s.groups.emplace_back(g.substr(0, comma));
                        g = comma == std::string_view::npos ? std::string_view{} : g.substr(comma + 1);
                    }
                }
                else if (sid.starts_with("user="))
                    s.username = std::string(sid.substr(5));
                else
                    s.ended.emplace_back(sid);
                if (sp == std::string_view::npos)
                    break;
                rest.remove_prefix(sp + 1);
            }
        for (const char f : line.substr(b + 1, c == std::string_view::npos ? c : c - b - 1))
        {
            if (f == 'a')
                s.admin = true;
            else if (f == 'd')
                s.disabled = true;
            else if (f == 'r')
                s.reset = true;
            else if (f != '-')
                return false;
        }
        read.insert_or_assign(std::string(line.substr(0, a)), std::move(s));
    }
    out = std::move(read);
    return true;
}



session_verifier::session_verifier() = default;
session_verifier::~session_verifier() = default;

void session_verifier::configure(std::string_view idp_runtime, std::string_view audiences)
{
    m_audiences.clear();
    m_refused.clear();
    for (std::string_view rest = audiences; !rest.empty();)
    {
        const size_t comma = rest.find(',');
        std::string_view one = rest.substr(0, comma);
        rest = comma == std::string_view::npos ? std::string_view() : rest.substr(comma + 1);
        while (!one.empty() && one.front() == ' ')
            one.remove_prefix(1);
        while (!one.empty() && one.back() == ' ')
            one.remove_suffix(1);
        if (!one.empty())
            m_audiences.emplace_back(one);
    }
    m_path = idp_runtime.empty() ? std::string() : idp_jwks_path(idp_runtime);
    m_standing_path = idp_runtime.empty() ? std::string() : idp_standing_path(idp_runtime);
    m_issuer.clear();
    m_keys.reset();
    m_stamp.reset();
    m_checked = 0;
    m_standing.clear();
    m_standing_stamp.reset();
    m_standing_read = false;
    m_seen.clear();
}

void session_verifier::reload()
{
    // The provider's file, looked at once a second, and read again only when it changed.
    const int64_t now = wall::now_sec();
    if (m_stamp && now == m_checked)
        return;
    m_checked = now;
    reload_standing();
    const socketley::file_stamp stamp = socketley::file_stamp::of(m_path);
    if (stamp == m_stamp)
        return;
    m_stamp = stamp;
    std::string text;
    const bool read = socketley::read_whole_file(m_path, text);
    socketley::json::jvalue doc;
    std::string issuer, err;
    if (read && socketley::json::json_reader(text).document(doc))
        for (const auto& [k, v] : doc.members)
            if (k == "issuer" && v.k == socketley::json::jvalue::kind::string)
                issuer = v.s;
    auto keys = std::make_unique<socketley::jwt::jwks_keys>();
    if (issuer.empty() || !socketley::jwt::parse_jwks(text, *keys, err))
    {
        // Kept as it was: a provider being restarted rewrites its file, and its sessions are no less valid meanwhile.
        if (!m_keys)
            LOG_WARN(("idp: " + m_path + " holds no provider's key yet; no session is taken until it does").c_str());
        return;
    }
    if (issuer != m_issuer)
        m_seen.clear();
    m_issuer = std::move(issuer);
    m_keys = std::move(keys);
}

void session_verifier::reload_standing()
{
    const socketley::file_stamp stamp = socketley::file_stamp::of(m_standing_path);
    if (stamp == m_standing_stamp)
        return;
    m_standing_stamp = stamp;
    std::string text;
    // Kept as it was when unreadable, as the key is, since the provider only ever renames a whole file over it.
    if (!socketley::read_whole_file(m_standing_path, text) || !parse_standing(text, m_standing))
    {
        if (!m_standing_read)
            LOG_WARN(("idp: " + m_standing_path + " holds no accounts' standing yet; no session is taken until it does")
                         .c_str());
        return;
    }
    m_standing_read = true;
}

const standing* session_verifier::standing_of(const std::string& sub)
{
    auto it = m_standing.find(sub);
    if (it == m_standing.end())
    {
        reload_standing();
        it = m_standing.find(sub);
    }
    return it == m_standing.end() ? nullptr : &it->second;
}

bool session_verifier::verified(std::string_view token, bool bearer, int64_t now, who& out, bool services)
{
    for (const auto& k : m_keys->keys)
    {
        claims c;
        std::string why;
        // An access token is never taken as a session, nor a session as one: each is verified for its typ.
        if (!m_seen.verify(k.key.get(), k.kid, bearer ? "at+jwt" : "session+jwt", m_issuer, token, now, c, why) ||
            (!bearer && c["aud"] != "session") || c["sub"].empty())
            continue;
        // An access token is for the client it was given to, and taken here only for one this runtime names.
        if (bearer && std::find(m_audiences.begin(), m_audiences.end(), c["aud"]) == m_audiences.end())
        {
            if (m_refused.size() < 64 && m_refused.insert(c["aud"]).second)
                LOG_WARN(("idp: an access token given to client \"" + c["aud"] +
                          "\" was refused; --idp-audience names the clients whose tokens this runtime takes").c_str());
            return false;
        }
        // A client signed in as itself has no account to ask; its token holds until it expires.
        if (c["sub"].starts_with(service_prefix))
        {
            if (!bearer || !services || c["sub"].substr(service_prefix.size()) != c["client_id"])
                return false;
            int64_t exp = 0;
            const std::string e = c["exp"];
            std::from_chars(e.data(), e.data() + e.size(), exp);
            out = who{c["sub"], {}, {}, false, issued_ms(c), {}, true, exp, {}};
            return true;
        }
        // The token's signature says who; whether that sign-in still holds, and the admin bit, the account says now.
        const standing* s = standing_of(c["sub"]);
        // A session's sid is ended by its sign-out, an access token's by the code it came of being used again.
        if (!s || !s->admits(issued_ms(c)) || s->ended_session(c["sid"]))
            return false;
        // An e-mail the provider does not vouch for is anyone's to claim, so it is not taken as the user's.
        int64_t exp = 0;
        const std::string e = c["exp"];
        std::from_chars(e.data(), e.data() + e.size(), exp);
        out = who{c["sub"], c["preferred_username"], c["email_verified"] == "true" ? c["email"] : std::string(), s->admin,
                  issued_ms(c), c["sid"], false, exp, s->groups};
        return true;
    }
    return false;
}

bool session_verifier::check(std::string_view cookies, who& out)
{
    if (!enabled())
        return false;
    reload();
    if (!m_keys)
        return false;
    const int64_t now = wall::now_sec();
    // On the provider's own host its __Host- cookie, which no other name can set, decides alone (idp_logic.h).
    const std::string_view name =
        http::cookie_value(cookies, host_cookie_name).empty() ? session_cookie_name : host_cookie_name;
    // A page on any name under the domain can add a session of its own beside the one the provider set, at a longer
    // path the browser sends first, but cannot take the provider's away: two that name different accounts are one
    // planted beside the other, and neither is taken.
    bool found = false, two = false;
    http::for_each_cookie(cookies, name, [&](std::string_view v) {
        who w;
        if (!verified(v, false, now, w))
            return false;
        if (found && w.sub != out.sub)
        {
            two = true;
            return true;
        }
        if (!found)
            out = std::move(w);
        found = true;
        return false;
    });
    if (two)
        out = who{};
    return found && !two;
}

bool session_verifier::check_bearer(std::string_view token, who& out, bool services)
{
    if (!enabled())
        return false;
    reload();
    return m_keys && !token.empty() && verified(token, true, wall::now_sec(), out, services);
}

bool session_verifier::holds(const std::string& sub, int64_t given_ms, bool& admin)
{
    return holds(sub, given_ms, {}, admin);
}

bool session_verifier::holds(const std::string& sub, int64_t given_ms, std::string_view sid, bool& admin)
{
    if (!enabled() || sub.empty())
        return false;
    reload();
    const standing* s = standing_of(sub);
    if (!s || !s->admits(given_ms) || s->ended_session(sid))
        return false;
    admin = s->admin;
    return true;
}

bool session_verifier::groups_of(std::string_view username, bool& admin, std::vector<std::string>& groups)
{
    if (!enabled() || username.empty())
        return false;
    reload();
    // An idp of a home or a firm holds accounts by the hundred, and this is asked when rules are worked out.
    for (const auto& [id, s] : m_standing)
        if (s.username == username && !s.disabled)
        {
            admin = s.admin;
            groups = s.groups;
            return true;
        }
    return false;
}

std::string session_verifier::issuer()
{
    if (!enabled())
        return {};
    reload();
    return m_issuer;
}

std::string session_verifier::login_url(std::string_view return_to)
{
    if (!enabled())
        return {};
    reload();
    if (m_issuer.empty())
        return {};
    return m_issuer + "/login?rd=" + socketley::http::url_encode(return_to, false);
}

std::string session_verifier::logout_url(std::string_view return_to)
{
    if (!enabled())
        return {};
    reload();
    if (m_issuer.empty())
        return {};
    return m_issuer + "/logout?post_logout_redirect_uri=" + socketley::http::url_encode(return_to, false);
}

}   // namespace socketley::idp
