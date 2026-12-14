// /admin: the accounts of this provider managed in a browser by a member of the admins group. The page reads the
// accounts and the clients whole (GET /admin/api/state) and changes an account only as `socketley <idp> user` does:
// each change is one of those commands, run by shard 0 through the one door every change takes (command()), so what
// it checks and refuses is the same here. A change waits on the admin having proved again who they are within ten
// minutes (POST /admin/api/prove, the password or code as the account page asks it), which a stolen session alone
// does not give.
#include "idp_run.h"

#include <openssl/sha.h>

#include <algorithm>

#include "idp_instance.h"
#include "idp_passkeys.h"
#include "../../shared/http/cookie.h"
#include "../../shared/http/session_verifier.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/deflate.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"
#include "../storage/storage_ui_kit.h"

namespace socketley::idp
{

namespace
{

#include "idp_admin_page.inc"

namespace wall = socketley::wall;
namespace js = socketley::json;

// How long a proof holds.
constexpr int64_t proof_secs = 600;
constexpr std::string_view proof_cookie_secure = "__Host-skl_idp_admin";
constexpr std::string_view proof_cookie_plain = "skl_idp_admin";

struct built_page
{
    std::string html, gz, csp;
};

std::string sha256_of(std::string_view s)
{
    unsigned char md[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(s.data()), s.size(), md);
    return std::string(reinterpret_cast<const char*>(md), sizeof md);
}

// The page whole, once, the storage interface's stylesheet and helpers where it marks them.
const built_page& admin_page()
{
    static const built_page p = [] {
        built_page w;
        w.html = std::string(idp_admin_page);
        for (const auto& [mark, text] :
             {std::pair<std::string_view, std::string>{"/*STYLE*/", std::string(socketley::storage::storage_ui_style())},
              {"/*KIT*/", socketley::storage::storage_ui_kit()}})
            if (const size_t at = w.html.find(mark); at != std::string::npos)
                w.html.replace(at, mark.size(), text);
        w.gz = socketley::gzip_of(w.html);
        const size_t from = w.html.find("<script>") + 8, to = w.html.find("</script>", from);
        // Its one script runs by its hash, and it reaches nothing but this origin.
        w.csp = "default-src 'none'; script-src 'sha256-" +
                socketley::base64::encode(sha256_of(std::string_view(w.html).substr(from, to - from))) +
                "'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self' data:; "
                "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
        return w;
    }();
    return p;
}

std::string error_json(std::string_view message)
{
    return "{\"message\":" + js::quote(message) + "}";
}

std::string claim_of(const claims& c, std::string_view k)
{
    const auto it = c.find(k);
    return it == c.end() ? std::string() : it->second;
}

// The fields the provider keeps for itself, which the page neither shows as an account's own nor may set.
bool internal_field(std::string_view k)
{
    static constexpr std::string_view own[] = {"username", "name", "email", "groups", "disabled", "password",
                                               "password_set", "created", "reset", "totp", "totp_step",
                                               "app_passwords", "drive_keys", "revoked_before", "email_verified",
                                               "people_hidden", "passkey_second"};
    return std::find(std::begin(own), std::end(own), k) != std::end(own) || k.starts_with("rt.") ||
           k.starts_with(signed_out_prefix) || k.starts_with(passkey_prefix) || k.starts_with(link_prefix);
}

bool in_list(std::string_view list, std::string_view item)
{
    for (std::string_view rest = list; !rest.empty();)
    {
        const size_t comma = rest.find(',');
        std::string_view one = rest.substr(0, comma);
        while (!one.empty() && one.front() == ' ')
            one.remove_prefix(1);
        while (!one.empty() && one.back() == ' ')
            one.remove_suffix(1);
        if (one == item)
            return true;
        rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
    }
    return false;
}

void put(std::string& out, std::string_view k, std::string_view v, bool first = false)
{
    if (!first)
        out += ',';
    js::quote_into(out, k);
    out += ':';
    js::quote_into(out, v);
}

void put_num(std::string& out, std::string_view k, std::string_view v)
{
    out += ',';
    js::quote_into(out, k);
    out += ':';
    out += v.empty() ? std::string_view("0") : v;
}

void put_bool(std::string& out, std::string_view k, bool v)
{
    out += ',';
    js::quote_into(out, k);
    out += v ? ":true" : ":false";
}

}   // namespace

void idp_run::respond_page(const std::shared_ptr<conn>& c, const request& rq, std::string_view html, std::string_view gz,
                           std::string_view, std::string_view csp)
{
    const bool z = rq.gzip && !gz.empty();
    const std::string_view body = z ? gz : html;
    std::string& o = c->out;
    o += "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ";
    o += std::to_string(body.size());
    o += "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: same-origin\r\n"
         "X-Frame-Options: DENY\r\nVary: Accept-Encoding\r\nContent-Security-Policy: ";
    o += csp;
    o += "\r\n";
    if (z)
        o += "Content-Encoding: gzip\r\n";
    if (!c->keep_alive)
        o += "Connection: close\r\n";
    o += "\r\n";
    if (rq.method != "HEAD")
        o += body;
}

std::string idp_run::admin_proof_cookie(const account& me, int64_t until) const
{
    const int64_t now = wall::now_sec();
    const std::string body = "\"iss\":" + m_issuer_json + ",\"aud\":\"admin\",\"sub\":" + js::quote(me.id) +
                             ",\"iat\":" + std::to_string(now) + ",\"iat_ms\":" + std::to_string(wall::now_ms()) +
                             ",\"exp\":" + std::to_string(until);
    std::string h = "Set-Cookie: " + std::string(m_secure_cookie ? proof_cookie_secure : proof_cookie_plain) + "=" +
                    sign_secret_token(m_secret, "admin+jwt", body) + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" +
                    std::to_string(until - now);
    if (m_secure_cookie)
        h += "; Secure";
    return h + "\r\n";
}

int64_t idp_run::admin_proved(const request& rq, const account& me) const
{
    const int64_t now = wall::now_sec();
    int64_t left = 0;
    socketley::http::for_each_cookie(rq.cookie, m_secure_cookie ? proof_cookie_secure : proof_cookie_plain,
                                     [&](std::string_view v) {
        claims c;
        std::string why;
        if (!verify_secret_token(m_secret, "admin+jwt", m_issuer, v, now, c, why))
            return false;
        if (claim_of(c, "aud") != "admin" || claim_of(c, "sub") != me.id)
            return false;
        // A proof from before the account was signed out everywhere, or its password set, holds no longer.
        int64_t iat_ms = 0, exp = 0;
        const std::string a = claim_of(c, "iat_ms"), e = claim_of(c, "exp");
        std::from_chars(a.data(), a.data() + a.size(), iat_ms);
        std::from_chars(e.data(), e.data() + e.size(), exp);
        if (!still_signed_in(me, iat_ms) || exp <= now)
            return false;
        left = exp - now;
        return true;
    });
    return left;
}

void idp_run::admin(const std::shared_ptr<conn>& c, const request& rq)
{
    const std::string_view p = rq.path;
    const bool get = rq.method == "GET" || rq.method == "HEAD";
    const account* me = session_of(rq);
    if (p == "/admin" || p == "/admin/")
    {
        if (!get)
        {
            respond(c, 405, "text/plain", "method not allowed\n");
            return;
        }
        if (!me)
        {
            redirect(c, "/login?rd=%2Fadmin");
            return;
        }
        if (!me->in_group("admins"))
        {
            respond(c, 403, "text/html; charset=utf-8",
                    page("Not an admin", "<h1>Not an admin</h1><p class=\"mut\">You are signed in as <b>" +
                                             html_escape(me->username()) + "</b>, who is not in the admins group. "
                                             "<a href=\"/account\">Your account</a></p>"));
            return;
        }
        const built_page& w = admin_page();
        respond_page(c, rq, w.html, w.gz, {}, w.csp);
        return;
    }
    // The calls the page's script makes, and nobody else: it names itself with a header that a form, or a page on
    // another site without asking first (which this provider never allows), cannot send.
    if (!rq.admin_call || (!rq.fetch_site.empty() && rq.fetch_site != "same-origin"))
    {
        respond(c, 403, "application/json", error_json("this is called by the admin page only"));
        return;
    }
    if (!me)
    {
        respond(c, 401, "application/json", error_json("not signed in"));
        return;
    }
    if (!me->in_group("admins"))
    {
        respond(c, 403, "application/json", error_json("only a member of the admins group manages the accounts"));
        return;
    }
    if (p == "/admin/api/state" && get)
        admin_state(c, rq, *me);
    else if (p == "/admin/api/prove" && rq.method == "POST")
        admin_prove(c, rq, *me);
    else if (p == "/admin/api/run" && rq.method == "POST")
        admin_run(c, rq, *me);
    else
        respond(c, 404, "application/json", error_json("not found"));
}

void idp_run::admin_state(const std::shared_ptr<conn>& c, const request& rq, const account& me)
{
    std::string out = "{";
    put(out, "issuer", m_issuer, true);
    put(out, "name", m_owner.get_name());
    out += ",\"me\":{";
    put(out, "id", me.id, true);
    put(out, "username", me.username());
    put_bool(out, "totp", !me.field("totp").empty());
    put_num(out, "proved", std::to_string(admin_proved(rq, me)));
    out += "},\"users\":[";
    bool first = true;
    for (const account* a : m_accounts.all())
    {
        out += first ? "{" : ",{";
        first = false;
        put(out, "id", a->id, true);
        put(out, "username", a->username());
        put(out, "name", a->field("name"));
        put(out, "email", a->field("email"));
        put(out, "groups", a->field("groups"));
        put_bool(out, "email_verified", a->field("email_verified") == "1");
        put_bool(out, "disabled", a->disabled());
        put_bool(out, "password", !a->field("password").empty());
        put_bool(out, "totp", !a->field("totp").empty());
        put_bool(out, "reset", a->field("reset") == "1");
        put_num(out, "created", a->field("created"));
        put_num(out, "password_set", a->field("password_set"));
        // Labels and dates only: a hash signs in as the password does and never leaves this process.
        out += ",\"app_passwords\":[";
        bool f2 = true;
        for (const std::string& l : app_password_lines(a->field("app_passwords")))
        {
            const size_t t1 = l.find('\t'), t2 = t1 == std::string::npos ? t1 : l.find('\t', t1 + 1);
            out += f2 ? "{" : ",{";
            f2 = false;
            put(out, "label", l.substr(0, t1), true);
            put_num(out, "created", t2 == std::string::npos ? std::string() : l.substr(t2 + 1));
            out += '}';
        }
        out += "],\"drive_passwords\":[";
        f2 = true;
        for (const drive_key& k : drive_keys_of(*a))
        {
            out += f2 ? "{" : ",{";
            f2 = false;
            put(out, "label", k.label, true);
            put_num(out, "created", std::to_string(k.created));
            put_num(out, "used", std::to_string(k.used));
            out += '}';
        }
        out += "],\"fields\":{";
        f2 = true;
        for (const auto& [k, v] : a->fields)
            if (!internal_field(k))
            {
                put(out, k, v, f2);
                f2 = false;
            }
        out += "}}";
    }
    out += "],\"clients\":[";
    first = true;
    for (const client& cl : m_clients)
    {
        out += first ? "{" : ",{";
        first = false;
        put(out, "id", cl.id, true);
        put(out, "name", cl.name);
        put_bool(out, "public", cl.is_public());
        put_bool(out, "device", cl.device);
        put_bool(out, "ssh", cl.ssh);
        put_bool(out, "service", cl.service);
        out += ",\"redirects\":[";
        for (size_t i = 0; i < cl.redirects.size(); ++i)
        {
            if (i)
                out += ',';
            js::quote_into(out, cl.redirects[i]);
        }
        out += "]}";
    }
    out += "],\"clients_file\":";
    js::quote_into(out, m_owner.get_clients());
    out += "}";
    respond(c, 200, "application/json", out);
}

void idp_run::admin_prove(const std::shared_ptr<conn>& c, const request& rq, const account& me)
{
    js::jvalue doc;
    if (!js::json_reader(rq.body).document(doc))
    {
        respond(c, 400, "application/json", error_json("the request is no JSON object"));
        return;
    }
    params p{{"password", std::string(js::string_of(doc, "password"))}, {"code", std::string(js::string_of(doc, "code"))}};
    const std::string id = me.id;
    std::weak_ptr<conn> weak = c;
    auto later = std::make_shared<bool>(false);
    c->waiting = true;
    prove_again(c, rq, me, p, [this, weak, later, id](int status, std::string_view why) {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        const account* who = m_accounts.by_id(id);
        if (status != 0 || !who)
            respond(cc, status ? status : 401, "application/json", error_json(why.empty() ? "not proved" : why));
        else
        {
            const int64_t until = wall::now_sec() + proof_secs;
            respond(cc, 200, "application/json", "{\"proved\":" + std::to_string(proof_secs) + "}",
                    admin_proof_cookie(*who, until));
        }
        if (*later)
            m_http.resume(cc);
    });
    *later = true;
}

void idp_run::admin_run(const std::shared_ptr<conn>& c, const request& rq, const account& me)
{
    if (admin_proved(rq, me) <= 0)
    {
        respond(c, 403, "application/json", "{\"message\":\"confirm it is you first\",\"prove\":true}");
        return;
    }
    js::jvalue doc;
    const js::jvalue* list = nullptr;
    if (!js::json_reader(rq.body).document(doc) || !(list = js::member(doc, "args")) ||
        list->k != js::jvalue::kind::array || list->items.size() < 2 || list->items.size() > 32)
    {
        respond(c, 400, "application/json", error_json("the request names no command"));
        return;
    }
    std::vector<std::string> args;
    for (const js::jvalue& v : list->items)
    {
        // One word an argument: the command's words are apart by line breaks, which a word must not carry.
        if (v.k != js::jvalue::kind::string || v.s.size() > 4096 ||
            v.s.find_first_of(std::string_view("\n\r\0", 3)) != std::string::npos)
        {
            respond(c, 400, "application/json", error_json("an argument is no single line of text"));
            return;
        }
        args.push_back(v.s);
    }
    const std::string& action = args[0];
    const std::string& user = args[1];
    const std::string_view sub = args.size() > 2 ? std::string_view(args[2]) : std::string_view{};
    // What the page may change, and nothing it reads secrets with (show, verify, ntlm, ssh) or gives them out by
    // (totp on, app and drive passwords added: their owner makes those on /account).
    const bool allowed = action == "add" || action == "passwd" || action == "set" || action == "disable" ||
                         action == "enable" || action == "logout" || action == "remove" ||
                         (action == "totp" && sub == "off" && args.size() == 3) ||
                         (action == "app-password" && sub == "remove" && args.size() == 4) ||
                         (action == "drive-password" && sub == "revoke" && args.size() == 4) ||
                         (action == "passkey" && ((sub == "remove" && args.size() == 4) ||
                                                  (sub == "remove-all" && args.size() == 3)));
    if (!allowed)
    {
        respond(c, 400, "application/json", error_json("the admin page does not run " + action));
        return;
    }
    // An admin who locked themselves out would need the command line to come back: their own account is changed on
    // /account, and its standing here not at all.
    if (user == me.username())
    {
        std::string refusal;
        if (action == "disable" || action == "remove")
            refusal = "you cannot " + action + " your own account here";
        else if (action == "passwd" || action == "logout")
            refusal = "change your own password, or sign out everywhere, on your account page";
        else if (action == "set")
            for (size_t i = 2; i < args.size(); ++i)
            {
                if (args[i].starts_with("username="))
                    refusal = "rename your own account from the command line";
                else if (args[i].starts_with("groups=") && !in_list(std::string_view(args[i]).substr(7), "admins"))
                    refusal = "you cannot take yourself out of the admins group here";
            }
        if (!refusal.empty())
        {
            respond(c, 409, "application/json", error_json(refusal));
            return;
        }
    }
    LOG_INFO(("idp " + std::string(m_owner.get_name()) + ": admin \"" + std::string(me.username()) + "\" ran " + action +
              (sub.empty() || action == "passwd" || action == "set" || action == "add" ? std::string() : " " + std::string(sub)) +
              " for \"" + user + "\"").c_str());
    std::weak_ptr<conn> weak = c;
    auto later = std::make_shared<bool>(false);
    c->waiting = true;
    run_command(std::move(args), [this, weak, later](std::string text) {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->waiting = false;
        if (text.starts_with("error: "))
            respond(cc, 400, "application/json", error_json(std::string_view(text).substr(7)));
        else
        {
            while (!text.empty() && text.back() == '\n')
                text.pop_back();
            respond(cc, 200, "application/json", "{\"ok\":true,\"text\":" + js::quote(text) + "}");
        }
        if (*later)
            m_http.resume(cc);
    });
    *later = true;
}

}   // namespace socketley::idp
