// The web interface at /~ui/: one page, served from the binary, that browses, uploads to, shares from and plays
// what the runtime holds, through /~dav/, /~share/ and /~media/; its sign-in, a cookie sealed with the access key's own
// secret (/~ui/session); the films each user has part watched (/~ui/progress); and who else a library is shared with
// (/~ui/access).
#include "storage_instance.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/ipc/call_markers.h"
#include "storage_run.h"
#include "../../shared/util/deflate.h"
#include "../../shared/http/encoding.h"
#include "storage_ui_kit.h"

#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <functional>
#include <cctype>
#include <map>
#include <set>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>

#include <openssl/sha.h>

#include "compression.h"
#include "digest.h"
#include "../../shared/json/json_doc.h"
#include "s3_iam.h"
#include "s3_names.h"
#include "s3_quota.h"
#include "s3_tagging.h"
#include "../../shared/storage/git_names.h"
#include "../../shared/util/logging.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/persist/state_persistence.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/util/ascii.h"
#include "../../shared/util/wall_clock.h"
#include "../../shared/http/cookie.h"
#include "../../shared/util/base64.h"

namespace socketley::storage
{

namespace
{

#include "storage_ui_page.inc"
#include "../../shared/util/transparent_string.h"

using socketley::json::jvalue;
using socketley::json::json_reader;

constexpr std::string_view cookie_name = "skl_ui";
// The name over HTTPS, a cookie of this host alone: a page on another name under the same domain (a bucket's website,
// say) can set a skl_ui of its own that a browser sends here first, at a longer path, and so sign its visitor in as
// whoever made it; no other host can set a __Host- cookie of this one's.
constexpr std::string_view host_cookie_name = "__Host-skl_ui";
// How long a sign-in lasts: a browser's session, or a month when asked to stay.
constexpr int64_t session_ms  = 12ll * 3600 * 1000;
constexpr int64_t remember_ms = 30ll * 24 * 3600 * 1000;
// The positions kept for a user, the most recently watched first.
constexpr size_t  progress_max = 200;

std::string num(double v)
{
    char buf[32];
    std::snprintf(buf, sizeof buf, "%.3f", v);
    return buf;
}

std::string str_of(const jvalue& o, std::string_view n)
{
    const jvalue* v = member(o, n);
    return v && v->k == jvalue::kind::string ? v->s : std::string{};
}

double num_of(const jvalue& o, std::string_view n)
{
    const jvalue* v = member(o, n);
    return v && v->k == jvalue::kind::number ? std::strtod(v->s.c_str(), nullptr) : 0;
}

// One film's position: where it was left, its length, the version it was watched in, and when.
struct position
{
    std::string bucket, key, etag;
    double      t{0}, d{0};
    int64_t     at{0};
};

std::vector<position> read_positions(const std::string& path)
{
    std::vector<position> out;
    std::string text;
    jvalue root;
    if (!read_whole_file(path, text) || !json_reader(text).document(root))
        return out;
    const jvalue* items = member(root, "items");
    if (!items || items->k != jvalue::kind::array)
        return out;
    for (const jvalue& i : items->items)
    {
        position p;
        p.bucket = str_of(i, "b");
        p.key    = str_of(i, "k");
        p.etag   = str_of(i, "e");
        p.t      = num_of(i, "t");
        p.d      = num_of(i, "d");
        p.at     = static_cast<int64_t>(num_of(i, "at"));
        if (!p.bucket.empty() && !p.key.empty())
            out.push_back(std::move(p));
    }
    return out;
}

std::string positions_json(const std::vector<position>& ps)
{
    std::string o = "{\"items\":[";
    for (size_t i = 0; i < ps.size(); ++i)
    {
        const position& p = ps[i];
        o += i ? ",{\"b\":" : "{\"b\":";
        socketley::json::quote_into(o, p.bucket);
        o += ",\"k\":";
        socketley::json::quote_into(o, p.key);
        o += ",\"e\":";
        socketley::json::quote_into(o, p.etag);
        o += ",\"t\":" + num(p.t) + ",\"d\":" + num(p.d) + ",\"at\":" + std::to_string(p.at) + "}";
    }
    o += "]}";
    return o;
}

// The statements the interface writes into a bucket's policy are named by their Sid, socketley-ui-<access>:<user>,
// and it reads and changes only those; whatever else the policy says stays as it was.
constexpr std::string_view ui_sid = "socketley-ui-";

constexpr std::string_view read_actions[]  = {"s3:ListBucket", "s3:GetBucketLocation", "s3:GetObject"};
constexpr std::string_view write_actions[] = {"s3:ListBucket", "s3:GetBucketLocation", "s3:GetObject", "s3:PutObject",
                                     "s3:DeleteObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
                                     "s3:ListBucketVersions", "s3:GetObjectVersion", "s3:DeleteObjectVersion"};

std::string ui_statement(std::string_view bucket, std::string_view user, bool write)
{
    std::string o = "{\"Sid\":";
    socketley::json::quote_into(o, std::string(ui_sid) + (write ? "write:" : "read:") + std::string(user));
    o += ",\"Effect\":\"Allow\",\"Principal\":{\"AWS\":[";
    socketley::json::quote_into(o, "arn:aws:iam::000000000000:user/" + std::string(user));
    o += "]},\"Action\":[";
    const std::string_view* acts = write ? write_actions : read_actions;
    const size_t n = write ? std::size(write_actions) : std::size(read_actions);
    for (size_t i = 0; i < n; ++i)
    {
        o += i ? "," : "";
        socketley::json::quote_into(o, acts[i]);
    }
    o += "],\"Resource\":[";
    socketley::json::quote_into(o, "arn:aws:s3:::" + std::string(bucket));
    o += ',';
    socketley::json::quote_into(o, "arn:aws:s3:::" + std::string(bucket) + "/*");
    o += "]}";
    return o;
}

// ── what a user is told ──
// The kinds of news a user may turn off, and what the interface calls them.
constexpr std::pair<std::string_view, std::string_view> inbox_kinds[] = {
    {"sync", "A repository or a synced folder brought changes"},
    {"share", "Someone downloaded from or uploaded to one of your links"},
    {"library", "Someone shared a library with you"},
};
constexpr size_t inbox_max = 200;

bool inbox_kind(std::string_view k)
{
    for (const auto& [id, label] : inbox_kinds)
        if (id == k)
            return true;
    return false;
}

struct inbox_item
{
    int64_t seq{0}, at{0};
    std::string kind, title, text, link;
    bool read{false};
};
struct inbox
{
    int64_t seq{0};
    std::vector<std::string> off;
    std::vector<inbox_item> items;
    // The user's own choices kept beside what they were told: whether other people's libraries are shown at all.
    bool show_others{false};
};

inbox read_inbox(const std::string& path)
{
    inbox b;
    std::string text;
    jvalue doc;
    if (!read_whole_file(path, text) || !json_reader(text).document(doc))
        return b;
    b.seq = static_cast<int64_t>(num_of(doc, "seq"));
    if (const jvalue* so = member(doc, "show_others"); so && so->k == jvalue::kind::boolean)
        b.show_others = so->b;
    if (const jvalue* off = member(doc, "off"); off && off->k == jvalue::kind::array)
        for (const jvalue& k : off->items)
            if (k.k == jvalue::kind::string && inbox_kind(k.s))
                b.off.push_back(k.s);
    if (const jvalue* items = member(doc, "items"); items && items->k == jvalue::kind::array)
        for (const jvalue& i : items->items)
        {
            inbox_item it;
            it.seq   = static_cast<int64_t>(num_of(i, "seq"));
            it.at    = static_cast<int64_t>(num_of(i, "at"));
            it.kind  = str_of(i, "kind");
            it.title = str_of(i, "title");
            it.text  = str_of(i, "text");
            it.link  = str_of(i, "link");
            const jvalue* r = member(i, "read");
            it.read = r && r->k == jvalue::kind::boolean && r->b;
            b.items.push_back(std::move(it));
        }
    return b;
}

std::string inbox_item_json(const inbox_item& it)
{
    std::string o = "{\"seq\":" + std::to_string(it.seq) + ",\"at\":" + std::to_string(it.at) + ",\"kind\":";
    socketley::json::quote_into(o, it.kind);
    o += ",\"title\":";
    socketley::json::quote_into(o, it.title);
    o += ",\"text\":";
    socketley::json::quote_into(o, it.text);
    o += ",\"link\":";
    socketley::json::quote_into(o, it.link);
    o += it.read ? ",\"read\":true}" : ",\"read\":false}";
    return o;
}

std::string inbox_json(const inbox& b)
{
    std::string o = "{\"seq\":" + std::to_string(b.seq) + (b.show_others ? ",\"show_others\":true" : "") + ",\"off\":[";
    for (size_t i = 0; i < b.off.size(); ++i)
    {
        o += i ? "," : "";
        socketley::json::quote_into(o, b.off[i]);
    }
    o += "],\"items\":[";
    for (size_t i = 0; i < b.items.size(); ++i)
    {
        if (i)
            o += ',';
        o += inbox_item_json(b.items[i]);
    }
    return o + "]}\n";
}

}   // namespace

bool storage_run::ui_https(conn& c)
{
    // The browser's own scheme, for its cookie alone: the entrance says it in X-Forwarded-Proto whether or not
    // --tls-offloaded names it, and a browser cannot write that field, so a client that does gets a cookie only it
    // misuses. What trusts the scheme with a secret, as SSE-C does, asks secure().
    return secure(c) || ascii::iequals(c.req.header("x-forwarded-proto"), "https");
}

bool storage_run::has_ui_cookie(const conn& c)
{
    return !http::cookie_value(c.req.header("cookie"), cookie_name).empty() ||
           !http::cookie_value(c.req.header("cookie"), host_cookie_name).empty() ||
           !http::cookie_value(c.req.header("cookie"), socketley::idp::session_cookie_name).empty() ||
           !http::cookie_value(c.req.header("cookie"), socketley::idp::host_cookie_name).empty();
}

bool storage_run::idp_cookie(const std::shared_ptr<conn>& c, auth_verdict& v)
{
    socketley::idp::session_verifier::who w;
    if (!m_idp.enabled() || !m_idp.check(c->req.header("cookie"), w))
        return false;
    // The account's username is this storage's user of that name, with the rights it has here and no others.
    v = m_auth->authorize_identity(w.username);
    c->by_idp = v.allowed;
    c->by_idp_refused = !v.allowed;
    return true;
}

bool storage_run::ui_cookie(const std::shared_ptr<conn>& c, auth_verdict& v)
{
    // <access key, base64url>.<issued in ms>.<expiry in ms>.<HMAC-SHA256 under the key's secret, hex>
    const auto verdict_of = [&](std::string_view val)
    {
        auth_verdict refused;
        refused.allowed = false;
        const size_t a = val.find('.'), b = a == std::string_view::npos ? a : val.find('.', a + 1),
                     d = b == std::string_view::npos ? b : val.find('.', b + 1);
        std::string key;
        if (d == std::string_view::npos || !base64url::decode(val.substr(0, a), key) || key.empty())
            return refused;
        const auto number = [](std::string_view text, long long& out)
        {
            const std::string s(text);
            char* end = nullptr;
            out = std::strtoll(s.c_str(), &end, 10);
            return !s.empty() && !*end;
        };
        long long iat = 0, exp = 0;
        if (!number(val.substr(a + 1, b - a - 1), iat) || !number(val.substr(b + 1, d - b - 1), exp) ||
            exp < wall::now_ms())
            return refused;
        // Only the one spelling a sign-in writes is taken, so no copy spelled otherwise misses its sign-out's mark.
        if (val.substr(0, d) != base64url::encode(key) + "." + std::to_string(iat) + "." + std::to_string(exp))
            return refused;
        auth_verdict got = m_auth->authorize_ui_session(key, iat, exp, val.substr(d + 1));
        struct stat revoked{};
        if (got.allowed && !got.anonymous &&
            (iat < sessions_since(got.user ? got.user->id : key) ||
             ::stat((m_store.options().dir + "/.ui/revoked/" + sha256_hex(val).substr(0, 32)).c_str(), &revoked) == 0))
            return refused;
        return got;
    };
    // A request that carried one is answered by its verdict, the first that lets it in or else the last refusal; two
    // that let in different users are one planted beside the other (over plain http, where a page on another name can
    // set a skl_ui of its own), and neither is taken.
    bool carried = false, have = false, two = false;
    std::string first;
    http::for_each_cookie(c->req.header("cookie"), ui_https(*c) ? host_cookie_name : cookie_name, [&](std::string_view val) {
        carried = true;
        auth_verdict got = verdict_of(val);
        if (!got.allowed)
        {
            if (!have)
                v = std::move(got);
            return false;
        }
        std::string who = got.user ? got.user->id : got.principal;
        if (have && who != first)
        {
            two = true;
            return true;
        }
        if (!have)
        {
            v = std::move(got);
            first = std::move(who);
            have = true;
        }
        return false;
    });
    if (two)
    {
        v = auth_verdict{};
        v.allowed = false;
    }
    return carried;
}

int64_t storage_run::sessions_since(const std::string& who)
{
    const auto now = std::chrono::steady_clock::now();
    session_floor& f = m_floors[who];
    if (f.at != std::chrono::steady_clock::time_point{} && now - f.at < std::chrono::seconds(1))
        return f.ms;
    std::string text;
    f.ms = read_whole_file(m_store.options().dir + "/.ui/sessions/" + sha256_hex(who).substr(0, 32), text) ?
           std::strtoll(text.c_str(), nullptr, 10) : 0;
    f.at = now;
    return f.ms;
}

std::string storage_run::attachment_of(std::string_view key)
{
    const size_t slash = key.rfind('/');
    const std::string_view name = slash == std::string_view::npos ? key : key.substr(slash + 1);
    // A plain name for old clients, without what would end or break its quotes, and the name itself as RFC 6266 gives it.
    std::string plain;
    for (const char ch : name)
        plain += (static_cast<unsigned char>(ch) < 0x20 || static_cast<unsigned char>(ch) >= 0x7f || ch == '"' ||
                  ch == '\\') ? '_' : ch;
    std::string out = "attachment; filename=\"" + plain + "\"; filename*=UTF-8''";
    url_encode_to(out, name, false);
    return out;
}

void storage_run::op_ui(const std::shared_ptr<conn>& c)
{
    const s3_request& r = c->req;
    if (r.key == "session")
    {
        ui_session(c);
        return;
    }
    if (r.key == "progress")
    {
        ui_progress(c);
        return;
    }
    if (r.key == "notifications")
    {
        ui_inbox(c);
        return;
    }
    if (r.key == "access")
    {
        ui_access(c);
        return;
    }
    if (r.key == "library")
    {
        ui_library(c);
        return;
    }
    if (r.key == "search")
    {
        ui_search(c);
        return;
    }
    if (r.key == "usage")
    {
        ui_usage(c);
        return;
    }
    if (r.key == "taken")
    {
        ui_taken(c);
        return;
    }
    if (r.key == "git")
    {
        ui_git(c);
        return;
    }
    if (r.key == "iam")
    {
        ui_iam(c);
        return;
    }
    if (r.key == "users")
    {
        ui_users(c);
        return;
    }
    if (r.key == "invite")
    {
        ui_invite(c);
        return;
    }
    if (r.method != "GET" && r.method != "HEAD")
    {
        app_reply(c, 405, "The interface is read only.\n");
        return;
    }
    // The page changes only with the binary, so a browser's copy is asked after and answered 304 while it holds.
    // And compressed once, for a browser that takes gzip: the page is a third of a megabyte, over a WAN a round trip
    // or two of the link's.
    static const std::string gz = socketley::gzip_of(ui_page);
    const bool packed = socketley::http::accepts_coding(r.header("accept-encoding"), "gzip");
    static const std::string plain_etag = "\"" + sha256_hex(ui_page).substr(0, 16) + "\"";
    static const std::string gz_etag = "\"" + sha256_hex(ui_page).substr(0, 16) + "-gz\"";
    const std::string& etag = packed ? gz_etag : plain_etag;
    response resp;
    resp.headers.emplace_back("ETag", etag);
    resp.headers.emplace_back("Cache-Control", "no-cache");
    resp.headers.emplace_back("Vary", "Accept-Encoding");
    if (r.header("if-none-match").find(etag) != std::string_view::npos)
    {
        resp.status = 304;
        resp.head_only = true;
        resp.has_length_override = true;
        send_response(c, std::move(resp));
        return;
    }
    resp.headers.emplace_back("Content-Type", "text/html; charset=utf-8");
    // The page's one script by its hash and nothing else inline, so text that ever reached the page unescaped could
    // not run as a script.
    static const std::string csp = []()
    {
        const size_t from = ui_page.find("<script>") + 8, to = ui_page.find("</script>");
        unsigned char md[SHA256_DIGEST_LENGTH];
        SHA256(reinterpret_cast<const unsigned char*>(ui_page.data() + from), to - from, md);
        return "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'sha256-" +
               base64::encode(std::string_view(reinterpret_cast<const char*>(md), sizeof md)) +
               "'; media-src 'self' blob:; img-src 'self' blob: data:; frame-ancestors 'none'";
    }();
    resp.headers.emplace_back("Content-Security-Policy", csp);
    resp.headers.emplace_back("X-Content-Type-Options", "nosniff");
    if (packed)
        resp.headers.emplace_back("Content-Encoding", "gzip");
    resp.body_view = packed ? std::string_view(gz) : ui_page;
    resp.head_only = r.method == "HEAD";
    send_response(c, std::move(resp));
}

// POST signs in with Basic credentials and sets the cookie (?remember for a month), GET says who is signed in, and
// DELETE signs out. The cookie is HttpOnly, so the page's script never holds the secret or the session, and
// SameSite=Strict, so no other site's request carries it.
using fs_iter = std::filesystem::directory_iterator;

void storage_run::ui_session(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    const bool https = ui_https(*c);
    const std::string secure_attr = https ? "; Secure" : "";
    const std::string_view name = https ? host_cookie_name : cookie_name;
    if (r.method == "DELETE")
    {
        // Each cookie sent is ended too, on the server, so a copy of one taken before is let in no longer.
        const std::string_view cookies = r.header("cookie");
        if (!http::cookie_value(cookies, name).empty())
        {
            const std::string dir = m_store.options().dir + "/.ui";
            if ((::mkdir(dir.c_str(), 0700) == 0 || errno == EEXIST) &&
                (::mkdir((dir + "/revoked").c_str(), 0700) == 0 || errno == EEXIST))
            {
                http::for_each_cookie(cookies, name, [&](std::string_view val) {
                    if (!replace_file(dir + "/revoked/" + sha256_hex(val).substr(0, 32), "", durability::data_and_dir)) {}
                    return false;
                });
                // A cookie lives a month at most, so a mark older than that guards nothing and goes.
                std::error_code ec;
                const auto month = std::filesystem::file_time_type::clock::now() - std::chrono::hours(24 * 31);
                for (fs_iter it(dir + "/revoked", ec), end; !ec && it != end; it.increment(ec))
                    if (std::error_code tec; it->last_write_time(tec) < month && !tec)
                        std::filesystem::remove(it->path(), tec);
            }
        }
        response out;
        out.status = 204;
        out.headers.emplace_back("Set-Cookie", std::string(name) + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" + secure_attr);
        send_response(c, std::move(out));
        return;
    }
    if (r.method != "GET" && r.method != "POST")
    {
        app_reply(c, 405, "Sign in with POST, ask with GET, sign out with DELETE.\n");
        return;
    }
    // Ends every session of the user, on each browser, from now: one made earlier is no longer let in.
    if (r.method == "POST" && r.has_query("everywhere"))
    {
        if (!app_login(c, "socketley"))
            return;
        if (c->anonymous)
        {
            app_reply(c, 400, "Only a user has sessions to end.\n");
            return;
        }
        const std::string who = c->user ? c->user->id : c->principal;
        const std::string dir = m_store.options().dir + "/.ui";
        const int64_t now = wall::now_ms();
        if ((::mkdir(dir.c_str(), 0700) < 0 && errno != EEXIST) ||
            (::mkdir((dir + "/sessions").c_str(), 0700) < 0 && errno != EEXIST) ||
            !replace_file(dir + "/sessions/" + sha256_hex(who).substr(0, 32), std::to_string(now),
                          durability::data_and_dir))
        {
            app_reply(c, 500, "The sessions could not be ended.\n");
            return;
        }
        m_floors[who] = {now, std::chrono::steady_clock::now()};
        response out;
        out.status = 204;
        out.headers.emplace_back("Set-Cookie", std::string(name) + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict" + secure_attr);
        send_response(c, std::move(out));
        return;
    }
    // A sign-in is made from the credentials themselves and never from a session, so a cookie cannot extend itself.
    const std::string_view h = r.header("authorization");
    std::string_view cred;
    const bool by_credentials = http_auth_credentials(h, "basic", cred);
    if (r.method == "POST" && !by_credentials)
    {
        static const std::vector<header_ref> none;
        request_view rv;
        rv.method   = r.method;
        rv.raw_path = r.raw_path;
        rv.headers  = &none;
        if (!m_auth->authorize(rv).allowed)
        {
            app_reply(c, 401, "Sign in with a user's name and password, or an access key and its secret.\n");
            return;
        }
    }
    if (!app_login(c, "socketley"))
        return;
    const user_identity* u = c->user.get();
    response out;
    out.status = 200;
    int64_t expires = 0;
    // A runtime that takes no credentials lets a sign-in without them past the check above, a cookie's too.
    if (r.method == "POST" && by_credentials && !c->anonymous)
    {
        // Sealed under the secret of the key the sign-in was made with: the access key given, or the "~<name>" a
        // password signs as.
        const std::string& key = c->principal;
        const bool remember = r.has_query("remember");
        const int64_t issued = wall::now_ms();
        expires = issued + (remember ? remember_ms : session_ms);
        std::string cookie = std::string(name) + "=" + base64url::encode(key) + "." + std::to_string(issued) + "." +
                             std::to_string(expires) + "." + m_auth->ui_session_mac(key, issued, expires) +
                             "; Path=/; HttpOnly; SameSite=Strict" + secure_attr;
        if (remember)
            cookie += "; Max-Age=" + std::to_string(remember_ms / 1000);
        out.headers.emplace_back("Set-Cookie", std::move(cookie));
    }
    std::string o = "{\"user\":";
    socketley::json::quote_into(o, u ? std::string_view(u->id) : std::string_view{});
    o += ",\"name\":";
    socketley::json::quote_into(o, u ? m_auth->display_name(u->id) : std::string{});
    o += u && u->admin ? ",\"admin\":true" : ",\"admin\":false";
    o += c->anonymous ? ",\"anonymous\":true" : ",\"anonymous\":false";
    // Signed in by the identity provider, which is where signing out happens, back to this interface.
    if (c->by_idp)
        if (const std::string_view host = r.header("host"); !host.empty() && host.find_first_of("\r\n\"\\") == std::string_view::npos)
        {
            o += ",\"idp_logout\":";
            socketley::json::quote_into(o, m_idp.logout_url(std::string(secure(*c) ? "https://" : "http://") + std::string(host) + "/~ui/"));
        }
    // Whether the user has a password, and must set another before anything else, and whether this session is one.
    const int login = u ? m_auth->login_state(u->id) : -1;
    o += login < 0 ? ",\"password\":false" : login ? ",\"password\":true,\"password_reset\":true" : ",\"password\":true";
    o += c->principal.starts_with('~') ? ",\"by_password\":true" : ",\"by_password\":false";
    o += u && read_inbox(inbox_path(u->id)).show_others ? ",\"show_others\":true" : ",\"show_others\":false";
    o += ",\"expires\":" + std::to_string(expires) + "}";
    out.headers.emplace_back("Content-Type", "application/json");
    out.headers.emplace_back("Cache-Control", "no-store");
    out.body = std::move(o);
    send_response(c, std::move(out));
}

std::string storage_run::inbox_path(std::string_view user) const
{
    return m_store.options().dir + "/.ui/notify/" + sha256_hex(user).substr(0, 32) + ".json";
}

// News for `user`, kept in a file of their own under a lock beside it, unless the user turned its kind off; the
// newest 200 are kept.
void storage_run::inbox_add(const std::string& user, std::string_view kind, std::string title, std::string text,
                            std::string link)
{
    if (user.empty() || !inbox_kind(kind))
        return;
    const std::string dir = m_store.options().dir + "/.ui";
    if ((::mkdir(dir.c_str(), 0700) < 0 && errno != EEXIST) ||
        (::mkdir((dir + "/notify").c_str(), 0700) < 0 && errno != EEXIST))
        return;
    const std::string path = inbox_path(user);
    const int fd = ::open((path + ".lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0 || ::flock(fd, LOCK_EX) < 0)
    {
        if (fd >= 0)
            ::close(fd);
        return;
    }
    inbox b = read_inbox(path);
    if (std::find(b.off.begin(), b.off.end(), kind) == b.off.end())
    {
        inbox_item it;
        it.seq   = ++b.seq;
        it.at    = wall::now_ms();
        it.kind  = std::string(kind);
        it.title = std::move(title);
        it.text  = std::move(text);
        it.link  = std::move(link);
        b.items.insert(b.items.begin(), std::move(it));
        if (b.items.size() > inbox_max)
            b.items.resize(inbox_max);
        if (!replace_file(path, inbox_json(b), durability::none))
            LOG_WARN(("storage: a notification for " + user + " could not be kept").c_str());
    }
    ::flock(fd, LOCK_UN);
    ::close(fd);
}

// GET says what the signed-in user was told, the newest fifty, how many unread, and which kinds there are and which
// are off; POST {action: read | clear | prefs, off: [kinds]} changes that, and {action: post, kind, title, text}
// tells the user something of its own, as a sync runtime signed in as the user does.
void storage_run::ui_inbox(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    if (r.method != "GET" && r.method != "POST")
    {
        app_reply(c, 405, "Notifications are read with GET and changed with POST.\n");
        return;
    }
    if (!app_login(c, "socketley"))
        return;
    if (r.method == "POST")
    {
        if (r.chunked || (r.has_content_length && r.content_length > 16 * 1024))
        {
            r.keep_alive = false;
            app_reply(c, 413, "Request body too large.\n");
            return;
        }
        collect_body(c, 16 * 1024);
        return;
    }
    inbox b;
    if (!c->anonymous)
        b = read_inbox(inbox_path(c->user ? c->user->id : c->principal));
    size_t unread = 0;
    for (const inbox_item& it : b.items)
        unread += !it.read;
    std::string o = "{\"unread\":" + std::to_string(unread) + ",\"kinds\":[";
    bool first = true;
    for (const auto& [id, label] : inbox_kinds)
    {
        o += first ? "{\"id\":" : ",{\"id\":";
        first = false;
        socketley::json::quote_into(o, id);
        o += ",\"label\":";
        socketley::json::quote_into(o, label);
        o += std::find(b.off.begin(), b.off.end(), id) == b.off.end() ? ",\"on\":true}" : ",\"on\":false}";
    }
    o += "],\"items\":[";
    for (size_t i = 0; i < b.items.size() && i < 50; ++i)
    {
        if (i)
            o += ',';
        o += inbox_item_json(b.items[i]);
    }
    o += "]}";
    response out;
    out.status = 200;
    out.headers.emplace_back("Content-Type", "application/json");
    out.headers.emplace_back("Cache-Control", "no-store");
    out.body = std::move(o);
    send_response(c, std::move(out));
}

void storage_run::ui_inbox_body(const std::shared_ptr<conn>& c)
{
    if (c->anonymous)
    {
        app_reply(c, 403, "Nobody in particular is told nothing.\n");
        return;
    }
    jvalue req;
    if (!json_reader(c->body).document(req))
    {
        app_reply(c, 400, "The body is a JSON object with an action: read, clear, prefs or post.\n");
        return;
    }
    std::string who = c->user ? c->user->id : c->principal;
    const std::string action = str_of(req, "action");
    // An admin sets what another user sees; nobody else is anybody but themselves here.
    if (const std::string other = str_of(req, "user"); action == "settings" && !other.empty() && other != who)
    {
        if (!c->user || !c->user->admin)
        {
            app_reply(c, 403, "Only an admin changes what another user sees.\n");
            return;
        }
        const auto users = m_auth->users();
        if (std::none_of(users.begin(), users.end(), [&](const auto& u) { return u->id == other && !u->cluster; }))
        {
            app_reply(c, 404, "There is no such user.\n");
            return;
        }
        who = other;
    }
    if (action == "post")
    {
        // What a user tells itself is news of its own syncing, the one kind made outside this runtime.
        const std::string kind = str_of(req, "kind"), title = str_of(req, "title");
        if (kind != "sync" || title.empty() || title.size() > 200)
        {
            app_reply(c, 400, "A post is of kind sync, with a title of 1 to 200 bytes.\n");
            return;
        }
        std::string text = str_of(req, "text");
        if (text.size() > 1000)
            text.resize(1000);
        inbox_add(who, kind, title, std::move(text), str_of(req, "link").substr(0, 1000));
        app_reply(c, 204);
        return;
    }
    if (action != "read" && action != "clear" && action != "prefs" && action != "settings")
    {
        app_reply(c, 400, "The action is read, clear, prefs, settings or post.\n");
        return;
    }
    const std::string dir = m_store.options().dir + "/.ui";
    if ((::mkdir(dir.c_str(), 0700) < 0 && errno != EEXIST) ||
        (::mkdir((dir + "/notify").c_str(), 0700) < 0 && errno != EEXIST))
    {
        app_reply(c, 500, "The notifications' folder cannot be made.\n");
        return;
    }
    const std::string path = inbox_path(who);
    const int fd = ::open((path + ".lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0 || ::flock(fd, LOCK_EX) < 0)
    {
        if (fd >= 0)
            ::close(fd);
        app_reply(c, 500, "The notifications could not be locked.\n");
        return;
    }
    inbox b = read_inbox(path);
    if (action == "read")
        for (inbox_item& it : b.items)
            it.read = true;
    else if (action == "clear")
        b.items.clear();
    else if (action == "settings")
    {
        if (const jvalue* so = member(req, "show_others"); so && so->k == jvalue::kind::boolean)
            b.show_others = so->b;
    }
    else
    {
        b.off.clear();
        if (const jvalue* off = member(req, "off"); off && off->k == jvalue::kind::array)
            for (const jvalue& k : off->items)
                if (k.k == jvalue::kind::string && inbox_kind(k.s) &&
                    std::find(b.off.begin(), b.off.end(), k.s) == b.off.end())
                    b.off.push_back(k.s);
    }
    const bool ok = replace_file(path, inbox_json(b), durability::none);
    ::flock(fd, LOCK_UN);
    ::close(fd);
    app_reply(c, ok ? 204 : 500, ok ? std::string{} : "The notifications could not be kept.\n");
}

// GET lists the films the signed-in user has part watched, those it may still read in the version it watched, the
// most recent first; POST {bucket, key, t, d} keeps where one was left, and t below 0 forgets it. Each user's are a
// file of their own, <dir>/.ui/progress/<sha-256 of the user>.json, changed under a lock beside it, entry by entry,
// so two devices watching different films keep both.
void storage_run::ui_progress(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    if (r.method != "GET" && r.method != "POST")
    {
        app_reply(c, 405, "Positions are read with GET and kept with POST.\n");
        return;
    }
    if (!app_login(c, "socketley"))
        return;
    if (r.method == "POST")
    {
        if (r.chunked || (r.has_content_length && r.content_length > 16 * 1024))
        {
            r.keep_alive = false;
            app_reply(c, 413, "Request body too large.\n");
            return;
        }
        collect_body(c, 16 * 1024);
        return;
    }
    // Anonymous visitors are nobody in particular, so what one watched is kept for none of them.
    if (c->anonymous)
    {
        response out;
        out.status = 200;
        out.headers.emplace_back("Content-Type", "application/json");
        out.headers.emplace_back("Cache-Control", "no-store");
        out.body = "[]";
        send_response(c, std::move(out));
        return;
    }
    const std::string who = c->user ? c->user->id : c->principal;
    const std::string path = m_store.options().dir + "/.ui/progress/" + sha256_hex(who).substr(0, 32) + ".json";
    std::vector<position> ps = read_positions(path);
    std::sort(ps.begin(), ps.end(), [](const position& a, const position& b) { return a.at > b.at; });
    if (ps.size() > 60)
        ps.resize(60);
    // Each is looked at as it is now: what the user may no longer read, or was replaced or removed since, is left out.
    struct gather
    {
        std::vector<position> ps;
        std::vector<std::string> out;
        size_t left{0};
    };
    auto g = std::make_shared<gather>();
    for (position& p : ps)
        if (app_allowed(c, "GET", p.bucket, p.key))
            g->ps.push_back(std::move(p));
    g->out.resize(g->ps.size());
    g->left = g->ps.size();
    std::weak_ptr<conn> weak = c;
    auto finish = [this, weak, g]()
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        std::string o = "[";
        bool first = true;
        for (const std::string& s : g->out)
            if (!s.empty())
            {
                o += first ? "" : ",";
                first = false;
                o += s;
            }
        o += "]";
        response out;
        out.status = 200;
        out.headers.emplace_back("Content-Type", "application/json");
        out.headers.emplace_back("Cache-Control", "no-store");
        out.body = std::move(o);
        send_response(cc, std::move(out));
    };
    if (!g->left)
    {
        finish();
        return;
    }
    for (size_t i = 0; i < g->ps.size(); ++i)
        m_store.stat_object(g->ps[i].bucket, g->ps[i].key, [g, i, finish](st s, const object_meta& m)
        {
            const position& p = g->ps[i];
            if (s == st::ok && m.etag() == p.etag)
            {
                std::string o = "{\"bucket\":";
                socketley::json::quote_into(o, p.bucket);
                o += ",\"key\":";
                socketley::json::quote_into(o, p.key);
                o += ",\"t\":" + num(p.t) + ",\"d\":" + num(p.d) + ",\"at\":" + std::to_string(p.at) +
                     ",\"size\":" + std::to_string(m.size) + ",\"type\":";
                socketley::json::quote_into(o, m.content_type.str());
                o += "}";
                g->out[i] = std::move(o);
            }
            if (--g->left == 0)
                finish();
        });
}

void storage_run::ui_body(const std::shared_ptr<conn>& c)
{
    if (c->req.key == "usage")
        ui_usage_body(c);
    else if (c->req.key == "access")
        ui_access_body(c);
    else if (c->req.key == "library")
        ui_library_body(c);
    else if (c->req.key == "git")
        ui_git_body(c);
    else if (c->req.key == "iam")
        ui_iam_body(c);
    else if (c->req.key == "invite")
        ui_invite_body(c);
    else if (c->req.key == "notifications")
        ui_inbox_body(c);
    else
        ui_progress_body(c);
}

void storage_run::ui_progress_body(const std::shared_ptr<conn>& c)
{
    if (c->anonymous)
    {
        app_reply(c, 204, {});
        return;
    }
    jvalue req;
    if (!json_reader(c->body).document(req))
    {
        app_reply(c, 400, "The body is a JSON object: bucket, key, t and d.\n");
        return;
    }
    position p;
    p.bucket = str_of(req, "bucket");
    p.key    = str_of(req, "key");
    p.t      = num_of(req, "t");
    p.d      = num_of(req, "d");
    if (p.bucket.empty() || p.key.empty() || !(p.d >= 0) || !std::isfinite(p.d) || p.t > p.d + 1)
    {
        app_reply(c, 400, "A position names a bucket and a key, and lies within the film's length.\n");
        return;
    }
    // A user keeps positions only in what it may read, and the version it watched is the one there now.
    if (!app_allowed(c, "GET", p.bucket, p.key))
    {
        app_reply(c, 403, "You may not read that.\n");
        return;
    }
    const std::string who = c->user ? c->user->id : c->principal;
    std::weak_ptr<conn> weak = c;
    const std::string bucket = p.bucket, key = p.key;
    m_store.stat_object(bucket, key, [this, weak, who, p = std::move(p)](st s, const object_meta& m) mutable
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        // A position is forgotten even when its film is gone.
        if (s != st::ok && p.t >= 0)
        {
            app_reply(cc, 404, "No such object.\n");
            return;
        }
        if (s == st::ok)
            p.etag = m.etag();
        p.at = wall::now_ms();
        const std::string dir = m_store.options().dir + "/.ui";
        if ((::mkdir(dir.c_str(), 0700) < 0 && errno != EEXIST) ||
            (::mkdir((dir + "/progress").c_str(), 0700) < 0 && errno != EEXIST))
        {
            app_reply(cc, 500, "The positions' folder cannot be made.\n");
            return;
        }
        const std::string path = dir + "/progress/" + sha256_hex(who).substr(0, 32) + ".json";
        const int fd = ::open((path + ".lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd < 0 || ::flock(fd, LOCK_EX) < 0)
        {
            if (fd >= 0)
                ::close(fd);
            app_reply(cc, 500, "The positions could not be locked.\n");
            return;
        }
        std::vector<position> ps = read_positions(path);
        std::erase_if(ps, [&p](const position& x) { return x.bucket == p.bucket && x.key == p.key; });
        if (p.t >= 0)
            ps.push_back(std::move(p));
        std::sort(ps.begin(), ps.end(), [](const position& a, const position& b) { return a.at > b.at; });
        if (ps.size() > progress_max)
            ps.resize(progress_max);
        const bool ok = replace_file(path, positions_json(ps), durability::none);
        ::flock(fd, LOCK_UN);
        ::close(fd);
        app_reply(cc, ok ? 204 : 500, ok ? std::string{} : "The position could not be kept.\n");
    });
}

// GET ?bucket= says whether a library makes a web copy of every film put into it, and whether the user may change that;
// POST {bucket, web_copies} changes it, as the library's tag socketley:web-copies, for whoever may change its tags.
void storage_run::ui_library(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    if (r.method != "GET" && r.method != "POST")
    {
        app_reply(c, 405, "A library's settings are read with GET and changed with POST.\n");
        return;
    }
    if (!app_login(c, "socketley"))
        return;
    if (r.method == "POST")
    {
        if (r.chunked || (r.has_content_length && r.content_length > 16 * 1024))
        {
            r.keep_alive = false;
            app_reply(c, 413, "Request body too large.\n");
            return;
        }
        collect_body(c, 16 * 1024);
        return;
    }
    const std::string bucket(r.get_query("bucket"));
    if (!m_store.has_bucket(bucket))
    {
        app_reply(c, 404, "No such bucket.\n");
        return;
    }
    if (!app_allowed(c, "GET", bucket, {}, "tagging"))
    {
        app_reply(c, 403, "Only who may read the library's tags sees its settings.\n");
        return;
    }
    std::string o = "{\"bucket\":";
    socketley::json::quote_into(o, bucket);
    o += makes_web_copies(bucket) ? ",\"web_copies\":true" : ",\"web_copies\":false";
    o += app_allowed(c, "PUT", bucket, {}, "tagging") ? ",\"may_change\":true}" : ",\"may_change\":false}";
    app_reply(c, 200, std::move(o), "application/json");
}

void storage_run::ui_library_body(const std::shared_ptr<conn>& c)
{
    jvalue req;
    const jvalue* on = nullptr;
    if (!json_reader(c->body).document(req) || !(on = member(req, "web_copies")) || on->k != jvalue::kind::boolean)
    {
        app_reply(c, 400, "The body is a JSON object: bucket and web_copies, true or false.\n");
        return;
    }
    const std::string bucket = str_of(req, "bucket");
    if (!m_store.has_bucket(bucket))
    {
        app_reply(c, 404, "No such bucket.\n");
        return;
    }
    if (!app_allowed(c, "PUT", bucket, {}, "tagging"))
    {
        app_reply(c, 403, "Only who may change the library's tags changes its settings.\n");
        return;
    }
    // The library's other tags as they are, and this one set or taken away.
    tag_set tags;
    s3_error err;
    if (const auto xml = m_store.bucket_tagging(bucket); xml && !parse_tagging_xml(*xml, tags, err, max_bucket_tags))
    {
        app_reply(c, 500, "The library's tags could not be read, so they are left as they are.\n");
        return;
    }
    std::erase_if(tags, [](const auto& t) { return t.first == "socketley:web-copies"; });
    if (on->b)
        tags.emplace_back("socketley:web-copies", "on");
    store_doc(c, bucket_doc::tagging, bucket, tags.empty() ? std::string() : tagging_xml(tags), 204);
}

// GET ?bucket= says who else may read or write a library, as the statements the interface wrote into its policy say;
// POST {bucket, user, access: read | write | none} changes that for one user. Both are its owner's, or whoever may read
// and write the bucket's policy; the statements are named by their Sid, and the rest of the policy is kept.
void storage_run::ui_access(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    if (r.method != "GET" && r.method != "POST")
    {
        app_reply(c, 405, "Access is read with GET and changed with POST.\n");
        return;
    }
    if (!app_login(c, "socketley"))
        return;
    if (r.method == "POST")
    {
        if (r.chunked || (r.has_content_length && r.content_length > 16 * 1024))
        {
            r.keep_alive = false;
            app_reply(c, 413, "Request body too large.\n");
            return;
        }
        collect_body(c, 16 * 1024);
        return;
    }
    const std::string bucket(r.get_query("bucket"));
    if (!m_store.has_bucket(bucket))
    {
        app_reply(c, 404, "No such bucket.\n");
        return;
    }
    if (!app_allowed(c, "GET", bucket, {}, "policy"))
    {
        app_reply(c, 403, "Only who may read the library's policy sees who it is shared with.\n");
        return;
    }
    std::string o = "{\"bucket\":";
    socketley::json::quote_into(o, bucket);
    o += ",\"owner\":";
    socketley::json::quote_into(o, owner_of(bucket));
    o += ",\"grants\":[";
    bool first = true;
    jvalue root;
    if (const bucket_policy* p = m_store.policy(bucket); p && json_reader(p->text()).document(root))
        if (const jvalue* st = member(root, "Statement"))
        {
            const auto one = [&](const jvalue& x)
            {
                const std::string sid = str_of(x, "Sid");
                const size_t colon = sid.find(':');
                if (!sid.starts_with(ui_sid) || colon == std::string::npos)
                    return;
                o += first ? "{\"user\":" : ",{\"user\":";
                first = false;
                socketley::json::quote_into(o, sid.substr(colon + 1));
                o += ",\"access\":";
                socketley::json::quote_into(o, sid.substr(ui_sid.size(), colon - ui_sid.size()));
                o += "}";
            };
            if (st->k == jvalue::kind::array)
                for (const jvalue& x : st->items)
                    one(x);
            else if (st->k == jvalue::kind::object)
                one(*st);
        }
    o += "]}";
    app_reply(c, 200, std::move(o), "application/json");
}

void storage_run::ui_access_body(const std::shared_ptr<conn>& c)
{
    jvalue req;
    if (!json_reader(c->body).document(req))
    {
        app_reply(c, 400, "The body is a JSON object: bucket, user and access.\n");
        return;
    }
    const std::string bucket = str_of(req, "bucket"), user = str_of(req, "user"), access = str_of(req, "access");
    if (access != "read" && access != "write" && access != "none")
    {
        app_reply(c, 400, "Access is read, write or none.\n");
        return;
    }
    if (!m_store.has_bucket(bucket))
    {
        app_reply(c, 404, "No such bucket.\n");
        return;
    }
    if (!app_allowed(c, "PUT", bucket, {}, "policy"))
    {
        app_reply(c, 403, "Only who may change the library's policy shares it.\n");
        return;
    }
    if (user.empty() || user.size() > 127 || user.find_first_of(" /:=,*?\"") != std::string::npos ||
        !m_auth->has_user(user))
    {
        app_reply(c, 404, "No such user.\n");
        return;
    }
    if (user == owner_of(bucket))
    {
        app_reply(c, 400, "The library is that user's own.\n");
        return;
    }
    // The policy as it is, without this user's statements of ours, and with the one asked for.
    jvalue root;
    std::vector<std::string> statements;
    std::string head;
    const bucket_policy* current = m_store.policy(bucket);
    if (current && !json_reader(current->text()).document(root))
    {
        app_reply(c, 500, "The library's policy could not be read, so it is left as it is.\n");
        return;
    }
    if (current)
        for (const auto& [k, v] : root.members)
        {
            if (k != "Statement")
            {
                if (k == "Version")
                    continue;
                head += ",";
                socketley::json::quote_into(head, k);
                head += ":";
                json::write_into(head, v);
                continue;
            }
            const auto keep = [&](const jvalue& x)
            {
                const std::string sid = str_of(x, "Sid");
                if (sid.starts_with(ui_sid) && sid.ends_with(":" + user))
                    return;
                std::string t;
                json::write_into(t, x);
                statements.push_back(std::move(t));
            };
            if (v.k == jvalue::kind::array)
                for (const jvalue& x : v.items)
                    keep(x);
            else if (v.k == jvalue::kind::object)
                keep(v);
        }
    if (access != "none")
        statements.push_back(ui_statement(bucket, user, access == "write"));
    std::string text;
    if (!statements.empty())
    {
        text = "{\"Version\":\"2012-10-17\"" + head + ",\"Statement\":[";
        for (size_t i = 0; i < statements.size(); ++i)
            text += (i ? "," : "") + statements[i];
        text += "]}";
        bucket_policy checked;
        s3_error err;
        if (!bucket_policy::compile(text, bucket, checked, err))
        {
            app_reply(c, 400, "The policy would not be one: " + err.message + "\n");
            return;
        }
    }
    if (access != "none")
    {
        const std::string by = c->user ? c->user->id : c->principal;
        inbox_add(user, "library", by + " shared " + bucket + " with you",
                  access == "write" ? "You can view and change what is in it." : "You can view what is in it.",
                  "#/" + bucket + "/");
    }
    store_doc(c, bucket_doc::policy, bucket, std::move(text), 204);
}

// GET ?q=<text>[&bucket=<name>] lists the files and folders whose own name holds the text, ignoring the case of ASCII
// letters, in every library the user lists or the one named: folders first, at most 200, each file only where the user
// may read it. A library every shard's name index answers for is searched there, each shard its own keys, and merged
// in key order; any other is listed whole, up to the bound an application lists to, one after the other.

// What a file is, for the search's type facet: by its content type, else by its name's extension.
std::string search_family(std::string_view type, std::string_view key)
{
    const std::string_view major = type.substr(0, type.find('/'));
    if (major == "image" || major == "video" || major == "audio")
        return std::string(major);
    if (type == "application/pdf")
        return "pdf";
    if (major == "text")
        return "text";
    const size_t dot = key.rfind('.');
    std::string ext(dot == std::string_view::npos ? std::string_view() : key.substr(dot + 1));
    for (char& ch : ext)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    static const std::pair<std::string_view, std::string_view> by_ext[] = {
        {"jpg", "image"}, {"jpeg", "image"}, {"png", "image"}, {"gif", "image"}, {"webp", "image"}, {"heic", "image"},
        {"mp4", "video"}, {"mov", "video"}, {"mkv", "video"}, {"webm", "video"}, {"mp3", "audio"}, {"flac", "audio"},
        {"wav", "audio"}, {"m4a", "audio"}, {"pdf", "pdf"}, {"txt", "text"}, {"md", "text"}, {"csv", "text"},
        {"zip", "archive"}, {"tar", "archive"}, {"gz", "archive"}, {"7z", "archive"}, {"doc", "document"},
        {"docx", "document"}, {"odt", "document"}, {"xls", "document"}, {"xlsx", "document"}, {"pptx", "document"}};
    for (const auto& [e, f] : by_ext)
        if (ext == e)
            return std::string(f);
    return "other";
}

namespace
{

// Where the folded text stands in a key's last name, as byte ranges of the key, for the hit's highlighting.
std::string match_ranges(std::string_view key, std::string_view q)
{
    std::string out = "[";
    if (q.empty())
        return out + "]";
    const size_t slash = key.size() > 1 ? key.substr(0, key.size() - 1).rfind('/') : std::string_view::npos;
    const size_t from = slash == std::string_view::npos ? 0 : slash + 1;
    std::string folded(key);
    for (char& ch : folded)
        if (ch >= 'A' && ch <= 'Z')
            ch = static_cast<char>(ch - 'A' + 'a');
    for (size_t at = folded.find(q, from); at != std::string::npos; at = folded.find(q, at + q.size()))
        out += (out.size() > 1 ? ",[" : "[") + std::to_string(at) + "," + std::to_string(at + q.size()) + "]";
    return out + "]";
}

}   // namespace

void storage_run::ui_search(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    if (r.method != "GET")
    {
        app_reply(c, 405, "Search with GET.\n");
        return;
    }
    if (!app_login(c, "socketley"))
        return;
    const auto fold = [](std::string_view s)
    {
        std::string o(s);
        for (char& ch : o)
            if (ch >= 'A' && ch <= 'Z')
                ch = static_cast<char>(ch - 'A' + 'a');
        return o;
    };
    const std::string q = fold(r.get_query("q"));
    if (q.size() < 2 || q.size() > 200)
    {
        app_reply(c, 400, "Search for two characters or more.\n");
        return;
    }
    if (r.has_query("versions"))
    {
        std::vector<std::string> buckets;
        const std::string only(r.get_query("bucket"));
        for (const bucket_info& b : m_store.buckets())
            if ((only.empty() || b.name == only) && lists_bucket(c, b))
                buckets.push_back(b.name);
        ui_search_versions(c, q, std::move(buckets));
        return;
    }
    struct hunt
    {
        std::vector<std::string> buckets;
        size_t      at{0};
        std::string q;
        std::string folders, files;
        size_t      found{0};
        bool        more{false};
        std::set<std::string> seen;
        std::function<void()> step;
        // Each shard's hits per bucket, from the name indexes; a shard that did not answer leaves every bucket listed.
        std::vector<std::vector<name_hits>> answers;
        bool        unanswered{false};
        size_t      waiting{0};
        // Facets over the files found and checked: each counted where the other one's filter lets it, so a type
        // chosen still shows the other types (and ages) to choose.
        std::string type_filter, age_filter;
        std::map<std::string, size_t> types, ages;
        int64_t     now_ms{0};
    };
    auto h = std::make_shared<hunt>();
    h->q = q;
    h->type_filter = std::string(r.get_query("type"));
    h->age_filter = std::string(r.get_query("modified"));
    h->now_ms = socketley::wall::now_ms();
    const std::string only(r.get_query("bucket"));
    for (const bucket_info& b : m_store.buckets())
        if ((only.empty() || b.name == only) && lists_bucket(c, b))
            h->buckets.push_back(b.name);
    constexpr size_t limit = 200;
    const auto add_folder = [](hunt& h, const std::string& bucket, std::string_view path)
    {
        // A folder has no type nor age, so a facet chosen leaves the folders out.
        if (!h.type_filter.empty() || !h.age_filter.empty())
            return;
        if (!h.seen.insert(bucket + "/" + std::string(path)).second)
            return;
        h.folders += h.folders.empty() ? "{\"bucket\":" : ",{\"bucket\":";
        socketley::json::quote_into(h.folders, bucket);
        h.folders += ",\"key\":";
        socketley::json::quote_into(h.folders, path);
        h.folders += ",\"dir\":true,\"match\":" + match_ranges(path, h.q) + "}";
        ++h.found;
    };
    const auto add_file = [](hunt& h, const std::string& bucket, const std::string& key, const object_meta& m)
    {
        const std::string type = search_family(m.content_type.str(), key);
        const int64_t age = h.now_ms - static_cast<int64_t>(m.mtime_ms);
        const char* when = age < 86400000LL ? "day" : age < 7 * 86400000LL ? "week" : age < 31 * 86400000LL ? "month"
                         : age < 366 * 86400000LL ? "year" : "older";
        const bool type_ok = h.type_filter.empty() || h.type_filter == type;
        const bool age_ok = h.age_filter.empty() || h.age_filter == when;
        if (age_ok)
            ++h.types[type];
        if (type_ok)
            ++h.ages[when];
        if (!type_ok || !age_ok)
            return;
        h.files += h.files.empty() ? "{\"bucket\":" : ",{\"bucket\":";
        socketley::json::quote_into(h.files, bucket);
        h.files += ",\"key\":";
        socketley::json::quote_into(h.files, key);
        h.files += ",\"size\":" + std::to_string(m.size) + ",\"modified\":" + std::to_string(m.mtime_ms) + ",\"type\":";
        socketley::json::quote_into(h.files, m.content_type.str());
        h.files += ",\"match\":" + match_ranges(key, h.q) + "}";
        ++h.found;
    };
    // Bucket `i`'s hits from every shard's index, merged in key order as one listing gives them, or false where a
    // shard's index does not answer for it.
    const auto from_index = [this, limit, add_folder, add_file](hunt& h, const std::shared_ptr<conn>& cc, size_t i)
    {
        if (h.unanswered || h.answers.size() != std::max<uint32_t>(m_store.shards(), 1))
            return false;
        for (const auto& a : h.answers)
            if (!a[i].ready)
                return false;
        const std::string& bucket = h.buckets[i];
        struct cursor
        {
            const list_page* p;
            size_t o{0}, f{0};
            bool done() const { return o == p->objects.size() && f == p->prefixes.size(); }
            // A folder before a file of the same name cannot be, since a file's name never ends in '/'.
            bool folder() const { return o == p->objects.size() || (f < p->prefixes.size() && p->prefixes[f] < p->objects[o].key); }
            const std::string& name() const { return folder() ? p->prefixes[f] : p->objects[o].key; }
        };
        std::vector<cursor> cs;
        for (const auto& a : h.answers)
            cs.push_back({&a[i].page});
        m_names.note_answered();
        while (h.found < limit)
        {
            cursor* next = nullptr;
            bool cut = false;
            for (cursor& k : cs)
                if (k.done())
                    cut = cut || k.p->truncated;
                else if (!next || k.name() < next->name())
                    next = &k;
            // A shard that had more than it said may hold the next name, so the bucket ends here.
            if (cut || !next)
            {
                h.more = h.more || cut;
                break;
            }
            if (next->folder())
                add_folder(h, bucket, next->p->prefixes[next->f++]);
            else
            {
                const list_entry& e = next->p->objects[next->o++];
                if (app_allowed(cc, "GET", bucket, e.key, {}, &e.meta))
                    add_file(h, bucket, e.key, e.meta);
            }
        }
        return true;
    };
    std::weak_ptr<conn> weak = c;
    // The step holds the hunt weakly, and each listing's answer strongly, so the hunt lives exactly as long as a listing
    // is out for it.
    h->step = [this, weak, wh = std::weak_ptr<hunt>(h), fold, limit, add_folder, add_file, from_index]()
    {
        auto h = wh.lock();
        auto cc = weak.lock();
        if (!h || !cc || cc->dead)
            return;
        while (h->at < h->buckets.size() && h->found < limit && from_index(*h, cc, h->at))
            ++h->at;
        if (h->at == h->buckets.size() || h->found >= limit)
        {
            std::string o = "{\"results\":[" + h->folders;
            if (!h->folders.empty() && !h->files.empty())
                o += ",";
            o += h->files + "],\"facets\":{\"type\":{";
            bool first = true;
            for (const auto& [k, n] : h->types)
            {
                o += first ? "" : ",";
                first = false;
                socketley::json::quote_into(o, k);
                o += ":" + std::to_string(n);
            }
            o += "},\"modified\":{";
            first = true;
            for (const auto& [k, n] : h->ages)
            {
                o += first ? "" : ",";
                first = false;
                socketley::json::quote_into(o, k);
                o += ":" + std::to_string(n);
            }
            o += "}},\"more\":";
            o += h->more || h->found >= limit ? "true}" : "false}";
            app_reply(cc, 200, std::move(o), "application/json");
            return;
        }
        const std::string bucket = h->buckets[h->at++];
        app_list(bucket, list_query{}, [this, weak, h, fold, limit, bucket, add_folder, add_file](st s, list_page p)
        {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (s == st::ok)
            {
                h->more = h->more || p.truncated;
                std::string_view prev;
                for (const list_entry& e : p.objects)
                {
                    if (h->found >= limit)
                        break;
                    // Each folder on the way to the key, once, where its own name holds the text. The keys come in
                    // order, so the folders this one shares with the last were judged with it, and only those past their
                    // common part are read: every folder of every key, built before it was tested, cost a key of 500
                    // folders 250 KB of copies.
                    const std::string_view key = e.key;
                    size_t common = 0;
                    while (common < key.size() && common < prev.size() && key[common] == prev[common])
                        ++common;
                    prev = key;
                    const size_t shared = key.substr(0, common).rfind('/');
                    size_t from = shared == std::string_view::npos ? 0 : shared + 1;
                    for (size_t slash = e.key.find('/', from); slash != std::string::npos; slash = e.key.find('/', from))
                    {
                        const std::string_view name = std::string_view(e.key).substr(from, slash - from);
                        if (h->found < limit && fold(name).find(h->q) != std::string::npos)
                            add_folder(*h, bucket, std::string_view(e.key).substr(0, slash + 1));
                        from = slash + 1;
                    }
                    const std::string_view name = std::string_view(e.key).substr(from);
                    if (name.empty() || fold(name).find(h->q) == std::string::npos ||
                        !app_allowed(cc, "GET", bucket, e.key, {}, &e.meta))
                        continue;
                    add_file(*h, bucket, e.key, e.meta);
                }
            }
            h->step();
        });
    };
    if (!m_names.enabled() || h->buckets.empty())
    {
        h->step();
        return;
    }
    // Every shard's hits first, this one's among them; the step then takes each bucket from them or lists it.
    const std::string ask = name_index::encode_query(q, limit, h->buckets);
    h->waiting = 2;
    const auto one = [h](bool ok, std::string_view reply)
    {
        std::vector<name_hits> got;
        if (ok && name_index::decode_answer(reply, h->buckets.size(), got))
            h->answers.push_back(std::move(got));
        else
            h->unanswered = true;
    };
    const auto all_in = [h]()
    {
        if (--h->waiting == 0)
            h->step();
    };
    m_names.answer(ask, [one, all_in](std::string a)
    {
        one(!a.empty(), a);
        all_in();
    });
    m_node.search_each(ask, [one](uint32_t, bool ok, std::string_view reply) { one(ok, reply); }, all_in);
}

void storage_run::ui_search_versions(const std::shared_ptr<conn>& c, std::string q, std::vector<std::string> buckets)
{
    // Each bucket's versions a page at a time, every shard's through the node, until 200 are found.
    struct hunt
    {
        std::string q;
        std::vector<std::string> buckets;
        size_t at{0};
        version_query vq;
        std::string out;
        size_t found{0};
        bool more{false};
        std::function<void()> step;
    };
    constexpr size_t limit = 200;
    auto h = std::make_shared<hunt>();
    h->q = std::move(q);
    h->buckets = std::move(buckets);
    std::weak_ptr<conn> weak = c;
    h->step = [this, weak, wh = std::weak_ptr<hunt>(h), limit]() {
        auto h = wh.lock();
        auto cc = weak.lock();
        if (!h || !cc || cc->dead)
            return;
        if (h->at >= h->buckets.size() || h->found >= limit)
        {
            app_reply(cc, 200,
                      "{\"results\":[" + h->out + "],\"more\":" + (h->more || h->found >= limit ? "true" : "false") + "}",
                      "application/json");
            return;
        }
        const std::string bucket = h->buckets[h->at];
        h->vq.max_keys = 1000;
        m_node.list_versions(bucket, h->vq, [this, weak, h, bucket, limit](st s, version_page p) {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (s == st::ok)
                for (const version_item& it : p.items)
                {
                    if (h->found >= limit)
                    {
                        h->more = true;
                        break;
                    }
                    if (it.prefix)
                        continue;
                    const size_t slash = it.key.rfind('/');
                    std::string name = it.key.substr(slash == std::string::npos ? 0 : slash + 1);
                    for (char& ch : name)
                        if (ch >= 'A' && ch <= 'Z')
                            ch = static_cast<char>(ch - 'A' + 'a');
                    if (name.find(h->q) == std::string::npos || !app_allowed(cc, "GET", bucket, it.key, {}, &it.meta))
                        continue;
                    h->out += h->out.empty() ? "{\"bucket\":" : ",{\"bucket\":";
                    socketley::json::quote_into(h->out, bucket);
                    h->out += ",\"key\":";
                    socketley::json::quote_into(h->out, it.key);
                    h->out += ",\"version\":";
                    socketley::json::quote_into(h->out, version_id_of(it.meta));
                    h->out += std::string(",\"latest\":") + (it.latest ? "true" : "false") +
                              ",\"deleted\":" + (is_delete_marker(it.meta) ? "true" : "false") +
                              ",\"size\":" + std::to_string(it.meta.size) +
                              ",\"modified\":" + std::to_string(it.meta.mtime_ms) + ",\"type\":";
                    socketley::json::quote_into(h->out, it.meta.content_type.str());
                    h->out += ",\"match\":" + match_ranges(it.key, h->q) + "}";
                    ++h->found;
                }
            // The next page of this bucket where it had more, else the next bucket.
            if (s == st::ok && p.truncated && !p.items.empty() && h->found < limit)
            {
                h->vq.key_marker = p.items.back().key;
                h->vq.version_marker = std::string(version_id_of(p.items.back().meta));
            }
            else
            {
                h->vq = version_query{};
                ++h->at;
            }
            h->step();
        });
    };
    h->step();
}

// GET lists every library the user lists with its owner, its bytes and objects (summed from its listing, which
// every shard's keys are in, and kept a minute), whether it is shared with the user, and its quota; the user's own
// quota over the libraries it owns; and whether the user is an admin. POST {bucket, max_bytes, max_objects} sets a
// library's quota, 0 for none, an admin's alone as ?quota is.
void storage_run::ui_usage(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    if (r.method != "GET" && r.method != "POST")
    {
        app_reply(c, 405, "Usage is read with GET and a quota set with POST.\n");
        return;
    }
    if (!app_login(c, "socketley"))
        return;
    if (r.method == "POST")
    {
        if (c->user && !c->user->admin)
        {
            app_reply(c, 403, "Only an admin sets a quota.\n");
            return;
        }
        if (r.chunked || (r.has_content_length && r.content_length > 16 * 1024))
        {
            r.keep_alive = false;
            app_reply(c, 413, "Request body too large.\n");
            return;
        }
        collect_body(c, 16 * 1024);
        return;
    }
    struct tally
    {
        std::vector<bucket_info> buckets;
        size_t at{0};
        std::function<void()> step;
    };
    auto t = std::make_shared<tally>();
    for (const bucket_info& b : m_store.buckets())
        if (lists_bucket(c, b))
            t->buckets.push_back(b);
    std::weak_ptr<conn> weak = c;
    t->step = [this, weak, wt = std::weak_ptr<tally>(t)]()
    {
        auto t = wt.lock();
        auto cc = weak.lock();
        if (!t || !cc || cc->dead)
            return;
        const auto now = std::chrono::steady_clock::now();
        // The next library not counted within the minute is listed; the answer is made once all are.
        while (t->at < t->buckets.size())
        {
            const std::string& name = t->buckets[t->at].name;
            auto it = m_usage.find(name);
            if (it != m_usage.end() && now - it->second.at < std::chrono::seconds(60))
            {
                ++t->at;
                continue;
            }
            app_list(name, list_query{}, [this, t, name](st s, list_page p)
            {
                usage_count u;
                u.at = std::chrono::steady_clock::now();
                u.partial = s != st::ok || p.truncated;
                for (const list_entry& e : p.objects)
                {
                    u.bytes += e.meta.size;
                    ++u.objects;
                }
                m_usage[name] = u;
                ++t->at;
                t->step();
            });
            return;
        }
        const user_identity* u = cc->user.get();
        const std::string me = u ? u->id : std::string(default_owner);
        std::string o = "{\"admin\":";
        o += !u || u->admin ? "true" : "false";
        o += ",\"user\":";
        socketley::json::quote_into(o, u ? u->id : std::string{});
        o += ",\"user_max_bytes\":" + std::to_string(u ? m_auth->max_bytes_of(u->id) : 0) + ",\"libraries\":[";
        bool first = true;
        for (const bucket_info& b : t->buckets)
        {
            const usage_count& n = m_usage[b.name];
            const std::string owner = b.owner.empty() ? std::string(default_owner) : b.owner;
            o += first ? "{\"bucket\":" : ",{\"bucket\":";
            first = false;
            socketley::json::quote_into(o, b.name);
            o += ",\"owner\":";
            socketley::json::quote_into(o, owner);
            o += owner == me ? ",\"shared\":false" : ",\"shared\":true";
            o += ",\"bytes\":" + std::to_string(n.bytes) + ",\"objects\":" + std::to_string(n.objects);
            o += n.partial ? ",\"partial\":true" : ",\"partial\":false";
            if (const auto q = m_store.bucket_quota_of(b.name))
                o += ",\"max_bytes\":" + std::to_string(q->max_bytes) + ",\"max_objects\":" + std::to_string(q->max_objects);
            o += "}";
        }
        o += "]}";
        app_reply(cc, 200, std::move(o), "application/json");
    };
    t->step();
}

void storage_run::ui_usage_body(const std::shared_ptr<conn>& c)
{
    jvalue req;
    if (!json_reader(c->body).document(req))
    {
        app_reply(c, 400, "The body is a JSON object: bucket, max_bytes and max_objects.\n");
        return;
    }
    const std::string bucket = str_of(req, "bucket");
    const double mb = num_of(req, "max_bytes"), mo = num_of(req, "max_objects");
    if (!m_store.has_bucket(bucket))
    {
        app_reply(c, 404, "No such bucket.\n");
        return;
    }
    // Below 2^63 as well, which a uint64 holds exactly; a double past it has no integer to become.
    if (!(mb >= 0) || !(mo >= 0) || !(mb < 9.2e18) || !(mo < 9.2e18))
    {
        app_reply(c, 400, "A quota is 0 or more, and less than 2^63.\n");
        return;
    }
    std::string xml;
    if (mb > 0 || mo > 0)
    {
        xml = "<BucketQuota>";
        if (mb > 0)
            xml += "<MaxBytes>" + std::to_string(static_cast<uint64_t>(mb)) + "</MaxBytes>";
        if (mo > 0)
            xml += "<MaxObjects>" + std::to_string(static_cast<uint64_t>(mo)) + "</MaxObjects>";
        xml += "</BucketQuota>";
    }
    store_doc(c, bucket_doc::quota, bucket, std::move(xml), 204);
}

// GET ?bucket=&prefix= says when and where the photos directly in a folder were taken: each JPEG, TIFF or HEIF the
// user may read, its first 64 KiB read for its EXIF, and a HEIF's Exif item read where it lies further in. An object
// stored encrypted, compressed or in a tier is left out, as is all past the folder's first thousand keys.
void storage_run::ui_taken(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    if (r.method != "GET")
    {
        app_reply(c, 405, "Ask with GET.\n");
        return;
    }
    if (!app_login(c, "socketley"))
        return;
    const std::string bucket(r.get_query("bucket")), prefix(r.get_query("prefix"));
    if (bucket.empty() || (!prefix.empty() && prefix.back() != '/'))
    {
        app_reply(c, 400, "Name a bucket, and a folder ending in '/'.\n");
        return;
    }
    if (!app_lists(c, bucket, prefix, true))
    {
        app_reply(c, 403, "Access denied.\n");
        return;
    }
    list_query q;
    q.prefix    = prefix;
    q.delimiter = "/";
    q.max_keys  = 1000;
    std::weak_ptr<conn> weak = c;
    app_list(bucket, std::move(q), [this, weak, bucket](st s, list_page p)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (s != st::ok)
        {
            app_reply(cc, s == st::no_such_bucket ? 404 : 500, "The folder could not be listed.\n");
            return;
        }
        struct gather
        {
            std::vector<std::pair<std::string, std::string>> todo;
            std::string out;
            size_t      at{0}, left{0};
            bool        more{false}, answered{false};
        };
        auto g = std::make_shared<gather>();
        g->more = p.truncated;
        auto add = [g](const std::string& key, const photo_facts& f)
        {
            if (f.taken.empty() && !f.located)
                return;
            g->out += g->out.empty() ? "{\"key\":" : ",{\"key\":";
            socketley::json::quote_into(g->out, key);
            if (!f.taken.empty())
            {
                g->out += ",\"taken\":";
                socketley::json::quote_into(g->out, f.taken);
            }
            if (f.located)
            {
                char buf[64];
                std::snprintf(buf, sizeof buf, ",\"lat\":%.6f,\"lon\":%.6f", f.lat, f.lon);
                g->out += buf;
            }
            g->out += '}';
        };
        for (const list_entry& e : p.objects)
        {
            const size_t dot = e.key.rfind('.');
            std::string ext = dot == std::string::npos ? std::string{} : e.key.substr(dot + 1);
            for (char& ch : ext)
                ch = static_cast<char>(ch >= 'A' && ch <= 'Z' ? ch - 'A' + 'a' : ch);
            static const std::set<std::string> photos = {"jpg", "jpeg", "jpe", "tif", "tiff", "dng", "heic", "heif", "hif"};
            if (!photos.contains(ext) || is_encrypted(e.meta) || is_compressed(e.meta) || is_tiered(e.meta) ||
                !app_allowed(cc, "GET", bucket, e.key, {}, &e.meta))
                continue;
            const auto it = m_taken.find(bucket + '\n' + e.key + '\n' + e.meta.etag());
            if (it != m_taken.end())
                add(e.key, it->second);
            else
                g->todo.emplace_back(e.key, e.meta.etag());
        }
        auto finish = [this, weak, g]()
        {
            if (g->answered)
                return;
            g->answered = true;
            if (auto c2 = weak.lock(); c2 && !c2->dead)
                app_reply(c2, 200, "{\"photos\":[" + g->out + "],\"more\":" + (g->more ? "true}" : "false}"), "application/json");
        };
        if (g->todo.empty())
        {
            finish();
            return;
        }
        if (m_taken.size() + g->todo.size() > 20000)
            m_taken.clear();
        // Eight read at a time, each answer starting the next, the last answering.
        auto next = std::make_shared<std::function<void()>>();
        *next = [this, g, bucket, add, finish, wn = std::weak_ptr<std::function<void()>>(next)]()
        {
            if (g->at == g->todo.size())
            {
                if (g->left == 0)
                    finish();
                return;
            }
            const auto [key, etag] = g->todo[g->at++];
            ++g->left;
            m_store.open_object(bucket, key, 64 * 1024, [this, g, bucket, key, etag, add, hold = wn.lock()](open_result o)
            {
                auto f = std::make_shared<photo_facts>();
                const int fd = o.fd;
                auto done = [this, g, bucket, key, etag, add, hold, f, fd, status = o.status]()
                {
                    if (fd >= 0)
                        m_loop.close_fd(fd);
                    // A read that failed for lack of a descriptor says nothing about the photo, so it is asked again.
                    if (status != st::io_error)
                        m_taken[bucket + '\n' + key + '\n' + etag] = *f;
                    add(key, *f);
                    --g->left;
                    (*hold)();
                };
                if (o.status == st::ok && o.meta.etag() == etag && !is_encrypted(o.meta) && !is_compressed(o.meta) &&
                    !is_tiered(o.meta))
                {
                    exif_place there;
                    // Compared without the sum, which an offset near 2^64 in the file would wrap past the check.
                    if (!photo_facts_of(o.prefetch, *f, &there) && there.len > 0 && there.len <= (1u << 20) && fd >= 0 &&
                        there.off <= o.meta.size && there.len <= o.meta.size - there.off)
                    {
                        // Read through the ring, since a megabyte read in place held the loop for every photo of a folder.
                        auto item = std::make_shared<std::string>(there.len, '\0');
                        if (m_io.pread(fd, item->data(), static_cast<uint32_t>(item->size()), o.data_off + there.off,
                                       [item, f, done](int64_t r)
                                       {
                                           if (r == static_cast<int64_t>(item->size()))
                                               exif_item_facts(*item, *f);
                                           done();
                                       }))
                            return;
                    }
                }
                done();
            });
        };
        for (int i = 0; i < 8; ++i)
            (*next)();
    });
}

void storage_run::ui_git(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    if (r.method != "GET" && r.method != "POST")
    {
        app_reply(c, 405, "Repositories are listed with GET and changed with POST.\n");
        return;
    }
    if (!app_login(c, "socketley"))
        return;
    if (c->anonymous || !c->user)
    {
        app_reply(c, 403, "Repositories are kept for a user; sign in with a key of your own.\n");
        return;
    }
    if (r.method == "POST")
    {
        if (r.chunked || (r.has_content_length && r.content_length > 16 * 1024))
        {
            r.keep_alive = false;
            app_reply(c, 413, "Request body too large.\n");
            return;
        }
        collect_body(c, 16 * 1024);
        return;
    }
    const std::string& who = c->user->id;
    // With --sync never no runtime pulls a repository, which the page is told rather than left to find out by a
    // repository that never runs.
    const bool pulled = m_git.available() && m_sync_runners != sync_runners::never;
    const std::string why = !m_git.available() ? m_git.unavailable_reason()
                            : pulled             ? std::string()
                                                 : std::string("repositories are pulled by sync runtimes, and this "
                                                               "storage makes none: --sync is never");
    std::string o = "{\"available\":" + std::string(pulled ? "true" : "false") +
                    ",\"why\":" + socketley::json::quote(why) +
                    ",\"token\":" + (m_git.has_token(who) ? "true" : "false") +
                    ",\"runtime\":" + socketley::json::quote(sync_runtime_for(who)) + ",\"repos\":[";
    bool first = true;
    for (const git_mirrors::repo& g : m_git.repos())
    {
        if (g.owner != who && !c->user->admin)
            continue;
        o += std::string(first ? "" : ",") + "{\"id\":" + socketley::json::quote(g.id) + ",\"owner\":" + socketley::json::quote(g.owner) +
             ",\"url\":" + socketley::json::quote(g.url) + ",\"branch\":" + socketley::json::quote(g.branch) +
             ",\"bucket\":" + socketley::json::quote(g.bucket) + ",\"name\":" + socketley::json::quote(g.name) +
             ",\"private\":" + (g.private_repo ? "true" : "false") + ",\"every\":" + socketley::json::quote(g.every) +
             ",\"running\":" + (m_git.running(g.id) ? "true" : "false") + ",\"state\":" + m_git.state_json(g.id) + "}";
        first = false;
    }
    o += "]}";
    app_reply(c, 200, std::move(o), "application/json");
}

void storage_run::ui_iam(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    if (r.method != "POST")
    {
        app_reply(c, 405, "An IAM action is sent with POST.\n");
        return;
    }
    if (!app_login(c, "socketley"))
        return;
    if (c->anonymous || !c->user)
    {
        app_reply(c, 403, "IAM is a user's; sign in first.\n");
        return;
    }
    if (r.chunked || (r.has_content_length && r.content_length > 16 * 1024))
    {
        r.keep_alive = false;
        app_reply(c, 413, "Request body too large.\n");
        return;
    }
    collect_body(c, 16 * 1024);
}

void storage_run::ui_iam_body(const std::shared_ptr<conn>& c)
{
    jvalue req;
    if (!json_reader(c->body).document(req))
    {
        app_reply(c, 400, "The body is a JSON object: Action, and the action's fields as strings.\n");
        return;
    }
    const std::string action = str_of(req, "Action");
    // An invitation is taken without a session, at /~ui/invite.
    if ((!iam_action(action) && !iam_own_action(action)) || action == "socketley:AcceptInvitation")
    {
        app_reply(c, 400, "No IAM action " + action + ".\n");
        return;
    }
    iam_fields f;
    for (const auto& [k, v] : req.members)
        if (k != "Action" && v.k == jvalue::kind::string)
            f.emplace_back(k, v.s);
    auth_verdict v;
    v.principal = c->principal;
    v.user = c->user;
    op_iam(c, f, action, v);
}

void storage_run::ui_users(const std::shared_ptr<conn>& c)
{
    if (c->req.method != "GET" && c->req.method != "HEAD")
    {
        app_reply(c, 405, "Users are listed with GET.\n");
        return;
    }
    if (!app_login(c, "socketley"))
        return;
    if (c->anonymous || !c->user)
    {
        app_reply(c, 403, "Users are listed to a user; sign in first.\n");
        return;
    }
    // ?q= with --idp: the idp's people search, so the share dialog finds an account as its name is typed; what an
    // account may see of others alone: no e-mail, nobody hidden or disabled.
    if (const std::string q(c->req.get_query("q")); !q.empty() && !m_owner.get_idp().empty())
    {
        auto* mgr = m_owner.get_runtime_manager();
        if (!mgr)
        {
            app_reply(c, 503, "The identity provider cannot be asked.\n");
            return;
        }
        if (!m_asker)
            m_asker = std::make_unique<socketley::runtime_asker>(mgr->requests(), std::string(m_owner.get_name()));
        std::string line = q;
        std::replace(line.begin(), line.end(), '\n', ' ');
        // The idp is told who asks, and answers what a user may see of the others, as often as /users lets one search.
        std::string asker = c->user->id;
        std::replace(asker.begin(), asker.end(), '\n', ' ');
        std::weak_ptr<conn> weak = c;
        const bool asked = m_asker->ask(
            m_owner.get_idp(), std::string(socketley::idp::command_marker) + "find-users\n" + line + "\n10\n" + asker,
            [this, weak](request_status st, std::string_view reply) {
                auto cc = weak.lock();
                if (!cc || cc->dead)
                    return;
                if (st == request_status::ok && reply == socketley::idp::people_slow_down)
                {
                    app_reply(cc, 429, "Too many searches of people; wait a minute.\n");
                    return;
                }
                socketley::json::jvalue d;
                if (st != request_status::ok || reply.starts_with("error") ||
                    !socketley::json::json_reader(reply).document(d))
                {
                    app_reply(cc, 502, "The identity provider did not answer.\n");
                    return;
                }
                std::string o = "{\"users\":[";
                bool first = true;
                if (const auto* list = socketley::json::member(d, "users"); list && list->k == socketley::json::jvalue::kind::array)
                    for (const auto& u : list->items)
                    {
                        o += first ? "{\"id\":" : ",{\"id\":";
                        first = false;
                        o += socketley::json::quote(socketley::json::string_of(u, "username"));
                        o += ",\"name\":";
                        o += socketley::json::quote(socketley::json::string_of(u, "name"));
                        o += "}";
                    }
                app_reply(cc, 200, o + "]}", "application/json");
            });
        if (!asked)
            app_reply(c, 503, "The identity provider cannot be asked.\n");
        return;
    }
    iam_state st;
    if (!iam_read(st))
    {
        app_reply(c, 500, "The IAM file could not be read.\n");
        return;
    }
    const bool admin = c->user->admin;
    const int64_t now = wall::now_ms();
    // Each user's key count from one pass over the keys, not one pass per user.
    std::unordered_map<std::string, size_t, string_hash, string_equal> keys_of;
    if (admin)
        for (const auto& [id, k] : st.keys)
            ++keys_of[k.user];
    std::string o = "{\"admin\":";
    o += admin ? "true" : "false";
    o += ",\"users\":[";
    bool first = true;
    for (const auto& u : m_auth->users())
    {
        if (u->cluster)
            continue;
        o += first ? "{\"id\":" : ",{\"id\":";
        first = false;
        o += socketley::json::quote(u->id);
        o += ",\"name\":";
        o += socketley::json::quote(u->display_name);
        if (admin)
        {
            const auto it = st.users.find(u->id);
            const iam_user* iu = it == st.users.end() ? nullptr : &it->second;
            const bool file = m_auth->file_user(u->id);
            const auto counted = keys_of.find(u->id);
            const size_t keys = counted == keys_of.end() ? 0 : counted->second;
            const auto tag = [&](std::string_view k)
            {
                if (!iu)
                    return std::string();
                const auto t = iu->tags.find(std::string(k));
                return t == iu->tags.end() ? std::string() : t->second;
            };
            o += ",\"admin\":";
            o += u->admin ? "true" : "false";
            o += ",\"email\":";
            o += socketley::json::quote(u->email);
            o += ",\"max_bytes\":" + std::to_string(u->max_bytes);
            o += ",\"file\":";
            o += file ? "true" : "false";
            o += ",\"password\":";
            o += iu && !iu->password.empty() ? "true" : "false";
            o += ",\"password_reset\":";
            o += iu && iu->password_reset ? "true" : "false";
            o += ",\"disabled\":";
            o += tag(iam_tag_disabled) == "true" ? "true" : "false";
            o += ",\"keys\":" + std::to_string(keys);
            o += read_inbox(inbox_path(u->id)).show_others ? ",\"show_others\":true" : ",\"show_others\":false";
            o += ",\"libraries\":";
            o += u->admin || file || (iu && iu->policies.inline_docs.count(std::string(iam_libraries_policy))) ? "true" : "false";
            o += ",\"created\":" + std::to_string(iu ? iu->created_ms : 0);
            o += ",\"groups\":[";
            for (size_t i = 0; iu && i < iu->groups.size(); ++i)
            {
                if (i)
                    o += ',';
                o += socketley::json::quote(iu->groups[i]);
            }
            o += ']';
        }
        o += '}';
    }
    o += ']';
    if (admin)
    {
        o += ",\"invites\":[";
        first = true;
        for (const auto& [id, i] : st.invites)
        {
            if (i.expires_ms <= now)
                continue;
            o += first ? "{\"id\":" : ",{\"id\":";
            first = false;
            o += socketley::json::quote(id);
            o += ",\"by\":";
            o += socketley::json::quote(i.by);
            o += ",\"created\":" + std::to_string(i.created_ms) + ",\"expires\":" + std::to_string(i.expires_ms);
            o += ",\"admin\":";
            o += i.admin ? "true" : "false";
            o += ",\"max_bytes\":" + std::to_string(i.max_bytes);
            o += i.libraries ? ",\"libraries\":true}" : ",\"libraries\":false}";
        }
        o += ']';
    }
    o += '}';
    response out;
    out.status = 200;
    out.headers.emplace_back("Content-Type", "application/json");
    out.headers.emplace_back("Cache-Control", "no-store");
    out.body = std::move(o);
    send_response(c, std::move(out));
}

void storage_run::ui_invite(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    if (m_auth->iam_file().empty())
    {
        app_reply(c, 404, "This runtime takes no invitations: it was started without credentials.\n");
        return;
    }
    if (r.method == "POST")
    {
        if (login_barred(c))
            return;
        if (r.chunked || (r.has_content_length && r.content_length > 4096))
        {
            r.keep_alive = false;
            app_reply(c, 413, "Request body too large.\n");
            return;
        }
        collect_body(c, 4096);
        return;
    }
    if (r.method != "GET")
    {
        app_reply(c, 405, "An invitation is read with GET and taken with POST.\n");
        return;
    }
    iam_state st;
    iam_read(st);
    const std::string token(r.get_query("token"));
    const std::string h = sha256_hex(token);
    const auto it = st.invites.find(h.substr(0, 16));
    const bool valid = !token.empty() && it != st.invites.end() && it->second.hash == h && it->second.expires_ms > wall::now_ms();
    std::string o = "{\"valid\":";
    o += valid ? "true" : "false";
    if (valid)
        o += ",\"expires\":" + std::to_string(it->second.expires_ms) + ",\"admin\":" + (it->second.admin ? "true" : "false");
    o += '}';
    response out;
    out.status = 200;
    out.headers.emplace_back("Content-Type", "application/json");
    out.headers.emplace_back("Cache-Control", "no-store");
    out.body = std::move(o);
    send_response(c, std::move(out));
}

void storage_run::ui_invite_body(const std::shared_ptr<conn>& c)
{
    jvalue req;
    if (!json_reader(c->body).document(req))
    {
        app_reply(c, 400, "The body is a JSON object: token, user, password, and a name and an email if wanted.\n");
        return;
    }
    // A token is 190 bits, but a guess is counted as a wrong password is.
    iam_state st;
    iam_read(st);
    const std::string h = sha256_hex(str_of(req, "token"));
    const auto it = st.invites.find(h.substr(0, 16));
    if (it == st.invites.end() || it->second.hash != h)
        login_missed(*c);
    iam_fields f{{"Token", str_of(req, "token")}, {"UserName", str_of(req, "user")}, {"Password", str_of(req, "password")},
                 {"DisplayName", str_of(req, "name")}, {"Email", str_of(req, "email")}};
    op_iam(c, f, "socketley:AcceptInvitation", auth_verdict{}, true);
}

void storage_run::ui_git_body(const std::shared_ptr<conn>& c)
{
    jvalue req;
    if (!json_reader(c->body).document(req))
    {
        app_reply(c, 400, "The body is a JSON object with an action: add, remove, sync, every or token.\n");
        return;
    }
    const std::string& who = c->user->id;
    const std::string action = str_of(req, "action");
    // A repository the user keeps, or any to an admin.
    const auto mine = [&](const std::string& id) {
        for (const git_mirrors::repo& g : m_git.repos())
            if (g.id == id)
                return g.owner == who || c->user->admin;
        return false;
    };
    if (action == "token")
    {
        const std::string token = str_of(req, "token");
        if (token.size() > 512 || token.find_first_of(" \r\n\t") != std::string::npos)
        {
            app_reply(c, 400, "That is no token.\n");
            return;
        }
        if (!m_git.set_token(*m_auth, who, token))
        {
            app_reply(c, 500, "The token could not be kept.\n");
            return;
        }
        app_reply(c, 204);
        return;
    }
    if (action == "add")
    {
        git_mirrors::repo g;
        g.owner = who;
        g.url = str_of(req, "url");
        const std::string branch = str_of(req, "branch");
        if (!branch.empty())
            g.branch = branch;
        const std::string bucket = str_of(req, "bucket");
        g.bucket = bucket.empty() ? git_names::library_for(who) : bucket;
        g.name = str_of(req, "name");
        const jvalue* p = nullptr;
        for (const auto& [k, v] : req.members)
            if (k == "private")
                p = &v;
        g.private_repo = p && p->k == jvalue::kind::boolean && p->b;
        if (const std::string every = str_of(req, "every"); !every.empty())
            g.every = every;
        if (!valid_bucket_name(g.bucket))
        {
            app_reply(c, 400, "A library is a bucket name: lowercase letters, digits, dots and dashes, 3 to 63.\n");
            return;
        }
        // A library that is there is one the user may write; one that is not, the first run makes as the user.
        // Judged where the repository's files go, its folder, which a policy may grant alone.
        const std::string folder = (g.name.empty() ? git_names::name_of(g.url) : g.name) + "/x";
        if (m_store.has_bucket(g.bucket) && !app_allowed(c, "PUT", g.bucket, folder, {}))
        {
            app_reply(c, 403, "You may not write to the library " + g.bucket + ".\n");
            return;
        }
        if (const std::string why = m_git.add(g); !why.empty())
        {
            app_reply(c, 400, why + "\n");
            return;
        }
        // The first run now rather than at the next hour it is due.
        const std::string why = m_git.run_now(g.id);
        arm_sweep();
        app_reply(c, 200, "{\"id\":" + socketley::json::quote(g.id) + ",\"started\":" + (why.empty() ? "true" : "false") +
                              ",\"why\":" + socketley::json::quote(why) + "}",
                  "application/json");
        return;
    }
    const std::string id = str_of(req, "id");
    if (!mine(id))
    {
        app_reply(c, 404, "No such repository.\n");
        return;
    }
    if (action == "remove")
    {
        if (!m_git.remove(id))
        {
            app_reply(c, 500, "The repository could not be removed.\n");
            return;
        }
        app_reply(c, 204);
        return;
    }
    if (action == "every")
    {
        if (!m_git.set_every(id, str_of(req, "every")))
        {
            app_reply(c, 400, "A repository is pulled every day, week or month, or never.\n");
            return;
        }
        arm_sweep();
        app_reply(c, 204);
        return;
    }
    if (action == "sync")
    {
        if (const std::string why = m_git.run_now(id); !why.empty())
        {
            app_reply(c, 409, why + "\n");
            return;
        }
        arm_sweep();
        app_reply(c, 204);
        return;
    }
    app_reply(c, 400, "The action is add, remove, sync, every or token.\n");
}

// The page's stylesheet, which the daemon's dashboard takes for its own look.
std::string_view storage_ui_style()
{
    const size_t from = ui_page.find("<style>") + 7, to = ui_page.find("</style>");
    return ui_page.substr(from, to - from);
}

// The page's helpers -- elements, icons, themes, toasts, menus and dialogs -- which the dashboard takes as its own.
std::string storage_ui_kit()
{
    const auto part = [](std::string_view from, std::string_view to) {
        const size_t a = ui_page.find(from), b = ui_page.find(to, a);
        return std::string(ui_page.substr(a, b - a));
    };
    return part("// ─── helpers", "// ─── state") + part("// ─── toasts, menus, dialogs", "// ─── signing in");
}

}   // namespace socketley::storage
