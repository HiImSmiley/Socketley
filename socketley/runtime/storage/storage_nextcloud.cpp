// What unchanged Nextcloud clients ask of a server (share_P76 6.11), answered by the storage: status.php, OCS's
// capabilities and user, Login Flow v2, remote.php/dav's files on the WebDAV of /~dav/ (whose answers then carry the
// oc: properties and hrefs under the client's root), and chunked uploads v2 made into one file by the file layer.
#include "storage_run.h"
#include "../../shared/util/string_fill.h"

#include <dirent.h>
#include <sys/stat.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <map>
#include <cstring>

#include "nextcloud/nc_api.h"
#include "../../shared/http/dav_xml.h"
#include "s3_names.h"
#include "storage_dav.h"
#include "storage_fs.h"
#include "storage_instance.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/util/settings.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::storage
{

namespace
{

namespace nc = nextcloud;

// A login begun and not polled for within this long is forgotten.
constexpr int64_t login_ttl_secs = 20 * 60;
// Login Flow v2 sign-ins under way at once: each is a file, and beginning one takes no credentials.
constexpr size_t max_pending_logins = 512;

// Whether another sign-in may begin in `dir`: the ones past their time removed first, then fewer than the most.
bool room_for_login(const std::string& dir)
{
    DIR* d = ::opendir(dir.c_str());
    if (!d)
        return true;
    size_t live = 0;
    const int64_t now = socketley::wall::now_sec();
    while (const dirent* e = ::readdir(d))
    {
        if (e->d_name[0] == '.')
            continue;
        const std::string path = dir + "/" + e->d_name;
        struct stat sb{};
        if (::stat(path.c_str(), &sb) == 0 && now - sb.st_mtime > login_ttl_secs)
            ::unlink(path.c_str());
        else
            ++live;
    }
    ::closedir(d);
    return live < max_pending_logins;
}
constexpr std::string_view uploads_folder = ".socketley-uploads/";

bool hex_token(std::string_view t)
{
    return t.size() == 64 && std::all_of(t.begin(), t.end(), [](char ch)
    {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    });
}

// A form's field (application/x-www-form-urlencoded), percent- and plus-decoded; empty when absent.
std::string form_field(std::string_view body, std::string_view name)
{
    for (size_t at = 0; at <= body.size();)
    {
        const size_t amp = std::min(body.find('&', at), body.size());
        const std::string_view pair = body.substr(at, amp - at);
        at = amp + 1;
        const size_t eq = pair.find('=');
        if (pair.substr(0, eq) != name || eq == std::string_view::npos)
            continue;
        std::string out;
        const std::string_view v = pair.substr(eq + 1);
        for (size_t i = 0; i < v.size(); ++i)
        {
            if (v[i] == '+')
                out += ' ';
            else if (v[i] == '%' && i + 2 < v.size())
            {
                unsigned x = 0;
                if (std::from_chars(v.data() + i + 1, v.data() + i + 3, x, 16).ec == std::errc{})
                    out += static_cast<char>(x);
                i += 2;
            }
            else
                out += v[i];
        }
        return out;
    }
    return {};
}

std::string html_escape(std::string_view s)
{
    std::string o;
    for (const char ch : s)
        switch (ch)
        {
            case '<': o += "&lt;"; break;
            case '>': o += "&gt;"; break;
            case '&': o += "&amp;"; break;
            case '"': o += "&quot;"; break;
            default: o += ch;
        }
    return o;
}

std::string login_page(std::string_view action, std::string_view message)
{
    return "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">"
           "<title>Connect to socketley</title><style>body{font-family:system-ui,sans-serif;max-width:24rem;margin:4rem auto;"
           "padding:0 1rem}input{display:block;width:100%;margin:.4rem 0 1rem;padding:.5rem;box-sizing:border-box}"
           "button{padding:.5rem 1rem}</style></head><body><h1>Connect your app</h1><p>" +
           html_escape(message) +
           "</p><form method=\"post\" action=\"" + html_escape(action) +
           "\"><label>Access key or user<input name=\"user\" autocomplete=\"username\"></label>"
           "<label>Secret or password<input name=\"password\" type=\"password\" autocomplete=\"current-password\"></label>"
           "<button type=\"submit\">Grant access</button></form></body></html>";
}

std::string url_encode_name(std::string_view s)
{
    static constexpr char hexd[] = "0123456789ABCDEF";
    std::string o;
    for (const unsigned char ch : s)
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' ||
            ch == '.' || ch == '~')
            o += static_cast<char>(ch);
        else
        {
            o += '%';
            o += hexd[ch >> 4];
            o += hexd[ch & 15];
        }
    return o;
}

}   // namespace

std::string storage_run::nc_base(const std::shared_ptr<conn>& c) const
{
    // The public address is the first --domain's (CLAUDE.md flags), else what the client asked for.
    if (!m_domains.empty())
        return "https://" + m_domains.front();
    const std::string_view fwd = c->req.header("x-forwarded-proto");
    const bool tls = m_tls != nullptr || fwd == "https";
    const std::string_view host = c->req.header("host");
    return std::string(tls ? "https://" : "http://") + std::string(host.empty() ? "localhost" : host);
}

std::string storage_run::nc_login_path(std::string_view token) const
{
    return m_store.options().dir + "/.fs/nc-login/" + std::string(token);
}

bool storage_run::nc_request(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    if (r.vhost)
        return false;
    // A signed S3 request is S3's, whatever its path names.
    const std::string_view auth = r.header("authorization");
    if (auth.starts_with("AWS") || r.has_query("X-Amz-Signature") || r.has_query("Signature"))
        return false;
    const nc::target t = nc::classify(r.raw_path);
    if (t.r == nc::route::none)
        return false;
    r.app = app_nextcloud_kind;
    c->dav_root = "/~dav/";
    c->nextcloud = false;
    c->nc_user.clear();
    const std::string fmt(r.get_query("format"));
    const bool json = fmt == "json" || (fmt.empty() && r.header("accept").find("json") != std::string_view::npos);
    switch (t.r)
    {
        case nc::route::status:
            app_reply(c, 200, nc::status_json(), "application/json; charset=utf-8");
            return true;
        case nc::route::capabilities:
            app_reply(c, 200, nc::ocs(json, t.ocs_v1, nc::capabilities_data(json)),
                      json ? "application/json; charset=utf-8" : "text/xml; charset=utf-8");
            return true;
        case nc::route::user:
        {
            if (!app_login(c, "socketley"))
                return true;
            if (!c->user)
            {
                app_reply(c, 401, nc::ocs(json, t.ocs_v1, {}, 997, "Unauthorised"), "application/json; charset=utf-8");
                return true;
            }
            const std::string& id = c->user->id;
            const std::string& shown = c->user->display_name.empty() ? id : c->user->display_name;
            app_reply(c, 200, nc::ocs(json, t.ocs_v1, nc::user_data(json, id, shown, 0, 0)),
                      json ? "application/json; charset=utf-8" : "text/xml; charset=utf-8");
            return true;
        }
        case nc::route::login_start:
        {
            if (r.method != "POST")
            {
                app_reply(c, 405, "Login Flow v2 begins with a POST.\n");
                return true;
            }
            const std::string token = socketley::random_hex(32);
            const std::string dir = m_store.options().dir + "/.fs/nc-login";
            if (!room_for_login(dir))
            {
                app_reply(c, 503, "Too many sign-ins are under way; try again in a few minutes.\n");
                return true;
            }
            if ((::mkdir((m_store.options().dir + "/.fs").c_str(), 0700) != 0 && errno != EEXIST) ||
                (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) ||
                !socketley::replace_file(nc_login_path(token), "pending\n", socketley::durability::none))
            {
                app_reply(c, 503, "No login can be begun now.\n");
                return true;
            }
            app_reply(c, 200, nc::login_start_json(nc_base(c), token), "application/json; charset=utf-8");
            return true;
        }
        case nc::route::login_flow:
        case nc::route::login_poll:
            // The form's or the poll's body, read whole (a few hundred bytes).
            collect_body(c, 4096);
            return true;
        case nc::route::files:
            // The user's files are what /~dav/ shows that user: its shares and buckets, at the client's root.
            c->nextcloud = true;
            c->nc_user = t.user;
            c->dav_root = t.user.empty() ? std::string("/remote.php/webdav/")
                                         : "/remote.php/dav/files/" + url_encode_name(t.user) + "/";
            r.bucket = "~dav";
            r.key = t.rest;
            r.app = app_dav_kind;
            op_dav(c);
            return true;
        case nc::route::uploads:
            nc_upload(c, t.user, t.rest);
            return true;
        case nc::route::dav_root:
        {
            if (!app_login(c, "socketley"))
                return true;
            std::string x(multistatus_head);
            x += "<D:response><D:href>/remote.php/dav/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/>"
                 "</D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
                 "</D:multistatus>";
            app_reply(c, 207, std::move(x), "application/xml; charset=utf-8");
            return true;
        }
        case nc::route::trashbin:
        case nc::route::versions:
            nc_history(c, t);
            return true;
        case nc::route::preview:
        {
            // ?fileId=<id>&x=<w>&y=<h>: the still /~media/ makes of the file, as wide as asked.
            if (!app_login(c, "socketley"))
                return true;
            uint64_t fid = 0, x = 0, y = 0;
            const std::string_view f = r.get_query("fileId"), qx = r.get_query("x"), qy = r.get_query("y");
            std::from_chars(qx.data(), qx.data() + qx.size(), x);
            std::from_chars(qy.data(), qy.data() + qy.size(), y);
            if (std::from_chars(f.data(), f.data() + f.size(), fid).ec != std::errc{} || fid == 0)
            {
                app_reply(c, 400, "A preview names its file by fileId.\n");
                return true;
            }
            std::weak_ptr<conn> weak = c;
            nc_find_id(c, fid, [this, weak, width = nc::preview_width(x, y)](std::string bucket, std::string key)
            {
                auto cc = weak.lock();
                if (!cc || cc->dead)
                    return;
                if (bucket.empty())
                {
                    app_reply(cc, 404, "No such file.\n");
                    return;
                }
                cc->req.bucket = "~media";
                cc->req.key = "thumb-" + std::to_string(width) + "/" + bucket + "/" + key;
                op_media(cc);
            });
            return true;
        }
        case nc::route::none:
            break;
    }
    return false;
}

void storage_run::nc_body(const std::shared_ptr<conn>& c)
{
    const nc::target t = nc::classify(c->req.raw_path);
    if (t.r == nc::route::login_poll)
    {
        // The token the client was given; answered with the credentials once a browser signed in, 404 until then.
        const std::string token = form_field(c->body, "token");
        std::string text;
        struct stat sb{};
        if (!hex_token(token) || ::stat(nc_login_path(token).c_str(), &sb) != 0 ||
            socketley::wall::now_sec() - sb.st_mtime > login_ttl_secs ||
            !socketley::read_file(nc_login_path(token), text, {.missing_ok = false, .max_bytes = 4096}) ||
            !text.starts_with("ok\n"))
        {
            if (hex_token(token) && ::stat(nc_login_path(token).c_str(), &sb) == 0 &&
                socketley::wall::now_sec() - sb.st_mtime > login_ttl_secs)
                ::unlink(nc_login_path(token).c_str());
            app_reply(c, 404, "Not signed in yet.\n");
            return;
        }
        const size_t nl = text.find('\n', 3);
        const std::string login = text.substr(3, nl - 3);
        const std::string password = nl == std::string::npos ? std::string() : text.substr(nl + 1);
        ::unlink(nc_login_path(token).c_str());
        app_reply(c, 200, nc::login_poll_json(nc_base(c), login, password), "application/json; charset=utf-8");
        return;
    }
    if (t.r != nc::route::login_flow || !hex_token(t.rest))
    {
        app_reply(c, 404, "Not found.\n");
        return;
    }
    struct stat sb{};
    if (::stat(nc_login_path(t.rest).c_str(), &sb) != 0 || socketley::wall::now_sec() - sb.st_mtime > login_ttl_secs)
    {
        app_reply(c, 404, "This sign-in has ended; start it again from the app.\n", "text/plain; charset=utf-8");
        return;
    }
    const std::string action = "/index.php/login/v2/flow/" + t.rest;
    if (c->req.method == "GET")
    {
        app_reply(c, 200, login_page(action, "An app asks to reach your files. Sign in to let it."),
                  "text/html; charset=utf-8");
        return;
    }
    // The page's own form, the user's credentials checked as /~dav/ checks Basic ones; the app is given them.
    if (login_barred(c))
        return;
    const std::string user = form_field(c->body, "user"), password = form_field(c->body, "password");
    const bool usable = m_auth && !user.empty() && user.find('\n') == std::string::npos &&
                        password.find('\n') == std::string::npos;
    const auto grant = [this, action, token = t.rest, user, password](const std::shared_ptr<conn>& cc, bool ok)
    {
        if (!ok)
        {
            login_missed(*cc);
            app_reply(cc, 403, login_page(action, "That user and password are not taken here. Try again."),
                      "text/html; charset=utf-8");
            return;
        }
        if (!socketley::replace_file(nc_login_path(token), "ok\n" + user + "\n" + password, socketley::durability::none))
        {
            app_reply(cc, 503, "The sign-in could not be kept; try again.\n");
            return;
        }
        app_reply(cc, 200, "<!doctype html><html><body style=\"font-family:system-ui,sans-serif;margin:4rem auto;max-width:24rem\">"
                           "<h1>Connected</h1><p>The app may reach your files now. You can close this window.</p></body></html>",
                  "text/html; charset=utf-8");
    };
    // This storage's own users first, the scrypt of a login profile's password on a digest thread and not on the loop.
    std::weak_ptr<conn> weak = c;
    drive_login(user, password, [this, weak, grant, usable, user, password](auth_verdict v)
    {
        auto c1 = weak.lock();
        if (!c1 || c1->dead)
            return;
        if (v.allowed || !usable || std::string(m_owner.get_idp()).empty())
        {
            grant(c1, v.allowed && usable);
            return;
        }
        // A drive password of the --idp runtime, which the app then signs in with over Basic as well.
        if (!m_fs_backing)
            m_fs_backing = std::make_shared<storage_backing>(*this);
        fs::who w;
        w.address = c1->peer;
        w.protocol = "webdav";
        m_fs_backing->check_password(w, user, password, [this, weak, grant](fs::ntlm_check r)
        {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            grant(cc, r.ok && !r.username.empty() && m_auth->authorize_identity(r.username).allowed);
        });
    });
}

void storage_run::nc_history(const std::shared_ptr<conn>& c, const nextcloud::target& t)
{
    if (!app_login(c, "socketley"))
        return;
    // A user's own views, as its files are.
    if (!c->user || c->user->id != t.user)
    {
        app_reply(c, 403, "Access denied.\n");
        return;
    }
    // The views of the file layer's versions (fs_versions): a bucket's files whose latest version is a delete marker
    // are its trash, a file's noncurrent versions its versions, as the drives' #recycle and Previous Versions show them.
    using k = nc::history_path::kind;
    const bool trashbin = t.r == nc::route::trashbin;
    const nc::history_path h = nc::parse_history(trashbin, t.rest);
    const std::string base = std::string(trashbin ? "/remote.php/dav/trashbin/" : "/remote.php/dav/versions/") +
                             url_encode_name(t.user) + "/";
    const std::string_view m = c->req.method;
    const auto empty_collection = [this, c]()
    {
        std::string x(multistatus_head);
        http::dav::collection_response(x, c->req.raw_path, {}, 0);
        x += "</D:multistatus>";
        app_reply(c, 207, std::move(x), "application/xml; charset=utf-8");
    };
    switch (h.k)
    {
        case k::trash:
            if (m == "PROPFIND")
                nc_trash(c, base, false);
            else if (m == "DELETE")
                nc_trash(c, base, true);
            else
                app_reply(c, 405, "The trash is listed (PROPFIND) or emptied (DELETE).\n");
            return;
        case k::trash_item:
            if (!m_store.has_bucket(h.place))
                app_reply(c, 404, "No such file in the trash.\n");
            else if (m == "MOVE")
                dav_restore(c, h.place, h.key);
            else if (m == "DELETE")
            {
                std::weak_ptr<conn> weak = c;
                nc_purge_key(c, h.place, h.key, [this, weak](int status)
                {
                    if (auto cc = weak.lock(); cc && !cc->dead)
                        app_reply(cc, status);
                });
            }
            else
                app_reply(c, 405, "A file in the trash is restored (MOVE) or deleted for good (DELETE).\n");
            return;
        case k::trash_restore:
        case k::version_restore:
            if (m == "PROPFIND")
                empty_collection();
            else
                app_reply(c, 405, "Not taken here.\n");
            return;
        case k::versions:
            if (m == "PROPFIND")
                nc_versions(c, base, h.file_id);
            else
                app_reply(c, 405, "A file's versions are listed (PROPFIND).\n");
            return;
        case k::version:
        {
            if (m != "GET" && m != "HEAD" && m != "COPY" && m != "MOVE")
            {
                app_reply(c, 405, "A version is read (GET) or made the file's again (COPY or MOVE to restore/target).\n");
                return;
            }
            std::weak_ptr<conn> weak = c;
            nc_find_id(c, h.file_id, [this, weak, vid = h.version](std::string bucket, std::string key)
            {
                auto cc = weak.lock();
                if (!cc || cc->dead)
                    return;
                if (bucket.empty())
                {
                    app_reply(cc, 404, "No such file.\n");
                    return;
                }
                if (cc->req.method == "GET" || cc->req.method == "HEAD")
                {
                    const std::string_view how = cc->req.method == "HEAD" ? "HEAD" : "GET";
                    app_forward(cc, how, std::move(bucket), std::move(key), {}, {}, {{"versionId", vid}});
                    return;
                }
                // Its bytes copied over the latest, as S3 restores a version; answered as WebDAV answers a COPY.
                std::string source = "/";
                url_encode_to(source, bucket, true);
                source += '/';
                url_encode_to(source, key, true);
                source += "?versionId=";
                url_encode_to(source, vid, false);
                cc->on_answer = [this](const std::shared_ptr<conn>& c2, response& resp)
                {
                    if (resp.status != 200)
                    {
                        send_response(c2, std::move(resp));
                        return;
                    }
                    response out;
                    out.status = 204;
                    send_response(c2, std::move(out));
                };
                app_forward(cc, "PUT", std::move(bucket), std::move(key), "x-amz-copy-source", std::move(source));
            });
            return;
        }
        case k::none:
            break;
    }
    // The views' roots, which a client lists before what is under them.
    if (m == "PROPFIND" && (t.rest.empty() || t.rest == "versions" || t.rest == "versions/"))
        empty_collection();
    else
        app_reply(c, 404, "Not found.\n");
}

void storage_run::nc_find_id(const std::shared_ptr<conn>& c, uint64_t fid,
                             std::function<void(std::string, std::string)> cb)
{
    if (!m_fs_backing)
        m_fs_backing = std::make_shared<storage_backing>(*this);
    // The user's buckets one after another, each asked through the file layer, which asks every shard.
    auto names = std::make_shared<std::vector<std::string>>();
    for (const bucket_info& b : m_store.buckets())
        if (lists_bucket(c, b))
            names->push_back(b.name);
    auto backing = m_fs_backing;
    auto step = std::make_shared<std::function<void(size_t)>>();
    // Each answer holds the chain (the function itself holds it only weakly, so it is no cycle).
    *step = [backing, names, fid, cb, weak_step = std::weak_ptr<std::function<void(size_t)>>(step)](size_t i)
    {
        if (i >= names->size())
        {
            cb({}, {});
            return;
        }
        fs::share s;
        s.bucket = (*names)[i];
        backing->key_of_id(fs::who{}, s, fid, fs::any_generation, [names, i, cb, self = weak_step.lock()](fs::fs_err e, std::string key)
        {
            if (e == fs::fs_err::ok && !key.empty())
                cb((*names)[i], std::move(key));
            else if (self)
                (*self)(i + 1);
        });
    };
    (*step)(0);
}

void storage_run::nc_versions(const std::shared_ptr<conn>& c, std::string base, uint64_t fid)
{
    std::weak_ptr<conn> weak = c;
    nc_find_id(c, fid, [this, weak, base, fid](std::string bucket, std::string key)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (bucket.empty() || !app_allowed(cc, "GET", bucket, key, "versionId"))
        {
            app_reply(cc, bucket.empty() ? 404 : 403, bucket.empty() ? "No such file.\n" : "Access denied.\n");
            return;
        }
        // The key sorts first among those it is a prefix of: its versions lead the page, newest first.
        version_query q;
        q.prefix = key;
        q.max_keys = 1000;
        m_node.list_versions(bucket, q, [this, weak, base, fid, key](st s, version_page p)
        {
            auto c2 = weak.lock();
            if (!c2 || c2->dead)
                return;
            if (s != st::ok)
            {
                app_reply(c2, s == st::no_such_bucket ? 404 : 500, "The versions could not be listed.\n");
                return;
            }
            const std::string here = base + "versions/" + std::to_string(fid);
            std::string x(multistatus_head);
            http::dav::collection_response(x, here, std::to_string(fid), 0);
            if (c2->req.header("depth") != "0")
                for (const version_item& it : p.items)
                {
                    // The latest is the file itself, and a delete marker holds nothing to read.
                    if (it.prefix || it.key != key || it.latest || is_delete_marker(it.meta))
                        continue;
                    std::string href = here + "/";
                    url_encode_to(href, version_id_of(it.meta), false);
                    http::dav::response_open(x, "D", href);
                    x += nc::version_props(it.meta.size, it.meta.mtime_ms, it.meta.etag(), it.meta.content_type.str());
                    http::dav::response_close_ok(x, "D");
                }
            x += "</D:multistatus>";
            app_reply(c2, 207, std::move(x), "application/xml; charset=utf-8");
        });
    });
}

void storage_run::nc_purge_key(const std::shared_ptr<conn>& c, std::string bucket, std::string key,
                               std::function<void(int)> done)
{
    if (!app_allowed(c, "DELETE", bucket, key, "versionId"))
    {
        done(403);
        return;
    }
    version_query q;
    q.prefix = key;
    q.max_keys = 1000;
    m_node.list_versions(bucket, q, [this, bucket, key, done](st s, version_page p)
    {
        // Only a file in the trash: its latest version a delete marker.
        std::vector<std::string> ids;
        for (const version_item& it : p.items)
            if (!it.prefix && it.key == key)
                ids.emplace_back(version_id_of(it.meta));
        bool trashed = false;
        for (const version_item& it : p.items)
            if (!it.prefix && it.key == key && it.latest)
                trashed = is_delete_marker(it.meta);
        if (s != st::ok || !trashed)
        {
            done(s != st::ok ? 500 : 404);
            return;
        }
        auto left = std::make_shared<size_t>(ids.size());
        auto failed = std::make_shared<bool>(false);
        for (const std::string& id : ids)
            m_store.remove_version(bucket, key, id, [left, failed, done](remove_result rr)
            {
                *failed = *failed || rr.status != st::ok;
                if (--*left == 0)
                    done(*failed ? 409 : 204);
            });
    });
}

void storage_run::nc_trash(const std::shared_ptr<conn>& c, std::string base, bool purge)
{
    // Each bucket the user lists and may see the versions of, one listing after another.
    struct walk
    {
        std::weak_ptr<conn> who;
        std::string base, out;
        std::vector<std::string> buckets;
        size_t at{0}, found{0};
        version_query q;
        // A key whose newest version is a delete marker, and the version behind it, which a restore brings back.
        std::string key;
        object_meta marker;
        bool deleted{false};
        std::vector<std::pair<std::string, std::string>> trashed;
        std::weak_ptr<walk> self;
        std::function<void()> page;
    };
    auto w = std::make_shared<walk>();
    w->who = c;
    w->base = std::move(base);
    for (const bucket_info& b : m_store.buckets())
        if (lists_bucket(c, b) && app_allowed(c, "GET", b.name, {}, "versions"))
            w->buckets.push_back(b.name);
    w->self = w;
    w->out = std::string(multistatus_head);
    http::dav::collection_response(w->out, w->base + "trash", "trash", 0);
    walk* raw = w.get();
    constexpr size_t trash_max = 10000;
    const auto item = [raw](const object_meta& behind)
    {
        const std::string& bucket = raw->buckets[raw->at];
        const int64_t secs = raw->marker.mtime_ms / 1000;
        raw->trashed.emplace_back(bucket, raw->key);
        http::dav::response_open(raw->out, "D", raw->base + "trash/" + nc::trash_item_name(bucket, raw->key, secs));
        raw->out += nc::trash_props(bucket, raw->key, secs, behind.size, file_id_of(behind, bucket, raw->key), false);
        http::dav::response_close_ok(raw->out, "D");
        ++raw->found;
    };
    w->page = [this, raw, item, purge]()
    {
        if (raw->at >= raw->buckets.size() || raw->found >= trash_max)
        {
            auto cc = raw->who.lock();
            if (!cc || cc->dead)
                return;
            if (!purge)
            {
                raw->out += "</D:multistatus>";
                app_reply(cc, 207, std::move(raw->out), "application/xml; charset=utf-8");
                return;
            }
            // Emptied: each file of it deleted for good, answered once all are.
            auto left = std::make_shared<size_t>(raw->trashed.size());
            auto worst = std::make_shared<int>(204);
            std::weak_ptr<conn> weak = cc;
            if (*left == 0)
            {
                app_reply(cc, 204);
                return;
            }
            for (auto& [b, k] : raw->trashed)
                nc_purge_key(cc, b, k, [this, weak, left, worst](int status)
                {
                    if (status != 204)
                        *worst = status;
                    if (--*left == 0)
                        if (auto c2 = weak.lock(); c2 && !c2->dead)
                            app_reply(c2, *worst);
                });
            return;
        }
        m_node.list_versions(raw->buckets[raw->at], raw->q, [raw, item, hold = raw->self.lock()](st s, version_page p)
        {
            for (const version_item& it : p.items)
            {
                if (it.prefix)
                    continue;
                if (it.latest)
                {
                    raw->key = it.key;
                    raw->deleted = is_delete_marker(it.meta);
                    if (raw->deleted)
                        raw->marker = it.meta;
                    continue;
                }
                if (raw->deleted && it.key == raw->key && !is_delete_marker(it.meta))
                {
                    item(it.meta);
                    raw->deleted = false;
                }
            }
            if (s == st::ok && p.truncated && !p.items.empty())
            {
                raw->q.key_marker = p.items.back().key;
                raw->q.version_marker = std::string(version_id_of(p.items.back().meta));
            }
            else
            {
                raw->q = {};
                raw->deleted = false;
                ++raw->at;
            }
            raw->page();
        });
    };
    raw->page();
}

// ─── Chunked upload v2 ──────────────────────────────────────────────────────

void storage_run::nc_upload(const std::shared_ptr<conn>& c, std::string user, std::string rest)
{
    s3_request& r = c->req;
    // uploads/<user>/<id>[/<chunk>]: the chunks lie beside the file they make, under the share or bucket of its
    // Destination, in a folder of the user and the upload.
    const size_t slash = rest.find('/');
    const std::string id = rest.substr(0, slash);
    const std::string chunk = slash == std::string::npos ? std::string() : rest.substr(slash + 1);
    if (id.empty() || id.size() > 128 || id.find_first_of("/\\\0") != std::string::npos || chunk.find('/') != std::string::npos)
    {
        app_reply(c, 400, "That is no upload.\n");
        return;
    }
    c->nextcloud = true;
    c->nc_user = user;
    c->dav_root = "/remote.php/dav/files/" + url_encode_name(user) + "/";
    const std::string_view m = r.method;
    // The Destination, under the user's files, says where the chunks lie and what they become.
    auto view = std::make_shared<dav_view>();
    view->root = c->dav_root;
    std::string dest;
    const bool has_dest = dav_url_rest(r.header("destination"), view.get(), dest) && !dest.empty() &&
                          dest.find('/') != std::string::npos;
    const std::string first = has_dest ? dest.substr(0, dest.find('/')) : std::string();
    const std::string folder = first + "/" + std::string(uploads_folder) + url_encode_name(user) + "-" + url_encode_name(id) + "/";
    if (m == "MKCOL" && chunk.empty())
    {
        if (!app_login(c, "socketley"))
            return;
        // The user's uploads left unfinished long ago go as a new one begins (where its Destination says where).
        if (has_dest && c->user && c->user->id == c->nc_user)
        {
            r.key = dest;
            if (!dav_route(c))
                return;
            std::string cbucket, ckey;
            if (split_dav(folder, cbucket, ckey, c->dav_share.get()) && !cbucket.empty())
            {
                const size_t at = ckey.rfind(uploads_folder);
                if (at != std::string::npos)
                    nc_expire_uploads(cbucket, ckey.substr(0, at + uploads_folder.size()) + url_encode_name(user) + "-", ckey);
            }
        }
        app_reply(c, 201, {});
        return;
    }
    if (m == "DELETE" && chunk.empty())
    {
        // An upload given up: its chunks go with their folder, where a Destination names it; without one, the
        // folder of that id is looked for under each share and bucket the user's files show.
        if (!has_dest)
        {
            if (!app_login(c, "socketley"))
                return;
            if (!c->user || c->user->id != c->nc_user)
            {
                app_reply(c, 403, "An upload is given up by its own user.\n");
                return;
            }
            std::vector<std::string> places = dav_listed_shares(c);
            for (const bucket_info& b : m_store.buckets())
                if (lists_bucket(c, b) && !names_a_share(b.name))
                    places.push_back(b.name);
            const std::string own = std::string(uploads_folder) + url_encode_name(user) + "-" + url_encode_name(id) + "/";
            std::weak_ptr<bool> alive = m_store.alive_token();
            for (const std::string& place : places)
            {
                // Routed as a Destination under it would be, so a share's folder is its bucket's prefix.
                r.key = place + "/" + own;
                if (!dav_route(c))
                    return;
                std::string cbucket, ckey;
                if (!split_dav(place + "/" + own, cbucket, ckey, c->dav_share.get()) || cbucket.empty() ||
                    !app_allowed(c, "DELETE", cbucket, ckey))
                    continue;
                list_query q;
                q.prefix = ckey;
                q.max_keys = 10000;
                app_list(cbucket, q, [this, alive, cbucket](st lr, list_page page)
                {
                    if (alive.expired() || lr != st::ok)
                        return;
                    for (const list_entry& e : page.objects)
                        m_store.remove_version(cbucket, e.key, version_of(e.meta).id, [](remove_result) {});
                });
            }
            app_reply(c, 204, {});
            return;
        }
        r.bucket = "~dav";
        r.key = folder;
        r.app = app_dav_kind;
        op_dav(c);
        return;
    }
    if (!has_dest)
    {
        app_reply(c, 400, "A chunked upload names its file in a Destination under the user's files.\n");
        return;
    }
    if (m == "PUT" && !chunk.empty())
    {
        // Each chunk is a file of its own, written as any PUT under /~dav/ is (streamed, judged as a PutObject).
        uint32_t n = 0;
        if (std::from_chars(chunk.data(), chunk.data() + chunk.size(), n).ec != std::errc{} || n == 0 || n > 10000)
        {
            app_reply(c, 400, "A chunk is numbered from 1 to 10000.\n");
            return;
        }
        char name[8];
        std::snprintf(name, sizeof name, "%05u", n);
        r.bucket = "~dav";
        r.key = folder + name;
        r.app = app_dav_kind;
        op_dav(c);
        return;
    }
    if (m == "MOVE" && chunk == ".file")
    {
        if (!app_login(c, "socketley"))
            return;
        if (!c->user || c->user->id != c->nc_user)
        {
            app_reply(c, 403, "Those are another user's uploads.\n");
            return;
        }
        r.key = dest;
        if (!dav_route(c))
            return;
        std::string bucket, key, cbucket, ckey;
        if (!split_dav(dest, bucket, key, c->dav_share.get()) || !split_dav(folder, cbucket, ckey, c->dav_share.get()) ||
            bucket.empty() || key.empty() || key.back() == '/' || cbucket != bucket)
        {
            app_reply(c, 400, "That Destination is no file.\n");
            return;
        }
        nc_assemble(c, std::move(bucket), std::move(ckey), std::move(key));
        return;
    }
    if (!app_login(c, "socketley"))
        return;
    app_reply(c, 405, "An upload takes MKCOL, PUT of its chunks, MOVE of .file and DELETE.\n");
}

void storage_run::nc_expire_uploads(std::string bucket, std::string prefix, std::string keep)
{
    const uint64_t ttl_ms = socketley::settings::number<uint64_t>("SOCKETLEY_STORAGE_NC_UPLOAD_TTL").value_or(86400) * 1000;
    list_query q;
    q.prefix = prefix;
    q.max_keys = 10000;
    std::weak_ptr<bool> alive = m_store.alive_token();
    app_list(bucket, q, [this, alive, bucket, prefix, keep, ttl_ms](st r, list_page page)
    {
        if (alive.expired() || r != st::ok)
            return;
        // Each upload's folder by its newest chunk.
        std::map<std::string, uint64_t> newest;
        for (const list_entry& e : page.objects)
        {
            const size_t slash = e.key.find('/', prefix.size());
            if (slash == std::string::npos)
                continue;
            uint64_t& n = newest[e.key.substr(0, slash + 1)];
            n = std::max<uint64_t>(n, static_cast<uint64_t>(e.meta.mtime_ms));
        }
        const uint64_t now = m_store.now_ms();
        for (const list_entry& e : page.objects)
        {
            const size_t slash = e.key.find('/', prefix.size());
            if (slash == std::string::npos)
                continue;
            const std::string folder = e.key.substr(0, slash + 1);
            if (folder != keep && newest[folder] + ttl_ms < now)
                m_store.remove_version(bucket, e.key, version_of(e.meta).id, [](remove_result) {});
        }
    });
}

void storage_run::nc_assemble(const std::shared_ptr<conn>& c, std::string bucket, std::string chunks, std::string key)
{
    if (!m_fs_backing)
        m_fs_backing = std::make_shared<storage_backing>(*this);
    struct job
    {
        std::vector<list_entry> parts;
        size_t at{0};
        uint64_t written{0};
        std::shared_ptr<fs::staging> st;
        std::string buf;
        uint64_t part_off{0};
    };
    auto j = std::make_shared<job>();
    std::weak_ptr<conn> weak = c;
    list_query q;
    q.prefix = chunks;
    q.max_keys = 10000;
    app_list(bucket, q, [this, weak, j, bucket, chunks, key](st r, list_page page)
    {
        auto c = weak.lock();
        if (!c || c->dead)
            return;
        if (r != st::ok || page.objects.empty())
        {
            app_reply(c, r == st::ok ? 404 : 503, "The upload has no chunks.\n");
            return;
        }
        // In the order of their numbers, which their names sort in.
        j->parts = std::move(page.objects);
        std::sort(j->parts.begin(), j->parts.end(), [](const list_entry& a, const list_entry& b) { return a.key < b.key; });
        fs::share s;
        s.bucket = bucket;
        fs::who w;
        w.user = c->user ? c->user->id : std::string();
        w.protocol = "webdav";
        auto backing = m_fs_backing;
        backing->stage_as(c, s, w, key, false, [this, weak, j, bucket, key, backing, s](fs::fs_err e,
                                                                                       std::shared_ptr<fs::staging> st)
        {
            auto c = weak.lock();
            if (!c || c->dead)
                return;
            if (e != fs::fs_err::ok || !st)
            {
                app_reply(c, fs::http_status(e != fs::fs_err::ok ? e : fs::fs_err::io), "The file could not be begun.\n");
                return;
            }
            j->st = std::move(st);
            // Each chunk read a few MiB at a time into the staging at the end of what came before it.
            auto step = std::make_shared<std::function<void()>>();
            std::weak_ptr<std::function<void()>> weak_step = step;
            *step = [this, weak, j, bucket, key, backing, s, weak_step]()
            {
                auto c = weak.lock();
                auto again = weak_step.lock();
                if (!c || c->dead || !again)
                    return;
                if (j->at == j->parts.size())
                {
                    j->st->commit([this, weak, j, bucket](fs::fs_err ce)
                    {
                        auto c = weak.lock();
                        if (!c || c->dead)
                            return;
                        if (ce != fs::fs_err::ok)
                        {
                            app_reply(c, fs::http_status(ce), "The file could not be made.\n");
                            return;
                        }
                        // The chunks go once the file stands, and the MOVE is answered once they are gone, so a listing
                        // after it shows none.
                        auto left = std::make_shared<size_t>(j->parts.size());
                        if (*left == 0)
                        {
                            app_reply(c, 201, {});
                            return;
                        }
                        for (const list_entry& p : j->parts)
                            m_store.remove_version(bucket, p.key, version_of(p.meta).id, [this, weak, left](remove_result)
                            {
                                if (--*left == 0)
                                    if (auto c2 = weak.lock(); c2 && !c2->dead)
                                        app_reply(c2, 201, {});
                            });
                    });
                    return;
                }
                const list_entry& p = j->parts[j->at];
                if (j->part_off >= p.meta.size)
                {
                    ++j->at;
                    j->part_off = 0;
                    (*again)();
                    return;
                }
                const auto n = static_cast<uint32_t>(std::min<uint64_t>(4u << 20, p.meta.size - j->part_off));
                socketley::string_room(j->buf, n);
                backing->read_into_as(c, s, p.key, j->part_off, n, j->buf.data(),
                                      [this, weak, j, again](fs::fs_err re, uint32_t got)
                {
                    auto c = weak.lock();
                    if (!c || c->dead)
                        return;
                    if (re != fs::fs_err::ok || got == 0)
                    {
                        app_reply(c, fs::http_status(re != fs::fs_err::ok ? re : fs::fs_err::io), "A chunk could not be read.\n");
                        return;
                    }
                    j->buf.resize(got);
                    const uint64_t at = j->written;
                    j->written += got;
                    j->part_off += got;
                    auto data = std::make_shared<std::string>(std::move(j->buf));
                    j->st->write_kept(at, *data, data, [this, weak, again](fs::fs_err we)
                    {
                        auto c = weak.lock();
                        if (!c || c->dead)
                            return;
                        if (we != fs::fs_err::ok)
                        {
                            app_reply(c, fs::http_status(we), "The file could not be written.\n");
                            return;
                        }
                        (*again)();
                    });
                });
            };
            (*step)();
        });
    });
}

}   // namespace socketley::storage
