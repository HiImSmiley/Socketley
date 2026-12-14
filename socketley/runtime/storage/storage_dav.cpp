// The runtime's own applications under paths no bucket can have, and the first of them, WebDAV: /~dav/ is every
// bucket its user may see, a bucket a folder, and a key's slashes its subfolders, so a bucket mounts as a drive.
// A file's GET, PUT, DELETE, COPY and MOVE go down the S3 path, judged and stored as S3's are; what S3 has no
// operation for, a folder's listing, making, removal, copy and move, is done here over the keys under it.
#include "storage_run.h"
#include "storage_dav.h"
#include "drive_codecs.h"
#include "storage_fs.h"
#include "storage_instance.h"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <iterator>


#include "digest.h"
#include "s3_names.h"
#include "s3_xml.h"
#include "sse.h"
#include "../../shared/http/conditional.h"
#include "../../shared/http/dav_xml.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/storage/fs_names.h"
#include "../../shared/util/logging.h"
#include "../../shared/persist/state_persistence.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/random_id.h"
#include "../../shared/loop/coarse_clock.h"

namespace socketley::storage
{

namespace
{

enum app_kind : uint8_t
{
    app_none,
    app_dav,
    app_share,
    app_ui,
    app_media,
    app_nextcloud,
};
static_assert(app_dav == storage_run::app_dav_kind && app_nextcloud == storage_run::app_nextcloud_kind);

constexpr uint64_t app_body_limit = 256 * 1024;
// A folder's copy reads each of its objects whole, so one past this is refused rather than held.
constexpr uint64_t tree_object_max = 256ull << 20;
// A folder's renames and removals at once, each a chain of syncs on two shards that the many in flight share.
constexpr size_t dav_light_inflight = 512;
constexpr size_t   listing_max     = 100000;

std::string_view last_name(std::string_view key)
{
    if (!key.empty() && key.back() == '/')
        key.remove_suffix(1);
    const size_t slash = key.rfind('/');
    return slash == std::string_view::npos ? key : key.substr(slash + 1);
}

// The DAV properties through shared/http/dav_xml (H2c), which mail's CalDAV and CardDAV write with too.
void dir_response(std::string& x, std::string_view href, std::string_view name, int64_t mtime_ms,
                  std::string_view owner = {}, std::string_view locks = {})
{
    // Whose library it is, in a namespace of its own, so the UI can set other people's apart from the user's.
    std::string extra;
    if (!owner.empty())
    {
        extra += "<S:owner xmlns:S=\"urn:socketley:storage\">";
        xml_escape_to(extra, owner);
        extra += "</S:owner>";
    }
    extra += locks;
    http::dav::collection_response(x, href, name, mtime_ms, extra);
}

void file_response(std::string& x, std::string_view href, std::string_view name, const object_meta& m,
                   std::string_view locks = {})
{
    std::array<char, 48> etag;
    http::dav::file_response(x, href, name, m.size, m.content_type.str(), m.etag_to(etag), shown_mtime_ns(m) / 1000000, locks);
}

// A key whose last name is `._` and more: macOS's AppleDouble of the file of the rest of the name.
bool apple_double_key(std::string_view key)
{
    const std::string_view name = key.substr(key.rfind('/') + 1);
    return name.size() > 2 && name.starts_with("._") && name != "._.";
}

uint32_t be32_at(std::string_view s, size_t at)
{
    return static_cast<uint32_t>(static_cast<uint8_t>(s[at])) << 24 | static_cast<uint32_t>(static_cast<uint8_t>(s[at + 1])) << 16 |
           static_cast<uint32_t>(static_cast<uint8_t>(s[at + 2])) << 8 | static_cast<uint8_t>(s[at + 3]);
}

void put_be32(std::string& o, uint32_t v)
{
    for (int i = 3; i >= 0; --i)
        o += static_cast<char>((v >> (8 * i)) & 0xff);
}

}   // namespace

// The codecs of what a WebDAV client hands the drives whole, outside the anonymous namespace for their fuzz target
// (drive_codecs.h).

// macOS's layout: two entries, the Finder's at 0x32, the resource fork after it; the attributes' own offsets count
// from the file's start, so they are kept only where the Finder's entry stood there.
constexpr uint32_t apple_finder_at = 26 + 2 * 12;

bool parse_apple_double(std::string_view b, apple_double& out)
{
    if (b.size() < 26 || be32_at(b, 0) != 0x00051607 || be32_at(b, 4) != 0x00020000)
        return false;
    const uint16_t n = static_cast<uint16_t>(static_cast<uint8_t>(b[24]) << 8 | static_cast<uint8_t>(b[25]));
    if (26 + size_t{12} * n > b.size())
        return false;
    for (uint16_t i = 0; i < n; ++i)
    {
        const size_t at = 26 + size_t{12} * i;
        const uint32_t id = be32_at(b, at), off = be32_at(b, at + 4), len = be32_at(b, at + 8);
        if (off > b.size() || len > b.size() - off)
            return false;
        const std::string_view e = b.substr(off, len);
        if (id == 9)
        {
            out.finder.assign(e.substr(0, 32));
            if (e.size() > 32 && off == apple_finder_at && n == 2)
                out.attrs.assign(e.substr(32));
        }
        else if (id == 2)
            out.resource.assign(e);
    }
    out.finder.resize(32, '\0');
    return true;
}

std::string build_apple_double(const apple_double& a)
{
    std::string o;
    put_be32(o, 0x00051607);
    put_be32(o, 0x00020000);
    o += "Mac OS X        ";
    o += '\0';
    o += '\2';
    const uint32_t finder_len = 32 + static_cast<uint32_t>(a.attrs.size());
    put_be32(o, 9);
    put_be32(o, apple_finder_at);
    put_be32(o, finder_len);
    put_be32(o, 2);
    put_be32(o, apple_finder_at + finder_len);
    put_be32(o, static_cast<uint32_t>(a.resource.size()));
    std::string finder = a.finder;
    finder.resize(32, '\0');
    o += finder;
    o += a.attrs;
    o += a.resource;
    return o;
}

// AFP_AfpInfo as SMB's clients keep it (60 bytes): "AFP" and a NUL, version 1, a reserved word, the backup time
// (never), the Finder's 32 bytes, ProDOS's 6 and 6 reserved.
static std::string afp_info_of(std::string_view finder)
{
    std::string o("AFP\0", 4);
    put_be32(o, 0x00010000);
    put_be32(o, 0);
    put_be32(o, 0x80000000);
    std::string f(finder);
    f.resize(32, '\0');
    o += f;
    o.append(12, '\0');
    return o;
}

constexpr std::string_view stream_afp_info = "AFP_AfpInfo", stream_resource = "AFP_Resource",
                           stream_apple_attrs = "AFP_AppleDouble";

constexpr std::string_view dead_props_stream = "dav:props";
constexpr std::string_view ns_win32 = "urn:schemas-microsoft-com:";

std::string encode_dead(const std::vector<dead_prop>& props)
{
    bytes::writer w;
    w.u32(static_cast<uint32_t>(props.size()));
    for (const dead_prop& p : props)
    {
        w.bytes(p.ns);
        w.bytes(p.name);
        w.bytes(p.value);
    }
    return w.take();
}

std::vector<dead_prop> decode_dead(std::string_view in)
{
    std::vector<dead_prop> out;
    bytes::reader r(in);
    uint32_t n = 0;
    if (!r.u32(n))
        return out;
    for (uint32_t i = 0; i < n && i < 4096; ++i)
    {
        dead_prop p;
        if (!r.bytes(p.ns, 4096) || !r.bytes(p.name, 4096) || !r.bytes(p.value, 1u << 20))
            break;
        out.push_back(std::move(p));
    }
    return out;
}

namespace
{

// The properties as elements of a PROPFIND's prop, each in its own namespace.
// A property's empty element, in its namespace: one in no namespace undoes the default one, as a prefix may not be
// bound to none.
std::string empty_prop(std::string_view ns, std::string_view name)
{
    std::string x = ns.empty() ? "<" : "<x:";
    x += name;
    x += ns.empty() ? " xmlns=\"" : " xmlns:x=\"";
    xml_escape_to(x, ns);
    x += "\"/>";
    return x;
}

// A PROPFIND's multistatus as its body asks (RFC 4918 9.1): as it is for allprop or no body; for prop, the properties
// asked that a response lacks named under a 404 propstat of its own; for propname, each response's names alone.
std::string shaped_propfind(std::string_view body, std::string x)
{
    xml::node req;
    if (body.empty() || !xml::reader(body).document(req) || req.child("allprop", "DAV:"))
        return x;
    std::vector<http::dav::prop_name> asked;
    const bool some = http::dav::asked_props(&req, asked);
    const bool names = req.child("propname", "DAV:") != nullptr;
    xml::node ms;
    if ((!some && !names) || !xml::reader(x).document(ms))
        return x;
    // Each response's properties, in the order the responses stand.
    std::vector<std::pair<std::string, std::vector<std::pair<std::string, std::string>>>> rs;
    for (const xml::node& r : ms.kids)
    {
        if (r.name != "response" || r.ns != "DAV:")
            continue;
        auto& one = rs.emplace_back();
        if (const xml::node* h = r.child("href", "DAV:"))
            one.first = h->text;
        for (const xml::node& ps : r.kids)
            if (const xml::node* pr = ps.name == "propstat" ? ps.child("prop", "DAV:") : nullptr)
                for (const xml::node& p : pr->kids)
                    one.second.emplace_back(p.ns, p.name);
    }
    std::string out;
    if (names)
    {
        out = multistatus_head;
        for (const auto& [href, props] : rs)
        {
            out += "<D:response><D:href>";
            xml_escape_to(out, href);
            out += "</D:href><D:propstat><D:prop>";
            for (const auto& [ns, name] : props)
                out += empty_prop(ns, name);
            out += "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>";
        }
        out += "</D:multistatus>";
        return out;
    }
    constexpr std::string_view close = "</D:response>";
    size_t from = 0;
    for (const auto& [href, props] : rs)
    {
        const size_t at = x.find(close, from);
        if (at == std::string::npos)
            return x;
        std::string missing;
        for (const http::dav::prop_name& p : asked)
            if (std::find(props.begin(), props.end(), std::make_pair(p.ns, p.name)) == props.end())
                missing += empty_prop(p.ns, p.name);
        out.append(x, from, at - from);
        if (!missing.empty())
            out += "<D:propstat><D:prop>" + missing + "</D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>";
        out += close;
        from = at + close.size();
    }
    out.append(x, from, std::string::npos);
    return out;
}

std::string dead_xml(const std::vector<dead_prop>& props)
{
    std::string x;
    for (const dead_prop& p : props)
    {
        // One in no namespace undoes the default one; a prefix may not be bound to none.
        const std::string_view pre = p.ns.empty() ? std::string_view() : std::string_view("x:");
        x += '<';
        x += pre;
        x += p.name;
        x += p.ns.empty() ? " xmlns=\"" : " xmlns:x=\"";
        xml_escape_to(x, p.ns);
        x += "\">";
        xml_escape_to(x, p.value);
        x += "</";
        x += pre;
        x += p.name;
        x += '>';
    }
    return x;
}

// A write S3 refused for a quota (403 QuotaExceeded) is WebDAV's 507 Insufficient Storage (RFC 4918 9.7.1), which a
// client tells its user as a full disk rather than as access denied.
void dav_quota_status(response& resp)
{
    if (resp.status == 403 && resp.body.find("<Code>QuotaExceeded</Code>") != std::string::npos)
        resp.status = 507;
}

}   // namespace

void dav_href_to(std::string& h, std::string_view bucket, std::string_view key, const dav_view* v)
{
    const auto is_prefix_folder = [&] {
        return v->prefix.size() == key.size() + 1 && v->prefix.back() == '/' && std::string_view(v->prefix).starts_with(key);
    };
    if (v && !v->name.empty() && bucket == v->bucket && (key.starts_with(v->prefix) || is_prefix_folder()))
    {
        h.assign(v->root);
        url_encode_to(h, v->name, true);
        h += '/';
        url_encode_to(h, key.size() > v->prefix.size() ? key.substr(v->prefix.size()) : std::string_view{}, true);
        return;
    }
    h.assign(v ? std::string_view(v->root) : std::string_view("/~dav/"));
    if (!bucket.empty())
    {
        url_encode_to(h, bucket, true);
        h += '/';
    }
    url_encode_to(h, key, true);
}

std::string dav_href(std::string_view bucket, std::string_view key, const dav_view* v)
{
    std::string h;
    dav_href_to(h, bucket, key, v);
    return h;
}

bool dav_url_rest(std::string_view url, const dav_view* v, std::string& rest)
{
    const std::string_view root = v ? std::string_view(v->root) : std::string_view("/~dav/");
    const size_t at = url.find(root);
    return at != std::string_view::npos && percent_decode(url.substr(at + root.size()), rest, false);
}

// The bucket and the key a path under /~dav/ names, the names checked and made NFC as every file protocol's are
// (fs::path_to_key, audit R12-H7); false for a name no file may have: "..", ".", an empty one, NUL, a control character.
bool split_dav(std::string_view rest, std::string& bucket, std::string& key, const dav_view* v)
{
    const size_t slash = rest.find('/');
    const std::string_view first = rest.substr(0, slash);
    const std::string_view path = slash == std::string_view::npos ? std::string_view{} : rest.substr(slash + 1);
    if (v && same_share_name(first, v->name))
    {
        bucket = v->bucket;
        return fs::path_to_key(path, '/', v->prefix, false, key) == fs::fs_err::ok;
    }
    bucket.assign(first);
    return fs::path_to_key(path, '/', {}, false, key) == fs::fs_err::ok;
}

bool storage_run::dav_offers(const std::shared_ptr<conn>& c, const share_rule& r, uint8_t& grants)
{
    grants = c->anonymous || !c->user ? 0 : grants_of(r, c->user->id, c->user->groups);
    if (!(r.protocols & share_webdav) || !m_store.has_bucket(r.bucket))
        return false;
    if (!r.from.empty())
    {
        const client_ip& ip = client_address(*c);
        sockaddr_storage ss{};
        if (ip.family == 6)
        {
            auto* a = reinterpret_cast<sockaddr_in6*>(&ss);
            a->sin6_family = AF_INET6;
            std::memcpy(&a->sin6_addr, ip.addr, 16);
        }
        else
        {
            // A unix socket's peer, the entrance, is this machine.
            auto* a = reinterpret_cast<sockaddr_in*>(&ss);
            a->sin_family = AF_INET;
            static constexpr uint8_t loopback[4] = {127, 0, 0, 1};
            std::memcpy(&a->sin_addr, ip.family == 4 ? ip.addr : loopback, 4);
        }
        if (!ip_block::any_contains(r.from, reinterpret_cast<const sockaddr*>(&ss)))
            return false;
    }
    if (c->anonymous)
        return r.guest && m_owner.get_anonymous();
    if (grants)
        return true;
    for (const bucket_info& b : m_store.buckets())
        if (b.name == r.bucket)
            return lists_bucket(c, b);
    return false;
}

std::vector<std::string> storage_run::dav_listed_shares(const std::shared_ptr<conn>& c)
{
    std::vector<std::string> out;
    if (const share_set* file = current_shares())
        for (const share_rule& r : file->shares)
            if (uint8_t g = 0; r.browseable && dav_offers(c, r, g))
                out.push_back(r.name);
    return out;
}

bool storage_run::names_a_share(std::string_view name)
{
    const share_set* file = current_shares();
    return file && std::any_of(file->shares.begin(), file->shares.end(),
                               [name](const share_rule& r) { return same_share_name(name, r.name); });
}

bool storage_run::dav_route(const std::shared_ptr<conn>& c)
{
    // What an earlier request on the connection was routed to is not this one's.
    c->share_grants = 0;
    c->share_bucket.clear();
    c->share_prefix.clear();
    c->dav_share.reset();
    // A Nextcloud client's hrefs begin at its files' root, which a view without a share carries.
    if (c->dav_root != "/~dav/")
    {
        auto root = std::make_shared<dav_view>();
        root->root = c->dav_root;
        c->dav_share = std::move(root);
    }
    const share_set* file = current_shares();
    if (!file)
        return true;
    const std::string_view rest = c->req.key;
    const std::string_view first = rest.substr(0, rest.find('/'));
    if (first.empty())
        return true;
    const auto r = std::find_if(file->shares.begin(), file->shares.end(),
                                [first](const share_rule& s) { return same_share_name(first, s.name); });
    if (r == file->shares.end())
        return true;
    // A share named here and not offered to this request is no share, and never the bucket of the same name.
    uint8_t grants = 0;
    if (!dav_offers(c, *r, grants))
    {
        app_reply(c, 404, "No such share.\n");
        return false;
    }
    auto v = std::make_shared<dav_view>();
    v->name      = r->name;
    v->bucket    = r->bucket;
    v->prefix    = r->prefix;
    v->root      = c->dav_root;
    v->read_only = r->read_only;
    v->grants    = grants;
    v->veto      = r->veto;
    v->denied_ext = r->extensions_denied;
    v->worm_ms   = r->worm_ms;
    c->share_grants = grants;
    c->share_bucket = r->bucket;
    c->share_prefix = r->prefix;
    c->dav_share    = std::move(v);
    return true;
}

bool storage_run::dav_destination(const std::shared_ptr<conn>& c, std::string_view rest)
{
    const share_set* file = current_shares();
    if (!file)
        return true;
    const std::string_view first = rest.substr(0, rest.find('/'));
    const dav_view* here = c->dav_share.get();
    for (const share_rule& r : file->shares)
    {
        if (!same_share_name(first, r.name))
            continue;
        // Into another share, its settings and rights would be this one's; a copy or move stays where it is offered.
        if (!here || !same_share_name(here->name, r.name))
        {
            app_reply(c, 403, "A copy or a move stays within its share.\n");
            return false;
        }
        if (here->read_only)
        {
            app_reply(c, 403, "The share is read-only.\n");
            return false;
        }
        return true;
    }
    return true;
}

// ─── The applications ───────────────────────────────────────────────────────

bool storage_run::app_request(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    if (nc_request(c))
        return true;
    if (r.vhost || r.bucket.empty() || r.bucket.front() != '~')
        return false;
    if (r.bucket == "~dav")
    {
        r.app = app_dav;
        c->dav_root = "/~dav/";
        c->nextcloud = false;
        op_dav(c);
    }
    else if (r.bucket == "~share")
    {
        r.app = app_share;
        op_share(c);
    }
    else if (r.bucket == "~ui")
    {
        r.app = app_ui;
        op_ui(c);
    }
    else if (r.bucket == "~media")
    {
        r.app = app_media;
        op_media(c);
    }
    else
        send_error_st(c, st::invalid_bucket_name);
    return true;
}

void storage_run::app_body(const std::shared_ptr<conn>& c)
{
    switch (c->req.app)
    {
        case app_dav: dav_body(c); return;
        case app_share: share_body(c); return;
        case app_ui: ui_body(c); return;
        case app_nextcloud: nc_body(c); return;
        default: send_error(c, make_error("InternalError")); return;
    }
}

void storage_run::app_reply(const std::shared_ptr<conn>& c, int status, std::string body, std::string_view type)
{
    response r;
    r.status = status;
    if (!body.empty())
        r.headers.emplace_back("Content-Type", std::string(type));
    r.body = std::move(body);
    send_response(c, std::move(r));
}

std::string storage_run::miss_key(conn& c)
{
    return miss_key_of(client_address(c));
}

std::string storage_run::miss_key_of(const client_ip& ip)
{
    // One holder of an IPv6 network has its whole /64, so that is what counts as one address.
    return std::string(1, static_cast<char>(ip.family)) +
           std::string(reinterpret_cast<const char*>(ip.addr), ip.family == 4 ? 4 : ip.family == 6 ? 8 : 0);
}

// The bar counts in minutes: every read of its clock, here and in storage_dav_locks.cpp, is the kernel's tick.
bool storage_run::login_barred(const std::shared_ptr<conn>& c)
{
    const int64_t left = m_misses.barred_for(miss_key(*c), socketley::coarse_now());
    if (!left)
        return false;
    response r;
    r.status = 429;
    r.headers.emplace_back("Retry-After", std::to_string(left));
    r.headers.emplace_back("Content-Type", "text/plain; charset=utf-8");
    r.body = "Too many failed sign-ins from this address; try again later.\n";
    count_error(*c, "SlowDown");
    send_response(c, std::move(r));
    return true;
}

void storage_run::login_missed(conn& c)
{
    m_misses.missed(miss_key(c), socketley::coarse_now());
}

storage_run::idp_basic_verdict storage_run::idp_basic(const std::shared_ptr<conn>& c, std::string_view user,
                                                       std::string_view password, auth_verdict& v)
{
    // Only where an idp is named, and over HTTP/1, whose connection reads nothing more while the request waits.
    if (std::string(m_owner.get_idp()).empty() || c->ph != phase::head || user.empty() || password.empty())
        return idp_basic_verdict::refused;
    const std::string id = sha256_hex(std::string(user) + '\0' + std::string(password));
    const int64_t now = static_cast<int64_t>(m_store.now_ms());
    if (const auto it = m_idp_basic.find(id); it != m_idp_basic.end())
    {
        if (it->second.second > now)
        {
            v = m_auth->authorize_identity(it->second.first);
            return v.allowed ? idp_basic_verdict::taken : idp_basic_verdict::refused;
        }
        m_idp_basic.erase(it);
    }
    if (c->idp_refused_basic == id)
        return idp_basic_verdict::refused;
    if (!m_fs_backing)
        m_fs_backing = std::make_shared<storage_backing>(*this);
    fs::who w;
    w.address = c->peer;
    w.protocol = "webdav";
    std::weak_ptr<conn> weak = c;
    m_fs_backing->check_password(w, std::string(user), std::string(password), [this, weak, id](fs::ntlm_check r)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (r.ok && !r.username.empty())
        {
            if (m_idp_basic.size() >= 10000)
                m_idp_basic.clear();
            m_idp_basic[id] = {r.username, static_cast<int64_t>(m_store.now_ms()) + 300000};
        }
        else
            cc->idp_refused_basic = id;
        dispatch(cc);
    });
    return idp_basic_verdict::pending;
}

storage_run::idp_basic_verdict storage_run::password_basic(const std::shared_ptr<conn>& c, std::string_view user,
                                                            std::string_view password, auth_verdict& v)
{
    const std::string id = sha256_hex(std::string(user) + '\0' + std::string(password));
    // What a digest thread said no to a moment ago, when this request was last here.
    if (c->password_refused == id)
        return idp_basic_verdict::refused;
    const authenticator::password_probe p = m_auth->probe_password(user, password);
    // Settled without a scrypt (a password that held within the last minutes, an authenticator of no users), or a
    // request of HTTP/2 or 3, whose connection reads on while one of its streams waits: answered here.
    if (p.settled || c->ph != phase::head)
    {
        v = p.settled ? m_auth->password_verdict(user, password, p) : m_auth->authorize_password(user, password);
        return v.allowed ? idp_basic_verdict::taken : idp_basic_verdict::refused;
    }
    // The scrypt on a digest thread, tens of milliseconds the loop does not spend; the request comes here again after.
    std::weak_ptr<conn> weak = c;
    drive_login(std::string(user), std::string(password), [this, weak, id](auth_verdict got)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (!got.allowed)
            cc->password_refused = id;
        dispatch(cc);
    });
    return idp_basic_verdict::pending;
}

bool storage_run::app_login(const std::shared_ptr<conn>& c, std::string_view realm)
{
    const std::string_view h = c->req.header("authorization");
    auth_verdict v;
    // A browser keeps Basic credentials as it keeps a cookie and sends them with another site's form, so a change such
    // a page had it send is refused whatever it is signed with.
    if (const std::string_view m = c->req.method; m != "GET" && m != "HEAD" && m != "OPTIONS" && m != "PROPFIND" &&
        c->req.header("x-socketley-ui").empty() &&
        http_from_another_site(c->req.header("sec-fetch-site"), c->req.header("origin"), c->req.header("host"),
                               c->req.header("x-forwarded-host")))
    {
        app_reply(c, 403, "A change another site's page had the browser send is not taken.\n");
        return false;
    }
    if (std::string_view cred; http_auth_credentials(h, "basic", cred))
    {
        // An address that keeps guessing is refused even the right secret, so the answer tells it nothing.
        if (login_barred(c))
            return false;
        if (const uint64_t gen = c->basic_gen; gen && cred == c->basic_cred && gen == m_auth->generation())
        {
            c->principal = c->basic_principal;
            c->user      = c->basic_user;
            c->anonymous = false;
            return true;
        }
        c->basic_gen = 0;
        std::string pair;
        const size_t colon = base64::decode(cred, pair) ? pair.find(':') : std::string::npos;
        // An access key and its secret, or a user's name and the password of its login profile.
        if (colon != std::string::npos)
        {
            const std::string_view name = std::string_view(pair).substr(0, colon), secret = std::string_view(pair).substr(colon + 1);
            v = m_auth->authorize_basic(name, secret);
            if (v.allowed && (c->basic_gen = m_auth->generation()) != 0)
            {
                c->basic_cred.assign(cred);
                c->basic_principal = v.principal;
                c->basic_user      = v.user;
            }
            if (!v.allowed && password_basic(c, name, secret, v) == idp_basic_verdict::pending)
                return false;
            if (!v.allowed)
                switch (idp_basic(c, name, secret, v))
                {
                    case idp_basic_verdict::pending:
                        return false;
                    case idp_basic_verdict::taken:
                    case idp_basic_verdict::refused:
                        break;
                }
        }
        else
            v.allowed = false;
        if (!v.allowed)
            login_missed(*c);
    }
    // A refused interface cookie, one tossed from a sibling host or left from before a sign-out, gives way to the
    // identity provider's session, and is answered by its refusal only where there is none.
    else if (const bool carried = ui_cookie(c, v); (carried && v.allowed) || idp_cookie(c, v) || carried)
    {
        // A browser's session sends its cookie with whatever it asks, another site's form too: a change made under
        // the cookie alone must carry the interface's own header, which no page elsewhere can add without CORS.
        const std::string_view m = c->req.method;
        if (v.allowed && m != "GET" && m != "HEAD" && m != "OPTIONS" && m != "PROPFIND" &&
            c->req.header("x-socketley-ui").empty())
        {
            app_reply(c, 403, "A change made with the web interface's session comes from the web interface.\n");
            return false;
        }
    }
    else
    {
        // No credentials: let in on a runtime that takes none, and asked for them otherwise.
        static const std::vector<header_ref> none;
        request_view rv;
        rv.method   = c->req.method;
        rv.raw_path = c->req.raw_path;
        rv.headers  = &none;
        v = m_auth->authorize(rv);
    }
    if (!v.allowed)
    {
        response r;
        // Signed in at the identity provider as an account that is no user here: known, and let in to nothing.
        if (c->by_idp_refused)
        {
            app_reply(c, 403, "The account signed in is no user of this storage.\n");
            return false;
        }
        r.status = 401;
        // The web interface asks for credentials itself, and a browser's own prompt would come before its form, as it
        // would over a player whose session ran out.
        if (c->req.header("x-socketley-ui").empty() && !has_ui_cookie(*c))
            r.headers.emplace_back("WWW-Authenticate", "Basic realm=\"" + std::string(realm) + "\", charset=\"UTF-8\"");
        // Where the --idp runtime signs a browser in and back to this interface, which the page offers.
        if (m_idp.enabled())
            if (const std::string_view host = c->req.header("host"); !host.empty() &&
                host.find_first_of("\r\n /") == std::string_view::npos)
                if (std::string to = m_idp.login_url(std::string(secure(*c) ? "https://" : "http://") +
                                                     std::string(host) + "/~ui/");
                    !to.empty())
                    r.headers.emplace_back("X-Socketley-Idp-Login", std::move(to));
        r.headers.emplace_back("Content-Type", "text/plain; charset=utf-8");
        r.body = "Sign in with a user's name and password, or an access key and its secret.\n";
        count_error(*c, "AccessDenied");
        send_response(c, std::move(r));
        return false;
    }
    c->principal = std::move(v.principal);
    c->user      = std::move(v.user);
    c->anonymous = v.anonymous;
    return true;
}

bool storage_run::lists_bucket(const std::shared_ptr<conn>& c, const bucket_info& b)
{
    if (c->refused)
        return false;
    const user_identity* u = c->user.get();
    const std::string_view me = u ? std::string_view(u->id) : default_owner;
    return !u || u->admin || (b.owner.empty() ? default_owner : std::string_view(b.owner)) == me ||
           (m_store.policy(b.name) && app_allowed(c, "GET", b.name, {}));
}

bool storage_run::app_allowed(const std::shared_ptr<conn>& c, std::string_view method, std::string_view bucket,
                              std::string_view key, std::string_view query, const object_meta* m)
{
    std::vector<std::pair<std::string, std::string>> q;
    if (!query.empty())
        q.emplace_back(std::string(query), std::string{});
    return app_judged(c, method, bucket, key, std::move(q), m);
}

bool storage_run::app_lists(const std::shared_ptr<conn>& c, std::string_view bucket, std::string_view prefix,
                            bool delimited)
{
    std::vector<std::pair<std::string, std::string>> q;
    if (!prefix.empty())
        q.emplace_back("prefix", std::string(prefix));
    if (delimited)
        q.emplace_back("delimiter", "/");
    return app_judged(c, "GET", bucket, {}, std::move(q));
}

bool storage_run::app_judged(const std::shared_ptr<conn>& c, std::string_view method, std::string_view bucket,
                             std::string_view key, std::vector<std::pair<std::string, std::string>> query,
                             const object_meta* m)
{
    if (c->refused)
        return false;
    // A read-only share changes nothing by any protocol, whatever its user may do to the bucket elsewhere: the one
    // place every drive's write, removal and rename is judged (audit full-1 H2).
    if (c->share_read_only && method != "GET" && method != "HEAD")
        return false;
    // Nothing to judge leaves the verdict at its allowed default, decided before any copy.
    if (!needs_judging(c->anonymous ? nullptr : c->user.get()))
        return true;
    s3_request& r = c->req;
    // The request is judged as the S3 operation it stands for, and put back as it was.
    const std::string_view old_method = r.method;
    // A drive's stand-in names no object of its own, and keeps the room of the names it is judged for.
    const bool bare = r.bucket.empty() && r.key.empty();
    std::string old_bucket, old_key;
    if (!bare)
    {
        old_bucket = std::move(r.bucket);
        old_key    = std::move(r.key);
    }
    auto old_query = std::move(r.query);
    // What judging leaves on the request is the request's own again afterwards, as its method and names are.
    const uint8_t old_need = std::exchange(c->acl_need, uint8_t{0});
    const bool old_hide = c->hide_missing, old_admitted = c->policy_admitted, old_replica = c->replica,
               old_by_acl = c->by_acl;
    r.method = method;
    r.bucket.assign(bucket);
    r.key.assign(key);
    r.query = std::move(query);
    auth_verdict v;
    static const std::vector<header_ref> none;
    request_view rv;
    rv.method  = r.method;
    rv.headers = &none;
    rv.bucket  = r.bucket;
    rv.key     = r.key;
    if (needs_judging(c->anonymous ? nullptr : c->user.get()))
    {
        v.anonymous = c->anonymous;
        v.user      = c->user;
        v.principal = c->principal;
        apply_policy(c, rv, v);
    }
    // A request the bucket left to the object's own grants is admitted only by them, read while r.bucket is the one judged.
    if (v.allowed && c->acl_need)
        v.allowed = m && acl_admits(c, *m);
    c->acl_need        = old_need;
    c->hide_missing    = old_hide;
    c->policy_admitted = old_admitted;
    c->replica         = old_replica;
    c->by_acl          = old_by_acl;
    r.method = old_method;
    if (bare)
    {
        r.bucket.clear();
        r.key.clear();
    }
    else
    {
        r.bucket = std::move(old_bucket);
        r.key    = std::move(old_key);
    }
    r.query  = std::move(old_query);
    return v.allowed;
}

void storage_run::app_forward(const std::shared_ptr<conn>& c, std::string_view method, std::string bucket,
                              std::string key, std::string_view extra_name, std::string extra_value,
                              std::vector<std::pair<std::string, std::string>> query)
{
    s3_request& r = c->req;
    r.method = method;
    r.bucket = std::move(bucket);
    r.key    = std::move(key);
    r.query  = std::move(query);
    r.app = app_none;
    if (!extra_name.empty())
    {
        c->app_header = std::move(extra_value);
        r.headers.push_back({extra_name, c->app_header});
    }
    request_view rv;
    rv.method  = r.method;
    rv.headers = &r.headers;
    rv.bucket  = r.bucket;
    rv.key     = r.key;
    // The verdict is filled only for a request that is judged: a principal copied per GET is an allocation.
    auth_verdict v;
    if (needs_judging(c->anonymous ? nullptr : c->user.get()))
    {
        v.anonymous = c->anonymous;
        v.user      = c->user;
        v.principal = c->principal;
        apply_policy(c, rv, v);
    }
    if (!v.allowed)
    {
        c->on_answer = nullptr;
        app_reply(c, 403, "Access denied.\n");
        return;
    }
    c->hook = nullptr;
    hook_request(c);
}

void storage_run::app_list(std::string bucket, list_query q, std::function<void(st, list_page)> done)
{
    // Page after page into one, each page's answer holding the walk, up to the bound of a listing.
    struct pager
    {
        std::string bucket;
        list_query q;
        list_page all;
        std::function<void(st, list_page)> done;
        std::weak_ptr<pager> self;
        std::function<void()> step;
    };
    auto p = std::make_shared<pager>();
    p->bucket = std::move(bucket);
    p->q = std::move(q);
    p->done = std::move(done);
    p->self = p;
    pager* raw = p.get();
    raw->step = [this, raw]()
    {
        m_node.list(raw->bucket, raw->q, [raw, hold = raw->self.lock()](st s, list_page page)
        {
            // The first page is the listing so far; a later one is appended.
            if (raw->all.objects.empty())
                raw->all.objects = std::move(page.objects);
            else
                std::move(page.objects.begin(), page.objects.end(), std::back_inserter(raw->all.objects));
            if (raw->all.prefixes.empty())
                raw->all.prefixes = std::move(page.prefixes);
            else
                std::move(page.prefixes.begin(), page.prefixes.end(), std::back_inserter(raw->all.prefixes));
            if (s == st::ok && page.truncated && raw->all.objects.size() + raw->all.prefixes.size() < listing_max)
            {
                raw->q.resume_at  = page.resume_at;
                raw->q.has_resume = true;
                raw->step();
                return;
            }
            raw->all.truncated = s == st::ok && page.truncated;
            auto finish = std::move(raw->done);
            finish(s, std::move(raw->all));
        });
    };
    raw->step();
}

// ─── WebDAV ─────────────────────────────────────────────────────────────────

void storage_run::op_dav(const std::shared_ptr<conn>& c)
{
    s3_request& r = c->req;
    if (r.method == "OPTIONS")
    {
        response resp;
        resp.headers.emplace_back("DAV", "1, 2, 3");
        resp.headers.emplace_back("MS-Author-Via", "DAV");
        resp.headers.emplace_back("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, COPY, MOVE, LOCK, UNLOCK");
        send_response(c, std::move(resp));
        return;
    }
    if (!app_login(c, "socketley"))
        return;
    // A Nextcloud client's files are its own user's.
    if (c->nextcloud && !c->nc_user.empty() && (!c->user || c->user->id != c->nc_user))
    {
        app_reply(c, 403, "Those are another user's files.\n");
        return;
    }
    // A path that begins with a share's name is in the share's bucket and folder, by its settings.
    if (!dav_route(c))
        return;
    std::string bucket, key;
    if (!split_dav(r.key, bucket, key, c->dav_share.get()))
    {
        app_reply(c, 400, "That is no name a file or a folder may have.\n");
        return;
    }
    if (c->dav_share && c->dav_share->read_only &&
        (r.method == "PUT" || r.method == "DELETE" || r.method == "MKCOL" || r.method == "MOVE" || r.method == "POST" ||
         r.method == "PROPPATCH" || r.method == "LOCK"))
    {
        app_reply(c, 403, "The share is read-only.\n");
        return;
    }
    // A file's upload in parts, S3's multipart under the drive's sign-in, so a browser sends a large file's parts
    // side by side: POST ?uploads begins it, PUT ?partNumber&uploadId streams a part, POST ?uploadId completes it
    // and DELETE ?uploadId abandons it, each judged by the policies as the S3 operation it is; GET ?uploadId lists the
    // parts that arrived, so an upload broken off is taken up again where it stopped.
    const bool file = !bucket.empty() && !key.empty() && key.back() != '/';
    if (file && ((r.method == "POST" && (r.has_query("uploads") || r.has_query("uploadId"))) ||
                 ((r.method == "PUT" || r.method == "DELETE" || r.method == "GET") && r.has_query("uploadId"))))
    {
        std::vector<std::pair<std::string, std::string>> mpu;
        for (auto& q : r.query)
            if (q.first == "uploads" || q.first == "uploadId" || q.first == "partNumber" || q.first == "max-parts" ||
                q.first == "part-number-marker")
                mpu.push_back(std::move(q));
        app_forward(c, r.method, std::move(bucket), std::move(key), {}, {}, std::move(mpu));
        return;
    }
    // A folder read with ?list is its listing as the web interface reads it: compact JSON, with an ETag of its own so
    // a look for changes that finds none is a 304 and no body.
    if ((r.method == "GET" || r.method == "HEAD") && !bucket.empty() && r.has_query("list"))
    {
        if (!key.empty() && key.back() != '/')
            key += '/';
        dav_list(c, std::move(bucket), std::move(key));
        return;
    }
    // A folder read with ?zip is one archive of everything under it, or of the names ?n= gives, files or folders.
    if ((r.method == "GET" || r.method == "HEAD") && !bucket.empty() && r.has_query("zip"))
    {
        if (!key.empty() && key.back() != '/')
            key += '/';
        if (!app_lists(c, bucket, key, false))
        {
            app_reply(c, 403, "Access denied.\n");
            return;
        }
        std::vector<std::string> only;
        for (const auto& [k, v] : r.query)
            if (k == "n" && !v.empty())
                only.push_back(v);
        std::string archive = key.empty() ? bucket : key.substr(0, key.size() - 1);
        archive = archive.substr(archive.rfind('/') + 1);
        zip_start(c, std::move(bucket), std::move(key), std::move(only), std::move(archive), nullptr);
        return;
    }
    // A file read with ?download is saved by a browser, under its own name.
    if (r.method == "GET" && file && r.has_query("download"))
    {
        std::vector<std::pair<std::string, std::string>> q;
        q.emplace_back("response-content-disposition", attachment_of(key));
        app_forward(c, "GET", std::move(bucket), std::move(key), {}, {}, std::move(q));
        return;
    }
    // A file's PUT streams down the S3 path as it arrives; anything else is read whole first, which is nothing for
    // the methods that carry no body.
    if (r.method == "PUT" && file && !apple_double_key(key))
    {
        dav_put(c, std::move(bucket), std::move(key));
        return;
    }
    if (r.chunked || (r.has_content_length && r.content_length > app_body_limit))
    {
        r.keep_alive = false;
        app_reply(c, 413, "Request body too large.\n");
        return;
    }
    collect_body(c, app_body_limit);
}

void storage_run::dav_put(const std::shared_ptr<conn>& c, std::string bucket, std::string key)
{
    // A file written over is changed; one made also changes its folder, which is asked only when a lock there is
    // in the way, and the body waits unread until it is known. A refused body is not read, so its connection closes.
    // The If header's ETags of other shards' keys come first, the body unread meanwhile.
    const phase was = c->ph;
    c->ph = phase::hook_wait;
    if (!dav_if_fetch(c, [this, bucket, key, was](const std::shared_ptr<conn>& cc)
    {
        if (cc->ph != phase::hook_wait)
            return;
        cc->ph = was;
        dav_put(cc, bucket, key);
    }))
        return;
    c->ph = was;
    const bool keep = c->req.keep_alive;
    c->req.keep_alive = false;
    if (!dav_may_change(c, bucket, key, false, false))
        return;
    c->req.keep_alive = keep;
    if (m_locks.size() && m_locks.may_change(bucket, key, false, true, {}, lock_principal(*c),
                                             static_cast<int64_t>(m_store.now_ms())) != fs::fs_err::ok)
    {
        c->ph = phase::hook_wait;
        std::weak_ptr<conn> weak = c;
        m_store.stat_object(bucket, key, [this, weak, bucket, key](st s, const object_meta&)
        {
            auto cc = weak.lock();
            if (!cc || cc->dead || cc->ph != phase::hook_wait)
                return;
            const bool keep2 = cc->req.keep_alive;
            cc->req.keep_alive = false;
            if (s != st::ok && !dav_may_change(cc, bucket, key, false, true, false))
                return;
            cc->req.keep_alive = keep2;
            dav_put_now(cc, bucket, key);
        });
        return;
    }
    dav_put_now(c, std::move(bucket), std::move(key));
}

void storage_run::dav_drive_gate(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& key,
                                 bool remove, std::function<void(const std::shared_ptr<conn>&)> then)
{
    // A share's veto, extensions_denied and worm hold a WebDAV change as they hold a drive's, through the same open.
    const dav_view* v = c->dav_share.get();
    const bool guarded = v && v->guards() && v->bucket == bucket;
    if (guarded && !m_fs_backing)
        m_fs_backing = std::make_shared<storage_backing>(*this);
    if (!m_fs_backing || key.empty() || key.back() == '/')
    {
        then(c);
        return;
    }
    // Shard 0's table with no open in it, no folder rename under way and the locks kept here: the open would be let in
    // with nothing to break, and is let go at once, so it is not made.
    if (!guarded && m_store.shard() == 0 && m_handles.size() == 0 && !lock_home_elsewhere(bucket))
    {
        m_gate_key.assign(bucket);
        m_gate_key.push_back('\0');
        m_gate_key.append(key);
        if (!m_handles.moving(m_gate_key))
        {
            then(c);
            return;
        }
    }
    const phase was = c->ph;
    c->ph = phase::hook_wait;
    fs::share sh;
    sh.name = bucket;
    sh.bucket = bucket;
    if (guarded)
    {
        sh.name = v->name;
        sh.prefix = v->prefix;
        sh.veto = v->veto;
        sh.denied_ext = v->denied_ext;
        sh.worm_ms = v->worm_ms;
    }
    fs::who w;
    w.protocol = "webdav";
    w.user = c->user ? c->user->id : std::string();
    fs::open_ask ask;
    ask.uses = remove ? fs::use_delete : fs::use_write;
    ask.shares = fs::use_all;
    ask.overwrite = !remove;
    std::weak_ptr<conn> weak = c;
    m_fs_backing->open(w, sh, key, ask, [this, weak, was, guarded, bucket, key, then = std::move(then)](fs::fs_err e,
                                                                                std::shared_ptr<fs::handle> h,
                                                                                fs::open_got)
    {
        // The open is let go at once: it was asked only for what the table says and for the breaks it makes.
        if (h)
            h->closing([](bool, bool) {});
        h.reset();
        auto cc = weak.lock();
        if (!cc || cc->dead || cc->ph != phase::hook_wait)
            return;
        cc->ph = was;
        if (e == fs::fs_err::sharing || e == fs::fs_err::delete_pending)
        {
            // The body is not read, so the connection cannot be reused.
            cc->req.keep_alive = false;
            app_reply(cc, 423, "A network drive's client has the file open and does not share it.\n");
            return;
        }
        if (guarded && (e == fs::fs_err::access || e == fs::fs_err::not_found))
        {
            cc->req.keep_alive = false;
            app_reply(cc, e == fs::fs_err::access ? 403 : 404,
                      e == fs::fs_err::access ? "The share does not let this file be changed (worm or a denied ending).\n"
                                              : "The share hides that name.\n");
            return;
        }
        // Another client caches writes of it: they are given up first (recall_writes), as for an S3 PUT.
        if (e == fs::fs_err::breaking)
        {
            cc->ph = phase::hook_wait;
            std::weak_ptr<conn> w2 = cc;
            recall_writes(bucket, key, fs::break_proto::webdav, [w2, was, then]()
            {
                auto c3 = w2.lock();
                if (!c3 || c3->dead || c3->ph != phase::hook_wait)
                    return;
                c3->ph = was;
                then(c3);
            });
            return;
        }
        then(cc);
    });
}

void storage_run::dav_put_now(const std::shared_ptr<conn>& c, std::string bucket, std::string key)
{
    if (m_fs_backing && c->drive_gated != c->req.request_id)
    {
        c->drive_gated = c->req.request_id;
        dav_drive_gate(c, bucket, key, false, [this, bucket, key](const std::shared_ptr<conn>& cc)
        {
            dav_put_now(cc, bucket, key);
        });
        return;
    }
    c->drive_gated.clear();
    // WebDAV clients count an upload as 201 Created and read an S3 200 as neither that nor 204. A Nextcloud client
    // that sent its file's time hears it was taken (else it sets it again with a PROPPATCH).
    const bool oc_mtime = !c->req.header("x-oc-mtime").empty();
    c->on_answer = [this, oc_mtime, bucket, key](const std::shared_ptr<conn>& cc, response& resp)
    {
        if (resp.status == 200)
        {
            resp.status = 201;
            resp.body.clear();
            std::erase_if(resp.headers, [](const auto& h) { return h.first == "Content-Type"; });
            if (oc_mtime)
                resp.headers.emplace_back("X-OC-MTime", "accepted");
        }
        dav_quota_status(resp);
        if (resp.status != 201 || !cc->nextcloud)
        {
            send_response(cc, std::move(resp));
            return;
        }
        // A Nextcloud client keeps the file's id and ETag from the answer; without them its next sync takes every
        // file it uploaded for changed and writes its metadata again.
        auto out = std::make_shared<response>(std::move(resp));
        std::weak_ptr<conn> weak = cc;
        m_store.stat_object(bucket, key, [this, weak, out, bucket, key](st s, const object_meta& m)
        {
            auto c2 = weak.lock();
            if (!c2 || c2->dead)
                return;
            if (s == st::ok)
            {
                out->headers.emplace_back("OC-FileId", nextcloud::oc_id(file_id_of(m, bucket, key)));
                out->headers.emplace_back("OC-ETag", "\"" + std::string(m.etag()) + "\"");
            }
            send_response(c2, std::move(*out));
        });
    };
    app_forward(c, "PUT", std::move(bucket), std::move(key));
}

void storage_run::dav_body(const std::shared_ptr<conn>& c)
{
    if (!dav_if_fetch(c, [this](const std::shared_ptr<conn>& cc) { dav_body(cc); }))
        return;
    s3_request& r = c->req;
    std::string bucket, key;
    if (!split_dav(r.key, bucket, key, c->dav_share.get()))
    {
        app_reply(c, 400, "That is no name a file or a folder may have.\n");
        return;
    }
    const std::string_view m = r.method;
    const bool folder_path = key.empty() || key.back() == '/';

    if (!r.apple_seen && apple_double_key(key) &&
        (m == "GET" || m == "HEAD" || m == "PUT" || m == "DELETE" || m == "PROPFIND" || m == "MOVE" || m == "COPY"))
    {
        dav_apple(c, std::move(bucket), std::move(key));
        return;
    }
    if (m == "PROPFIND")
    {
        dav_propfind(c, bucket, key);
        return;
    }
    if (m == "GET" && r.has_query("trash") && !bucket.empty() && folder_path)
    {
        dav_trash(c, std::move(bucket), std::move(key));
        return;
    }
    if (m == "POST" && r.has_query("restore") && !bucket.empty() && !folder_path)
    {
        dav_restore(c, std::move(bucket), std::move(key));
        return;
    }
    // A ZIP posted to with ?unzip is unpacked on the server into a folder beside it named as it is without its
    // extension, numbered when that name is taken.
    if (m == "POST" && r.has_query("unzip") && !bucket.empty() && !folder_path)
    {
        std::string dst = key;
        const size_t slash = dst.rfind('/');
        // A name that is all extension, as ".zip" is, keeps it, or its folder would be the bucket's root.
        if (const size_t dot = dst.rfind('.'); dot != std::string::npos && dot > (slash == std::string::npos ? 0 : slash + 1))
            dst.resize(dot);
        unzip_start(c, std::move(bucket), std::move(key), std::move(dst));
        return;
    }
    if (m == "PROPPATCH")
    {
        if (!dav_may_change(c, bucket, key, false, false))
            return;
        dav_proppatch(c, bucket, key);
        return;
    }
    if (m == "LOCK")
    {
        dav_lock(c, std::move(bucket), std::move(key));
        return;
    }
    if (m == "UNLOCK")
    {
        dav_unlock(c, std::move(bucket), std::move(key));
        return;
    }
    if (m == "MKCOL")
    {
        // A body would say what to make the folder of, which no type here says (RFC 4918 9.3).
        if (!c->body.empty())
        {
            app_reply(c, 415, "MKCOL takes no body.\n");
            return;
        }
        if (bucket.empty())
        {
            app_reply(c, 403, "The root holds buckets, made by MKCOL /~dav/<bucket>/.\n");
            return;
        }
        if (key.empty())
        {
            // A folder at the root is a bucket.
            c->on_answer = [this](const std::shared_ptr<conn>& cc, response& resp)
            {
                response out;
                out.status = resp.status == 200 ? 201 : resp.status == 409 ? 405 : resp.status;
                send_response(cc, std::move(out));
            };
            app_forward(c, "PUT", std::move(bucket), {});
            return;
        }
        if (!app_allowed(c, "PUT", bucket, key))
        {
            app_reply(c, 403, "Access denied.\n");
            return;
        }
        // A folder is the empty object its name ends in a slash, which S3 browsers show as one too.
        std::string marker = key.back() == '/' ? key : key + "/";
        if (!dav_may_change(c, bucket, marker, false, true))
            return;
        std::weak_ptr<conn> weak = c;
        list_query q;
        q.prefix   = marker;
        q.max_keys = 1;
        // A folder that exists, by its marker or by anything under it, is 405 and written nothing, as RFC 4918 has
        // it: clients make a file's folder before each upload, and a write each time would queue them on one key.
        // A file of the folder's name is 405 as well: MKCOL makes nothing over what is mapped (RFC 4918 9.3.1).
        const std::string file = marker.substr(0, marker.size() - 1);
        m_node.list(bucket, q, [this, weak, bucket, marker, file](st s, list_page p)
        {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (s == st::ok && (!p.objects.empty() || !p.prefixes.empty()))
            {
                app_reply(cc, 405, "The folder exists.\n");
                return;
            }
            m_store.stat_object(bucket, file, [this, weak, bucket, marker](st fst, const object_meta& fm)
            {
            auto cc2 = weak.lock();
            if (!cc2 || cc2->dead)
                return;
            if (fst == st::ok && !is_delete_marker(fm))
            {
                app_reply(cc2, 405, "A file of that name is there.\n");
                return;
            }
            s3_error err;
            object_meta meta;
            meta.content_type = "application/x-directory";
            auto w = put_whole(bucket, marker, std::move(meta), std::string{}, [this, weak, bucket, marker](st s2, const put_result*)
            {
                auto c2 = weak.lock();
                if (!c2 || c2->dead)
                    return;
                if (s2 != st::ok || !c2->nextcloud)
                {
                    app_reply(c2, s2 == st::ok ? 201 : s2 == st::no_such_bucket ? 409 : 507);
                    return;
                }
                // The folder's id and ETag as its listing gives them, which a Nextcloud client keeps from here.
                response out;
                out.status = 201;
                out.headers.emplace_back("OC-FileId", nextcloud::oc_id(fs::default_file_id(bucket, marker)));
                out.headers.emplace_back("OC-ETag", "\"" + std::to_string(m_store.folder_change_count(bucket, marker)) + "\"");
                send_response(c2, std::move(out));
            }, err);
            if (!w)
                app_reply(cc2, err.status ? err.status : 500, err.message + "\n");
            });
        });
        return;
    }
    if (bucket.empty())
    {
        if (m == "GET" || m == "HEAD")
        {
            dav_collection(c, bucket, key);
            return;
        }
        app_reply(c, 405, "The root is read only.\n");
        return;
    }

    // A path without a trailing slash may be a file or a folder, which only a look tells apart.
    auto proceed = [this](const std::shared_ptr<conn>& cc, std::string b, std::string k, bool folder)
    {
        const std::string_view method = cc->req.method;
        if (folder)
        {
            if (method == "GET" || method == "HEAD")
                dav_collection(cc, b, k);
            else if (method == "DELETE" || method == "COPY" || method == "MOVE")
            {
                std::string dst_b, dst_k;
                if (method != "DELETE")
                {
                    const std::string_view dest = cc->req.header("destination");
                    std::string decoded;
                    if (!dav_url_rest(dest, cc->dav_share.get(), decoded))
                    {
                        app_reply(cc, 400, "A Destination under /~dav/ is needed.\n");
                        return;
                    }
                    if (!dav_destination(cc, decoded))
                        return;
                    if (!split_dav(decoded, dst_b, dst_k, cc->dav_share.get()))
                    {
                        app_reply(cc, 400, "That Destination is no name a file or a folder may have.\n");
                        return;
                    }
                    if (dst_b.empty())
                    {
                        app_reply(cc, 403, "A folder is copied into a bucket.\n");
                        return;
                    }
                    if (!dst_k.empty() && dst_k.back() != '/')
                        dst_k += '/';
                }
                std::string prefix = k.empty() || k.back() == '/' ? k : k + "/";
                // Onto itself every copy lands on its own source and the move then removes it; into itself, or onto
                // a folder above it up to the bucket's root, the copies land where the listing is still walking
                // (RFC 4918 9.8.5, 9.9.4).
                if (method != "DELETE" && dst_b == b && (dst_k.starts_with(prefix) || prefix.starts_with(dst_k)))
                {
                    app_reply(cc, 403, "A folder is not copied or moved onto itself or into itself.\n");
                    return;
                }
                // What goes from the source and what comes to the Destination are each changed, all under them.
                if ((method == "COPY" ? !dav_if_holds(cc, b, prefix) : !dav_may_change(cc, b, prefix, true, true)) ||
                    (method != "DELETE" && !dav_may_change(cc, dst_b, dst_k, true, true, false)))
                    return;
                if (prefix.empty() && method == "DELETE")
                {
                    if (cc->req.has_query("contents"))
                    {
                        dav_purge(cc, std::move(b));
                        return;
                    }
                    // A bucket removed through its folder is removed only empty, as DeleteBucket is.
                    cc->on_answer = [this](const std::shared_ptr<conn>& c2, response& resp)
                    {
                        response out;
                        out.status = resp.status;
                        // Said in words, since the S3 body is XML a file manager would show as it is.
                        if (resp.status == 409)
                            out.body = "The library still holds files; delete it with its contents.\n";
                        send_response(c2, std::move(out));
                    };
                    app_forward(cc, "DELETE", std::move(b), {});
                    return;
                }
                if (method == "DELETE")
                {
                    dav_tree(cc, std::move(b), std::move(prefix), {}, {}, false);
                    return;
                }
                const bool copy = method == "COPY";
                // A COPY of Depth 0 takes the folder alone, none of what it holds (RFC 4918 9.8.3).
                const bool shallow = copy && cc->req.header("depth") == "0";
                std::weak_ptr<conn> weak = cc;
                dav_unless_taken(cc, dst_b, dst_k, true, [this, weak, b, prefix, dst_b, dst_k, copy, shallow]()
                {
                    auto c2 = weak.lock();
                    if (!c2 || c2->dead)
                        return;
                    dav_clear(c2, dst_b, dst_k.substr(0, dst_k.size() - 1),
                              [this, weak, b, prefix, dst_b, dst_k, copy, shallow](bool ok)
                    {
                        auto c3 = weak.lock();
                        if (!c3 || c3->dead)
                            return;
                        if (!ok)
                        {
                            app_reply(c3, 403, "What is at the Destination could not be taken away.\n");
                            return;
                        }
                        if (shallow)
                        {
                            if (!app_allowed(c3, "PUT", dst_b, dst_k))
                            {
                                app_reply(c3, 403, "Access denied.\n");
                                return;
                            }
                            s3_error err;
                            object_meta meta;
                            meta.content_type = "application/x-directory";
                            auto w = put_whole(dst_b, dst_k, std::move(meta), std::string{}, [this, weak](st s2, const put_result*)
                            {
                                if (auto c4 = weak.lock(); c4 && !c4->dead)
                                    app_reply(c4, s2 == st::ok ? 201 : s2 == st::no_such_bucket ? 409 : 507);
                            }, err);
                            if (!w)
                                app_reply(c3, err.status ? err.status : 500, err.message + "\n");
                            return;
                        }
                        dav_tree(c3, b, prefix, dst_b, dst_k, copy);
                    });
                });
            }
            else
                app_reply(cc, 405, "Not a method of a folder.\n");
            return;
        }
        if (method == "GET" || method == "HEAD")
        {
            app_forward(cc, method == "GET" ? "GET" : "HEAD", std::move(b), std::move(k));
            return;
        }
        if (method == "DELETE")
        {
            if (!dav_may_change(cc, b, k, false, true))
                return;
            if (m_fs_backing && cc->drive_gated != cc->req.request_id)
            {
                cc->drive_gated = cc->req.request_id;
                dav_drive_gate(cc, b, k, true, [this](const std::shared_ptr<conn>& c2) { dav_body(c2); });
                return;
            }
            cc->drive_gated.clear();
            cc->on_answer = [this, b, k](const std::shared_ptr<conn>& c2, response& resp)
            {
                if (resp.status != 204)
                {
                    send_response(c2, std::move(resp));
                    return;
                }
                std::weak_ptr<conn> weak = c2;
                dav_locks_gone(b, k, false, [this, weak, out = std::move(resp)]() mutable
                {
                    if (auto c3 = weak.lock(); c3 && !c3->dead)
                        send_response(c3, std::move(out));
                });
            };
            app_forward(cc, "DELETE", std::move(b), std::move(k));
            return;
        }
        if (method == "COPY" || method == "MOVE")
        {
            const std::string_view dest = cc->req.header("destination");
            std::string decoded, dst_b, dst_k;
            if (!dav_url_rest(dest, cc->dav_share.get(), decoded))
            {
                app_reply(cc, 400, "A Destination under /~dav/ is needed.\n");
                return;
            }
            if (!dav_destination(cc, decoded))
                return;
            if (!split_dav(decoded, dst_b, dst_k, cc->dav_share.get()))
            {
                app_reply(cc, 400, "That Destination is no name a file or a folder may have.\n");
                return;
            }
            // A Destination with a slash names the resource all the same, a file once this lands there.
            while (!dst_k.empty() && dst_k.back() == '/')
                dst_k.pop_back();
            if (dst_b.empty() || dst_k.empty())
            {
                app_reply(cc, 409, "A file's Destination is a file.\n");
                return;
            }
            // A share's veto and extensions_denied hold the name a COPY or MOVE makes as they hold a PUT's.
            if (const dav_view* v = cc->dav_share.get(); v && v->guards() && v->bucket == dst_b)
            {
                fs::share sh;
                sh.prefix = v->prefix;
                sh.veto = v->veto;
                sh.denied_ext = v->denied_ext;
                if (fs::vetoed(sh, dst_k) || fs::ext_denied(sh, dst_k))
                {
                    app_reply(cc, 403, "The share does not let a file of that name be made.\n");
                    return;
                }
            }
            if (dst_b == b && dst_k == k)
            {
                app_reply(cc, 403, "A file is not copied or moved onto itself.\n");
                return;
            }
            const bool move = method == "MOVE";
            if (move && !app_allowed(cc, "DELETE", b, k))
            {
                app_reply(cc, 403, "Access denied.\n");
                return;
            }
            if ((move ? !dav_may_change(cc, b, k, false, true) : !dav_if_holds(cc, b, k)) ||
                !dav_may_change(cc, dst_b, dst_k, false, true, false))
                return;
            // A folder of the Destination's name goes first when it may be written over; a file there is replaced.
            std::weak_ptr<conn> weak = cc;
            const auto go = [this, weak, b, k, dst_b, dst_k, move](bool ok)
            {
                auto c2 = weak.lock();
                if (!c2 || c2->dead)
                    return;
                if (!ok)
                {
                    app_reply(c2, 403, "What is at the Destination could not be taken away.\n");
                    return;
                }
                if (move && dst_b == b)
                    dav_rename(c2, b, k, dst_k);
                else
                    dav_copy_file(c2, b, k, dst_b, dst_k, move);
            };
            list_query probe;
            probe.prefix   = dst_k + "/";
            probe.max_keys = 1;
            m_node.list(dst_b, probe, [this, weak, dst_b, dst_k, go](st s, list_page p)
            {
                auto c2 = weak.lock();
                if (!c2 || c2->dead)
                    return;
                if (s != st::ok || (p.objects.empty() && p.prefixes.empty()))
                {
                    // A file at the Destination is replaced, which the answer says.
                    m_store.stat_object(dst_b, dst_k, [weak, go](st fs, const object_meta& fm)
                    {
                        if (auto c3 = weak.lock(); c3 && !c3->dead)
                            c3->dav_replaced = fs == st::ok && !is_delete_marker(fm);
                        go(true);
                    });
                    return;
                }
                c2->dav_replaced = true;
                if (const std::string_view o = c2->req.header("overwrite"); o == "F" || o == "f")
                {
                    app_reply(c2, 412, "The Destination exists, and Overwrite is F.\n");
                    return;
                }
                dav_clear(c2, dst_b, dst_k, go);
            });
            return;
        }
        app_reply(cc, 405, "Not a method of a file.\n");
    };
    if (folder_path)
    {
        proceed(c, std::move(bucket), std::move(key), true);
        return;
    }
    if (m_store.file_known(bucket, key) == true)
    {
        proceed(c, std::move(bucket), std::move(key), false);
        return;
    }
    std::weak_ptr<conn> weak = c;
    m_store.stat_object(bucket, key, [this, weak, bucket, key, proceed](st s, const object_meta&)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (s == st::ok)
        {
            proceed(cc, bucket, key, false);
            return;
        }
        // No file of the name: a folder of it, when anything is under it.
        list_query q;
        q.prefix   = key + "/";
        q.max_keys = 1;
        m_node.list(bucket, q, [this, weak, bucket, key, proceed](st s2, list_page p)
        {
            auto c2 = weak.lock();
            if (!c2 || c2->dead)
                return;
            if (s2 != st::ok || (p.objects.empty() && p.prefixes.empty()))
            {
                app_reply(c2, 404, "Not found.\n");
                return;
            }
            proceed(c2, bucket, key, true);
        });
    });
}

void storage_run::dav_list(const std::shared_ptr<conn>& c, std::string bucket, std::string prefix)
{
    if (!m_store.has_bucket(bucket))
    {
        app_reply(c, 404, "No such bucket.\n");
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
    app_list(bucket, std::move(q), [this, weak, prefix](st s, list_page p)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (s != st::ok || (!prefix.empty() && p.objects.empty() && p.prefixes.empty()))
        {
            app_reply(cc, 404, "Not found.\n");
            return;
        }
        // {"d":[name,...],"f":[[name,size,mtime_ms,type],...]}: a quarter of a PROPFIND's bytes for each entry.
        std::string x;
        x.reserve(64 + p.prefixes.size() * 24 + p.objects.size() * 72);
        x += "{\"d\":[";
        bool first = true;
        for (const std::string& sub : p.prefixes)
        {
            x += first ? "\"" : ",\"";
            x += socketley::json::escape(last_name(sub));
            x += '"';
            first = false;
        }
        x += "],\"f\":[";
        first = true;
        for (const list_entry& e : p.objects)
        {
            if (e.key == prefix)
                continue;
            x += first ? "[\"" : ",[\"";
            x += socketley::json::escape(last_name(e.key));
            x += "\",";
            x += std::to_string(e.meta.size);
            x += ',';
            x += std::to_string(e.meta.mtime_ms);
            x += ",\"";
            x += socketley::json::escape(e.meta.content_type.empty() ? std::string_view("application/octet-stream")
                                                         : std::string_view(e.meta.content_type.str()));
            x += "\"]";
            first = false;
        }
        x += "]}";
        // FNV-1a over the listing: the same names, sizes, times and types are the same tag.
        uint64_t h = 1469598103934665603ull;
        for (const unsigned char ch : x)
            h = (h ^ ch) * 1099511628211ull;
        static constexpr char hexd[] = "0123456789abcdef";
        std::string tag = "\"l";
        for (int i = 60; i >= 0; i -= 4)
            tag += hexd[(h >> i) & 15];
        tag += '"';
        response resp;
        resp.headers.emplace_back("ETag", tag);
        resp.headers.emplace_back("Cache-Control", "no-cache");
        if (etag_list_matches(cc->req.header("if-none-match"), tag.substr(1, tag.size() - 2)))
            resp.status = 304;
        else
        {
            resp.status = 200;
            resp.headers.emplace_back("Content-Type", "application/json");
            resp.body = std::move(x);
        }
        send_response(cc, std::move(resp));
    });
}

void storage_run::dav_propfind(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& key)
{
    // A body is a propfind document or nothing; what does not parse as one is the client's mistake (RFC 4918 9.1).
    if (!c->body.empty())
    {
        xml::node doc;
        if (!xml::reader(c->body).document(doc) || doc.name != "propfind" || doc.ns != "DAV:")
        {
            app_reply(c, 400, "A PROPFIND's body is a well-formed DAV:propfind.\n");
            return;
        }
    }
    const std::string_view depth = c->req.header("depth");
    const bool children = depth != "0";
    // The root: every bucket its user owns, every bucket a policy lets the user list, or every bucket for an admin.
    if (bucket.empty())
    {
        std::string x(multistatus_head);
        const std::string root = c->dav_share ? c->dav_share->root : std::string("/~dav/");
        dir_response(x, root, "", 0);
        if (children)
        {
            for (const std::string& name : dav_listed_shares(c))
            {
                std::string h = root;
                url_encode_to(h, name, true);
                h += '/';
                dir_response(x, h, name, 0);
            }
            for (const bucket_info& b : m_store.buckets())
                if (lists_bucket(c, b) && !names_a_share(b.name))
                    dir_response(x, dav_href(b.name, {}, c->dav_share.get()), b.name, b.created_ms,
                                 b.owner.empty() ? default_owner : std::string_view(b.owner));
        }
        x += "</D:multistatus>";
        app_reply(c, 207, shaped_propfind(c->body, std::move(x)), "application/xml; charset=utf-8");
        return;
    }
    if (!m_store.has_bucket(bucket))
    {
        app_reply(c, 404, "No such bucket.\n");
        return;
    }
    if (!app_lists(c, bucket, key.empty() || key.back() == '/' ? key : key + "/", true))
    {
        app_reply(c, 403, "Access denied.\n");
        return;
    }
    std::weak_ptr<conn> weak = c;
    // The listing under the path as a folder, and the file of its name when it has no slash.
    auto list_folder = [this, weak, bucket, children](std::string prefix, bool must_exist)
    {
        // RFC 4331: what the folder's bucket may still take and holds, as a drive's free space is told (fs_space),
        // known before the folder is listed.
        struct space_wait
        {
            std::string quota;
            std::function<void()> then;
        };
        auto sw = std::make_shared<space_wait>();
        if (m_fs_backing)
        {
            fs::share sh;
            sh.bucket = bucket;
            m_fs_backing->space(fs::who{}, sh, [sw](uint64_t total, uint64_t free)
            {
                if (total)
                {
                    std::string& q = sw->quota;
                    q.reserve(128);
                    q += "<D:quota-available-bytes>";
                    q += std::to_string(free);
                    q += "</D:quota-available-bytes><D:quota-used-bytes>";
                    q += std::to_string(total - free);
                    q += "</D:quota-used-bytes>";
                }
                if (sw->then)
                    sw->then();
                else
                    sw->then = [] {};
            });
        }
        const std::shared_ptr<const std::string> quota(sw, &sw->quota);
        list_query q;
        q.prefix    = prefix;
        q.delimiter = "/";
        q.max_keys  = children ? 1000 : 1;
        auto answer = [this, weak, bucket, prefix, children, must_exist, quota](st s, list_page p)
        {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (s != st::ok || (must_exist && p.objects.empty() && p.prefixes.empty()))
            {
                app_reply(cc, 404, "Not found.\n");
                return;
            }
            auto page = std::make_shared<list_page>(std::move(p));
            const auto build = [this, weak, bucket, prefix, children, quota, page](const std::vector<uint64_t>& changes)
            {
                auto c2 = weak.lock();
                if (!c2 || c2->dead)
                    return;
                const list_page& pg = *page;
                std::string x(multistatus_head);
                // An entry's response is some 400 bytes: the body is made once, not grown entry by entry.
                x.reserve(1024 + 512 * (children ? pg.objects.size() + pg.prefixes.size() : 0));
                const dav_view* v = c2->dav_share.get();
                const bool writable = !(v && v->read_only);
                // A Nextcloud client's: the oc: properties, and each folder's ETag, which changes with anything below
                // it (fs_notify), so the client walks only into folders that changed.
                const auto nc_dir = [&](size_t i, const std::string& folder)
                {
                    if (!c2->nextcloud)
                        return std::string();
                    return "<D:getetag>\"" + std::to_string(i < changes.size() ? changes[i] : 0) + "\"</D:getetag>" +
                           nextcloud::oc_props(fs::default_file_id(bucket, folder), true, writable, 0, false);
                };
                // A share's own folder is the share, by its name.
                const std::string_view shown = v && prefix == v->prefix && !v->name.empty() ? std::string_view(v->name)
                                               : prefix.empty() ? std::string_view(bucket) : last_name(prefix);
                // A Nextcloud client refuses an item with no modify time ("invalid modification time") and a folder
                // has none of its own: the bucket's creation, which no change below it moves (its ETag does).
                const int64_t folder_ms = c2->nextcloud ? m_store.bucket_created_ms(bucket) : 0;
                const std::string folder_href = dav_href(bucket, prefix, v);
                dir_response(x, folder_href, shown, folder_ms, {}, dav_lockdiscovery(bucket, prefix, v) + *quota + nc_dir(0, prefix));
                if (children)
                {
                    // A child's locks are told only where it has one, which keeps a large folder's listing as it was.
                    const auto locks = [this, &bucket, v](const std::string& path)
                    {
                        return m_locks.size() && !m_locks.locks_on(bucket, path, static_cast<int64_t>(m_store.now_ms())).empty()
                                   ? dav_lockdiscovery(bucket, path, v) : std::string{};
                    };
                    for (size_t i = 0; i < pg.prefixes.size(); ++i)
                        dir_response(x, dav_href(bucket, pg.prefixes[i], v), last_name(pg.prefixes[i]), folder_ms, {},
                                     locks(pg.prefixes[i]) + nc_dir(i + 1, pg.prefixes[i]));
                    // One href's and one extra's room for every entry; most have no extra at all.
                    std::string href, extra;
                    for (const list_entry& e : pg.objects)
                        if (e.key != prefix)
                        {
                            extra.clear();
                            if (m_locks.size())
                                extra = locks(e.key);
                            if (c2->nextcloud)
                                extra += nextcloud::oc_props(file_id_of(e.meta, bucket, e.key), false, writable, e.meta.size,
                                                             nextcloud::previewable(e.meta.content_type.str()));
                            // A file of the folder is the folder's href and its name, encoded a byte at a time.
                            href.assign(folder_href);
                            url_encode_to(href, std::string_view(e.key).substr(prefix.size()), true);
                            file_response(x, href, last_name(e.key), e.meta, extra);
                        }
                }
                x += "</D:multistatus>";
                app_reply(c2, 207, shaped_propfind(c2->body, std::move(x)), "application/xml; charset=utf-8");
            };
            if (!cc->nextcloud)
            {
                build({});
                return;
            }
            // The folder's change values, its own first, asked of every shard.
            if (!m_fs_backing)
                m_fs_backing = std::make_shared<storage_backing>(*this);
            std::vector<std::string> folders{prefix};
            if (children)
                folders.insert(folders.end(), page->prefixes.begin(), page->prefixes.end());
            auto changes = std::make_shared<std::vector<uint64_t>>(folders.size());
            auto left = std::make_shared<size_t>(folders.size());
            fs::share sh;
            sh.bucket = bucket;
            for (size_t i = 0; i < folders.size(); ++i)
                m_fs_backing->folder_change(fs::who{}, sh, folders[i], [changes, left, i, build](uint64_t v)
                {
                    (*changes)[i] = v;
                    if (--*left == 0)
                        build(*changes);
                });
        };
        // Its children are every page of the folder; the folder alone is whether it has one entry.
        auto go = [this, bucket, q, answer, children]() mutable
        {
            if (children)
                app_list(bucket, std::move(q), std::move(answer));
            else
                m_node.list(bucket, q, std::move(answer));
        };
        // Now when the space is known already (one shard answers at once), else when it is.
        if (!m_fs_backing || sw->then)
            go();
        else
            sw->then = std::move(go);
    };
    if (key.empty() || key.back() == '/')
    {
        // A share's own folder is there though nothing is in it yet.
        list_folder(key, !key.empty() && !(c->dav_share && key == c->dav_share->prefix));
        return;
    }
    m_store.stat_object(bucket, key, [this, weak, bucket, key, list_folder](st s, const object_meta& m)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (s != st::ok)
        {
            list_folder(key + "/", true);
            return;
        }
        // Its properties PROPPATCH kept, beside the ones every file has.
        m_store.stream_read(bucket, file_id_of(m, bucket, key), std::string(dead_props_stream),
                            [this, weak, bucket, key, m](st, std::string kept)
        {
            auto c2 = weak.lock();
            if (!c2 || c2->dead)
                return;
            std::string x(multistatus_head);
            const bool writable = !(c2->dav_share && c2->dav_share->read_only);
            file_response(x, dav_href(bucket, key, c2->dav_share.get()), last_name(key), m,
                          dav_lockdiscovery(bucket, key, c2->dav_share.get()) + dead_xml(decode_dead(kept)) +
                              (c2->nextcloud ? nextcloud::oc_props(file_id_of(m, bucket, key), false, writable, m.size,
                                                                 nextcloud::previewable(m.content_type.str()))
                                             : std::string()));
            x += "</D:multistatus>";
            app_reply(c2, 207, shaped_propfind(c2->body, std::move(x)), "application/xml; charset=utf-8");
        });
    });
}

void storage_run::dav_proppatch(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& key)
{
    xml::node doc;
    if (!xml::reader(c->body).document(doc) || doc.name != "propertyupdate" || doc.ns != "DAV:")
    {
        app_reply(c, 400, "A PROPPATCH's body is a well-formed DAV:propertyupdate.\n");
        return;
    }
    struct change
    {
        dead_prop p;
        bool remove{false};
    };
    auto changes = std::make_shared<std::vector<change>>();
    for (const xml::node& op : doc.kids)
    {
        if (op.ns != "DAV:" || (op.name != "set" && op.name != "remove"))
            continue;
        if (const xml::node* prop = op.child("prop", "DAV:"))
            for (const xml::node& p : prop->kids)
                changes->push_back({{p.ns, p.name, p.text}, op.name == "remove"});
    }
    std::weak_ptr<conn> weak = c;
    // Each property answered as set (or removed), as one multistatus: a property kept only as text is still kept.
    const auto answer = [this, weak, bucket, key, changes](int status)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (status != 207)
        {
            app_reply(cc, status, status == 404 ? "Not found.\n" : "The properties could not be kept.\n");
            return;
        }
        std::string x(multistatus_head);
        x += "<D:response><D:href>";
        xml_escape_to(x, dav_href(bucket, key, cc->dav_share.get()));
        x += "</D:href><D:propstat><D:prop>";
        for (const change& ch : *changes)
            x += empty_prop(ch.p.ns, ch.p.name);
        x += "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>";
        app_reply(cc, 207, std::move(x), "application/xml; charset=utf-8");
    };
    m_store.open_object(bucket, key, 0, [this, bucket, key, changes, answer](open_result o)
    {
        if (o.fd >= 0)
            m_loop.close_fd(o.fd);
        if (o.status != st::ok)
        {
            answer(o.status == st::no_such_key ? 404 : 500);
            return;
        }
        // Windows' own: times and attributes the file layer keeps for every protocol; the last-modified time
        // (Win32LastModifiedTime, or DAV:getlastmodified as other clients set it) is the file's modify time from then
        // on, x-amz-meta-mtime.
        decoded_header::fs_fields fs = o.fs;
        bool fs_changed = false;
        int64_t mtime_ns = -1;
        // The dead properties' sets and removals in the order the request gives them (RFC 4918 9.2: a remove after a
        // set of the same property leaves it removed).
        std::vector<std::pair<dead_prop, bool>> dead_ops;
        for (const change& ch : *changes)
        {
            if (ch.p.ns == ns_win32)
            {
                const auto ns_of = [](std::string_view v) -> int64_t
                {
                    const int64_t s = http::parse_http_date(v);
                    return s > 0 ? s * 1000000000 : 0;
                };
                if (ch.p.name == "Win32LastModifiedTime" && !ch.remove && ns_of(ch.p.value) > 0)
                    mtime_ns = ns_of(ch.p.value);
                else if (ch.p.name == "Win32CreationTime" || ch.p.name == "Win32LastAccessTime")
                {
                    const uint8_t which = ch.p.name == "Win32CreationTime" ? time_created : time_accessed;
                    if (ch.remove)
                        fs.times_set &= static_cast<uint8_t>(~which);
                    else
                        set_fs_time_ns(fs, which, ns_of(ch.p.value));
                    fs_changed = true;
                }
                else if (ch.p.name == "Win32FileAttributes")
                {
                    uint32_t a = 0;
                    const auto [end, ec] = std::from_chars(ch.p.value.data(), ch.p.value.data() + ch.p.value.size(), a, 16);
                    if (ec == std::errc{} && !ch.remove)
                    {
                        fs.attrs = a;
                        fs.has_attrs = true;
                        fs_changed = true;
                    }
                }
                if (ch.p.name.starts_with("Win32"))
                    continue;
            }
            if (ch.p.ns == "DAV:" && ch.p.name == "getlastmodified")
            {
                if (const int64_t s = http::parse_http_date(ch.p.value); s > 0 && !ch.remove)
                    mtime_ns = s * 1000000000;
                continue;
            }
            dead_ops.emplace_back(ch.p, ch.remove);
        }
        const uint64_t fid = file_id_of(o.meta, bucket, key);
        const auto dead_step = [this, bucket, fid, dead_ops, answer]()
        {
            if (dead_ops.empty())
            {
                answer(207);
                return;
            }
            m_store.stream_read(bucket, fid, std::string(dead_props_stream),
                                [this, bucket, fid, dead_ops, answer](st, std::string kept)
            {
                std::vector<dead_prop> props = decode_dead(kept);
                const auto drop = [&props](std::string_view ns, std::string_view name)
                {
                    std::erase_if(props, [&](const dead_prop& p) { return p.ns == ns && p.name == name; });
                };
                for (const auto& [p, remove] : dead_ops)
                {
                    drop(p.ns, p.name);
                    if (!remove)
                        props.push_back(p);
                }
                const auto done = [answer](st r) { answer(r == st::ok || r == st::no_such_key ? 207 : 500); };
                if (props.empty())
                    stream_put(bucket, fid, std::string(dead_props_stream), {}, true, done);
                else
                    stream_put(bucket, fid, std::string(dead_props_stream), encode_dead(props), false, done);
            });
        };
        const auto mtime_step = [this, bucket, key, mtime_ns, dead_step, answer]()
        {
            if (mtime_ns < 0)
            {
                dead_step();
                return;
            }
            header_change mc;
            mc.what  = header_change::kind::meta;
            mc.value = std::string(mtime_meta_name) + '\0' + mtime_meta_value(mtime_ns);
            m_store.change_header(bucket, key, {}, std::move(mc), [dead_step, answer](st r, std::string)
            {
                if (r != st::ok)
                {
                    answer(500);
                    return;
                }
                dead_step();
            });
        };
        if (!fs_changed)
        {
            mtime_step();
            return;
        }
        header_change hc;
        hc.what  = header_change::kind::fs;
        hc.value = encode_fs_part(fs);
        m_store.change_header(bucket, key, {}, std::move(hc), [mtime_step, answer](st r, std::string)
        {
            if (r != st::ok && r != st::metadata_too_large)
            {
                answer(500);
                return;
            }
            mtime_step();
        });
    });
}

void storage_run::dav_collection(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& key)
{
    // A folder opened in a browser is a page of links to what is in it.
    std::weak_ptr<conn> weak = c;
    auto page = [](std::string_view title, const std::vector<std::pair<std::string, std::string>>& links)
    {
        std::string h = "<!doctype html><meta charset=\"utf-8\"><title>";
        xml_escape_to(h, title);
        h += "</title><h1>";
        xml_escape_to(h, title);
        h += "</h1><ul>";
        for (const auto& [href, name] : links)
        {
            h += "<li><a href=\"";
            xml_escape_to(h, href);
            h += "\">";
            xml_escape_to(h, name);
            h += "</a></li>";
        }
        h += "</ul>";
        return h;
    };
    if (bucket.empty())
    {
        std::vector<std::pair<std::string, std::string>> links;
        for (const std::string& name : dav_listed_shares(c))
        {
            std::string h = c->dav_share ? c->dav_share->root : std::string("/~dav/");
            url_encode_to(h, name, true);
            h += '/';
            links.emplace_back(std::move(h), name + "/");
        }
        for (const bucket_info& b : m_store.buckets())
            if (lists_bucket(c, b) && !names_a_share(b.name))
                links.emplace_back(dav_href(b.name, {}, c->dav_share.get()), b.name + "/");
        app_reply(c, 200, page("/", links), "text/html; charset=utf-8");
        return;
    }
    list_query q;
    q.prefix    = key.empty() || key.back() == '/' ? key : key + "/";
    if (!app_lists(c, bucket, q.prefix, true))
    {
        app_reply(c, 403, "Access denied.\n");
        return;
    }
    q.delimiter = "/";
    const std::string prefix = q.prefix;
    app_list(bucket, std::move(q), [this, weak, bucket, prefix, page](st s, list_page p)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (s != st::ok)
        {
            app_reply(cc, 404, "Not found.\n");
            return;
        }
        std::vector<std::pair<std::string, std::string>> links;
        for (const std::string& sub : p.prefixes)
            links.emplace_back(dav_href(bucket, sub, cc->dav_share.get()), std::string(last_name(sub)) + "/");
        for (const list_entry& e : p.objects)
            if (e.key != prefix)
                links.emplace_back(dav_href(bucket, e.key, cc->dav_share.get()), std::string(last_name(e.key)));
        app_reply(cc, 200, page(bucket + "/" + prefix, links), "text/html; charset=utf-8");
    });
}

void storage_run::dav_tree(const std::shared_ptr<conn>& c, std::string bucket, std::string prefix,
                           std::string dst_bucket, std::string dst_prefix, bool keep_source)
{
    const bool removing = dst_bucket.empty();
    if (!app_lists(c, bucket, prefix, false) || (!keep_source && !app_allowed(c, "DELETE", bucket, prefix)) ||
        (!removing && !app_allowed(c, "PUT", dst_bucket, dst_prefix)))
    {
        app_reply(c, 403, "Access denied.\n");
        return;
    }
    // Every key under the folder, then each one copied and or removed in turn; each outstanding step's answer holds
    // the walk, which goes with the last one.
    struct walk
    {
        std::weak_ptr<conn> who;
        std::string bucket, prefix, dst_bucket, dst_prefix;
        bool keep_source{false}, removing{false};
        // A move within a bucket that never kept versions renames each key, which holds no bytes.
        bool renames{false};
        // One page of the folder at a time, the next asked for once this one is handed out.
        std::vector<list_entry> keys;
        size_t at{0}, failed{0}, inflight{0};
        uint64_t inflight_bytes{0};
        bool more{false}, listing{false};
        // A completion that comes back inside the loop that started it asks for one more turn instead of recursing.
        bool pumping{false}, again{false}, answered{false};
        list_query q;
        std::weak_ptr<walk> self;
        std::function<void()> next, page;
        std::function<void(const list_entry&)> one;
        std::function<void(const list_entry&, const std::string& dst_key, uint64_t held)> copy;
    };
    auto w = std::make_shared<walk>();
    w->self = w;
    w->who = c;
    w->bucket = std::move(bucket);
    w->prefix = std::move(prefix);
    w->dst_bucket = std::move(dst_bucket);
    w->dst_prefix = std::move(dst_prefix);
    w->keep_source = keep_source;
    w->removing = removing;
    w->renames  = !keep_source && !removing && w->dst_bucket == w->bucket &&
                 m_store.bucket_versioning(w->bucket) == versioning::off && !request_hooked();
    w->q.prefix = w->prefix;
    w->q.max_keys = 1000;
    walk* raw = w.get();

    // An object done, well or not, makes room for the next, and gives back the bytes it held.
    auto done = [raw](uint64_t held)
    {
        --raw->inflight;
        raw->inflight_bytes -= held;
        raw->next();
    };
    auto remove_then_done = [this, raw, done](const std::string& key, uint64_t held)
    {
        m_store.remove_version(raw->bucket, key, {}, [this, raw, key, done, held, hold = raw->self.lock()](remove_result rr)
        {
            if (rr.status != st::ok)
                ++raw->failed;
            else if (rr.existed)
                notify_delete(raw->bucket, key);
            done(held);
        });
    };
    w->one = [this, raw, done, remove_then_done](const list_entry& e)
    {
        // Each key is judged as the single file's operation is, since a policy may deny on a key under the folder.
        const auto allowed = [this, raw, &e](std::string_view method, const std::string& bucket, const std::string& key)
        {
            const auto cc = raw->who.lock();
            return cc && !cc->dead && app_allowed(cc, method, bucket, key, {}, &e.meta);
        };
        const uint64_t held = raw->removing || raw->renames ? 0 : e.meta.size;
        const std::string dst_key = raw->removing ? std::string{} : raw->dst_prefix + e.key.substr(raw->prefix.size());
        if ((!raw->keep_source && !allowed("DELETE", raw->bucket, e.key)) ||
            (!raw->removing && (!allowed("GET", raw->bucket, e.key) || !allowed("PUT", raw->dst_bucket, dst_key))))
        {
            ++raw->failed;
            done(held);
            return;
        }
        if (raw->removing)
        {
            remove_then_done(e.key, held);
            return;
        }
        if (raw->renames)
        {
            const auto cc = raw->who.lock();
            m_store.move(raw->bucket, e.key, dst_key, true, cc ? origin_of(*cc) : change_origin{},
                         [this, raw, done, e, dst_key, hold = raw->self.lock()](st s)
            {
                if (s == st::ok)
                {
                    notify_delete(raw->bucket, e.key);
                    notify_put(raw->bucket, dst_key, e.meta);
                    done(0);
                    return;
                }
                // What the store cannot rename where it lies is copied as every key was, its bytes held against the
                // bound, and so is every key after it.
                if (s == st::not_supported)
                {
                    raw->renames = false;
                    raw->inflight_bytes += e.meta.size;
                    raw->copy(e, dst_key, e.meta.size);
                    return;
                }
                ++raw->failed;
                done(0);
            });
            return;
        }
        raw->copy(e, dst_key, held);
    };
    w->copy = [this, raw, done, remove_then_done](const list_entry& e, const std::string& dst_key, uint64_t held)
    {
        // A plain object is the store's to copy, cloned or copied in the kernel and never held here, of any size.
        if (!is_encrypted(e.meta) && !is_compressed(e.meta) && !is_tiered(e.meta))
        {
            object_meta meta;
            meta.content_type = e.meta.content_type;
            for (const auto& [k, v] : e.meta.extra)
                if (k.starts_with("x-amz-meta-") || k == "cache-control" || k == "content-disposition" ||
                    k == "content-encoding" || k == "content-language" || k == "expires")
                    meta.extra.push_back({k, v});
            set_tags_extra(meta, tags_of(e.meta));
            const std::string src_key = e.key;
            const auto cc = raw->who.lock();
            m_store.copy(raw->bucket, e.key, std::string(), raw->dst_bucket, dst_key, std::move(meta),
                         checksum_algo::none,
                         [this, raw, done, remove_then_done, src_key, dst_key, held,
                          src_fid = file_id_of(e.meta, raw->bucket, e.key), hold = raw->self.lock()](put_result pr)
            {
                if (pr.status != st::ok)
                {
                    ++raw->failed;
                    done(held);
                    return;
                }
                notify_put(raw->dst_bucket, dst_key, pr.meta);
                // Its attributes past the header's room with it (xattr_stream), then the source gone or kept. That
                // stream ends later, off this completion, so it holds the walk too: `raw` alone was freed under it.
                copy_xattr_stream(raw->bucket, src_fid, raw->dst_bucket, file_id_of(pr.meta, raw->dst_bucket, dst_key),
                                  [raw, done, remove_then_done, src_key, held, hold]()
                {
                    if (!raw->keep_source)
                        remove_then_done(src_key, held);
                    else
                        done(held);
                });
            }, cc ? origin_of(*cc) : change_origin{}, object_store::copy_as::drive_copy);
            return;
        }
        // One stored sealed, packed or in a tier is read whole and put again, so one past the bound, or one only its
        // client's key opens, is not copied.
        if (e.meta.size > tree_object_max || sse_mode_of(e.meta) == sse_mode::c)
        {
            ++raw->failed;
            done(held);
            return;
        }
        const std::string src_key = e.key;
        m_store.open_object(raw->bucket, e.key, static_cast<size_t>(stored_size(e.meta)),
                            [this, raw, done, remove_then_done, dst_key, src_key, held, hold = raw->self.lock()](open_result o)
        {
            if (o.fd >= 0)
                m_loop.close_fd(o.fd);
            std::string body;
            bool ok = o.status == st::ok;
            if (ok && is_encrypted(o.meta))
            {
                sse_key key{};
                s3_error err;
                ok = sse_data_key(o.meta, std::nullopt, key, err) && sse_open_body(o.meta, key, o.prefetch, body);
            }
            else if (ok && is_tiered(o.meta))
                ok = false;
            else if (ok && is_compressed(o.meta))
                ok = lz4_open_body(o.meta, o.prefetch, body);
            else if (ok)
                body = o.prefetch.substr(0, static_cast<size_t>(std::min<uint64_t>(o.meta.size, o.prefetch.size())));
            if (!ok || body.size() != o.meta.size)
            {
                ++raw->failed;
                done(held);
                return;
            }
            // What a file's COPY keeps, its headers, user metadata and tags; nothing of how the source was stored.
            object_meta meta;
            meta.content_type = o.meta.content_type;
            for (const auto& [k, v] : o.meta.extra)
                if (k.starts_with("x-amz-meta-") || k == "cache-control" || k == "content-disposition" ||
                    k == "content-encoding" || k == "content-language" || k == "expires")
                    meta.extra.push_back({k, v});
            set_tags_extra(meta, tags_of(o.meta));
            s3_error err;
            auto put = put_whole(raw->dst_bucket, dst_key, std::move(meta), std::move(body),
                                 [raw, done, remove_then_done, src_key, held, hold](st s, const put_result*)
            {
                if (s != st::ok)
                    ++raw->failed;
                if (s == st::ok && !raw->keep_source)
                    remove_then_done(src_key, held);
                else
                    done(held);
            }, err);
            if (!put)
            {
                ++raw->failed;
                done(held);
            }
        });
    };
    // 32 copies at a time, which their syncs share, and as many as fit in one object's bound since they hold their
    // objects whole; renames and removals hold no bytes here and run dav_light_inflight at once.
    w->next = [this, raw]()
    {
        if (raw->pumping)
        {
            raw->again = true;
            return;
        }
        raw->pumping = true;
        do
        {
            raw->again = false;
            const size_t most = raw->removing || raw->renames ? dav_light_inflight : 32;
            while (raw->inflight < most && raw->at < raw->keys.size())
            {
                // Only a copy read whole holds its bytes here (one stored sealed, packed or in a tier).
                const object_meta& km = raw->keys[raw->at].meta;
                const bool whole = is_encrypted(km) || is_compressed(km) || is_tiered(km);
                const uint64_t held = raw->removing || raw->renames || !whole ? 0 : km.size;
                if (raw->inflight > 0 && raw->inflight_bytes + held > tree_object_max)
                    break;
                ++raw->inflight;
                raw->inflight_bytes += held;
                const list_entry e = raw->keys[raw->at++];
                raw->one(e);
            }
        } while (raw->again);
        raw->pumping = false;
        if (raw->at == raw->keys.size() && raw->more && !raw->listing)
        {
            raw->keys.clear();
            raw->at = 0;
            raw->listing = true;
            raw->page();
            return;
        }
        if (raw->at == raw->keys.size() && raw->inflight == 0 && !raw->listing && !raw->answered)
        {
            raw->answered = true;
            const auto reply = [this, who = raw->who, failed = raw->failed, removing = raw->removing]()
            {
                if (auto cc = who.lock(); cc && !cc->dead)
                    app_reply(cc, failed ? 500 : removing ? 204 : 201,
                              failed ? std::to_string(failed) + " of the folder's objects failed.\n" : std::string{});
            };
            if (!raw->failed && !raw->keep_source)
                dav_locks_gone(raw->bucket, raw->prefix, true, reply);
            else
                reply();
            // The walk's functions hold nothing of it, so it goes with the last answer that held it.
            raw->one  = nullptr;
            raw->copy = nullptr;
        }
    };
    w->page = [this, raw]()
    {
        m_node.list(raw->bucket, raw->q, [raw, hold = raw->self.lock()](st s, list_page p)
        {
            raw->listing = false;
            if (s != st::ok)
                ++raw->failed;
            for (list_entry& e : p.objects)
                raw->keys.push_back(std::move(e));
            raw->more = s == st::ok && p.truncated;
            if (raw->more)
            {
                raw->q.resume_at  = p.resume_at;
                raw->q.has_resume = true;
            }
            raw->next();
        });
    };
    raw->listing = true;
    raw->page();
}

void storage_run::dav_copy_file(const std::shared_ptr<conn>& c, std::string b, std::string k, std::string dst_b,
                                std::string dst_k, bool move)
{
    std::string source = "/";
    url_encode_to(source, b, true);
    source += '/';
    url_encode_to(source, k, true);
    std::weak_ptr<conn> wc = c;
    dav_unless_taken(c, dst_b, dst_k, false, [this, wc, move, b, k, dst_b, dst_k, source]() mutable
    {
        auto fc = wc.lock();
        if (!fc || fc->dead)
            return;
        // A move is the copy and then the source's removal, answered once both are done.
        fc->on_answer = [this, move, b, k](const std::shared_ptr<conn>& c2, response& resp)
        {
            if (resp.status != 200)
            {
                dav_quota_status(resp);
                send_response(c2, std::move(resp));
                return;
            }
            const int made = c2->dav_replaced ? 204 : 201;
            if (!move)
            {
                response out;
                out.status = made;
                send_response(c2, std::move(out));
                return;
            }
            std::weak_ptr<conn> weak = c2;
            m_store.remove_version(b, k, {}, [this, weak, b, k, made](remove_result rr)
            {
                if (rr.status == st::ok && rr.existed)
                    notify_delete(b, k);
                const int status = rr.status == st::ok ? made : 500;
                dav_locks_gone(b, k, false, [this, weak, status]()
                {
                    if (auto c3 = weak.lock(); c3 && !c3->dead)
                    {
                        response out;
                        out.status = status;
                        send_response(c3, std::move(out));
                    }
                });
            });
        };
        // The drive's copy: the source's parts and ETag kept, so the store clones it where the file system can.
        fc->drive_copy = true;
        app_forward(fc, "PUT", std::move(dst_b), std::move(dst_k), "x-amz-copy-source", std::move(source));
    });
}

void storage_run::dav_rename(const std::shared_ptr<conn>& c, std::string b, std::string k, std::string dst_k)
{
    // A script's on_request sees a MOVE as the CopyObject and DeleteObject it was before renames, and may refuse it.
    if (request_hooked())
    {
        dav_copy_file(c, b, std::move(k), b, std::move(dst_k), true);
        return;
    }
    // Judged as the copy and removal it stands for: read the source with its own grants, write the Destination.
    if (!app_allowed(c, "PUT", b, dst_k))
    {
        app_reply(c, 403, "Access denied.\n");
        return;
    }
    std::weak_ptr<conn> weak = c;
    m_store.stat_object(b, k, [this, weak, b, k, dst_k](st s, const object_meta& m)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (s != st::ok)
        {
            app_reply(cc, s == st::no_such_key ? 404 : 500, s == st::no_such_key ? "No such file.\n" : "Not moved.\n");
            return;
        }
        if (!app_allowed(cc, "GET", b, k, {}, &m))
        {
            app_reply(cc, 403, "Access denied.\n");
            return;
        }
        const std::string_view o = cc->req.header("overwrite");
        const bool replace = o != "F" && o != "f";
        m_store.move(b, k, dst_k, replace, origin_of(*cc), [this, weak, b, k, dst_k, m](st r)
        {
            // What a rename made is told and its locks let go of, whether or not the client is still there.
            if (r == st::ok)
            {
                notify_delete(b, k);
                notify_put(b, dst_k, m);
            }
            auto c2 = weak.lock();
            if (r == st::ok && (!c2 || c2->dead))
            {
                dav_locks_gone(b, k, false, [] {});
                return;
            }
            if (!c2 || c2->dead)
                return;
            switch (r)
            {
                case st::ok:
                {
                    dav_locks_gone(b, k, false, [this, weak]()
                    {
                        if (auto c3 = weak.lock(); c3 && !c3->dead)
                        {
                            response out;
                            out.status = c3->dav_replaced ? 204 : 201;
                            send_response(c3, std::move(out));
                        }
                    });
                    return;
                }
                // A bucket that keeps versions, or an object the store cannot rename where it lies, is copied.
                case st::not_supported:
                    dav_copy_file(c2, b, k, b, dst_k, true);
                    return;
                case st::precondition_failed:
                    app_reply(c2, 412, "The Destination exists, and Overwrite is F.\n");
                    return;
                case st::no_such_key:
                    app_reply(c2, 404, "No such file.\n");
                    return;
                case st::busy:
                case st::unavailable:
                    app_reply(c2, 503, "The file is being renamed already; try again.\n");
                    return;
                default:
                    app_reply(c2, 500, std::string("Not moved: ") + status_name(r) + ".\n");
                    return;
            }
        });
    });
}

void storage_run::dav_clear(const std::shared_ptr<conn>& c, std::string bucket, std::string name,
                            std::function<void(bool)> then)
{
    // Overwrite: T takes away what is at the Destination first, a file or a folder of that name (RFC 4918 9.8.4,
    // 9.9.3): the file's key, and every key under the folder's, each judged as its own DELETE.
    const std::string_view o = c->req.header("overwrite");
    if (o == "F" || o == "f" || name.empty())
    {
        then(true);
        return;
    }
    struct clearing
    {
        std::vector<std::string> keys;
        size_t at{0}, inflight{0};
        bool ok{true}, done{false};
    };
    auto cl = std::make_shared<clearing>();
    std::weak_ptr<conn> weak = c;
    auto step = std::make_shared<std::function<void()>>();
    *step = [this, weak, bucket, cl, then, step]()
    {
        auto cc = weak.lock();
        while (cc && cl->ok && cl->inflight < 16 && cl->at < cl->keys.size())
        {
            const std::string k = cl->keys[cl->at++];
            if (!app_allowed(cc, "DELETE", bucket, k))
            {
                cl->ok = false;
                break;
            }
            ++cl->inflight;
            m_store.remove_version(bucket, k, {}, [this, bucket, k, cl, step](remove_result rr)
            {
                --cl->inflight;
                if (rr.status == st::ok && rr.existed)
                    notify_delete(bucket, k);
                else if (rr.status != st::ok && rr.status != st::no_such_key)
                    cl->ok = false;
                (*step)();
            });
        }
        if (cl->inflight == 0 && !cl->done && (cl->at == cl->keys.size() || !cl->ok || !cc))
        {
            cl->done = true;
            auto f = std::move(*step);
            then(cl->ok && cc);
        }
    };
    m_store.stat_object(bucket, name, [this, bucket, name, cl, step](st s, const object_meta& m)
    {
        if (s == st::ok && !is_delete_marker(m))
            cl->keys.push_back(name);
        list_query q;
        q.prefix   = name + "/";
        q.max_keys = 1000;
        auto page = std::make_shared<std::function<void(list_query)>>();
        *page = [this, bucket, cl, step, page](list_query qq)
        {
            m_node.list(bucket, qq, [cl, step, page, qq](st r, list_page p) mutable
            {
                for (list_entry& e : p.objects)
                    cl->keys.push_back(std::move(e.key));
                if (r == st::ok && p.truncated)
                {
                    qq.resume_at  = p.resume_at;
                    qq.has_resume = true;
                    (*page)(qq);
                    return;
                }
                auto f = std::move(*page);
                (*step)();
            });
        };
        (*page)(q);
    });
}

void storage_run::dav_unless_taken(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& key,
                                   bool folder, std::function<void()> then)
{
    const std::string_view o = c->req.header("overwrite");
    if (o != "F" && o != "f")
    {
        then();
        return;
    }
    std::weak_ptr<conn> weak = c;
    auto answer = [this, weak, then = std::move(then)](bool taken)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (taken)
            app_reply(cc, 412, "The Destination exists, and Overwrite is F.\n");
        else
            then();
    };
    if (!folder)
    {
        m_store.stat_object(bucket, key, [answer](st s, const object_meta&) { answer(s == st::ok); });
        return;
    }
    // A folder's Destination is taken by anything under it, or by a file of its name.
    list_query q;
    q.prefix   = key;
    q.max_keys = 1;
    const std::string file = !key.empty() && key.back() == '/' ? key.substr(0, key.size() - 1) : key;
    m_node.list(bucket, q, [this, bucket, file, answer](st s, list_page p)
    {
        if (s == st::ok && !p.objects.empty())
        {
            answer(true);
            return;
        }
        m_store.stat_object(bucket, file, [answer](st s2, const object_meta& m) { answer(s2 == st::ok && !is_delete_marker(m)); });
    });
}

void storage_run::dav_purge(const std::shared_ptr<conn>& c, std::string bucket)
{
    // Asked as the operations it stands for: removing the bucket, and every version in it.
    if (!app_allowed(c, "DELETE", bucket, {}) || !app_allowed(c, "DELETE", bucket, "x", "versionId"))
    {
        app_reply(c, 403, "Access denied.\n");
        return;
    }
    struct walk
    {
        std::weak_ptr<conn> who;
        std::string bucket;
        version_query q;
        std::vector<std::pair<std::string, std::string>> items;
        size_t at{0}, failed{0}, inflight{0};
        bool more{false}, listing{false}, pumping{false}, again{false}, answered{false};
        std::weak_ptr<walk> self;
        std::function<void()> next, page;
    };
    auto w = std::make_shared<walk>();
    w->who = c;
    w->bucket = std::move(bucket);
    w->q.max_keys = 1000;
    w->self = w;
    walk* raw = w.get();
    // Every version and marker, 32 removals at a time, the next page asked for once this one is handed out.
    w->next = [this, raw]()
    {
        if (raw->pumping)
        {
            raw->again = true;
            return;
        }
        raw->pumping = true;
        do
        {
            raw->again = false;
            while (raw->inflight < 32 && raw->at < raw->items.size())
            {
                const auto& [key, version] = raw->items[raw->at++];
                // Each version is judged as its own DeleteObjectVersion is, since a policy may deny on a key in it.
                if (const auto cc = raw->who.lock();
                    !cc || cc->dead || !app_allowed(cc, "DELETE", raw->bucket, key, "versionId"))
                {
                    ++raw->failed;
                    continue;
                }
                ++raw->inflight;
                m_store.remove_version(raw->bucket, key, version,
                                       [this, raw, key = key, hold = raw->self.lock()](remove_result rr)
                {
                    if (rr.status != st::ok)
                        ++raw->failed;
                    else if (rr.existed)
                        notify_delete(raw->bucket, key);
                    --raw->inflight;
                    raw->next();
                });
            }
        } while (raw->again);
        raw->pumping = false;
        if (raw->at < raw->items.size() || raw->inflight > 0 || raw->listing || raw->answered)
            return;
        if (raw->more && !raw->failed)
        {
            raw->items.clear();
            raw->at = 0;
            raw->listing = true;
            raw->page();
            return;
        }
        raw->answered = true;
        auto cc = raw->who.lock();
        if (!cc || cc->dead)
            return;
        if (raw->failed)
        {
            app_reply(cc, 409, std::to_string(raw->failed) + " of the library's files could not be removed; a file " +
                                   "under retention or legal hold stays until it is released, and one a policy keeps stays.\n");
            return;
        }
        cc->on_answer = [this](const std::shared_ptr<conn>& c2, response& resp)
        {
            response out;
            out.status = resp.status;
            if (resp.status == 409)
                out.body = "The library is emptied, and something still holds it: an upload in progress, or a file "
                           "written meanwhile.\n";
            send_response(c2, std::move(out));
        };
        app_forward(cc, "DELETE", raw->bucket, {});
    };
    w->page = [this, raw]()
    {
        m_node.list_versions(raw->bucket, raw->q, [this, raw, hold = raw->self.lock()](st s, version_page p)
        {
            raw->listing = false;
            if (s != st::ok)
            {
                if (auto cc = raw->who.lock(); cc && !cc->dead && !raw->answered)
                {
                    raw->answered = true;
                    app_reply(cc, s == st::no_such_bucket ? 404 : 500, "The library's files could not be listed.\n");
                }
                return;
            }
            for (const version_item& it : p.items)
                if (!it.prefix)
                    raw->items.emplace_back(it.key, std::string(version_id_of(it.meta)));
            raw->more = p.truncated && !p.items.empty();
            if (raw->more)
            {
                raw->q.key_marker = p.items.back().key;
                raw->q.version_marker = std::string(version_id_of(p.items.back().meta));
            }
            raw->next();
        });
    };
    raw->listing = true;
    raw->page();
}

void storage_run::dav_trash(const std::shared_ptr<conn>& c, std::string bucket, std::string prefix)
{
    // The file layer's trash (fs_versions: storage_backing::trash_as), as the recycle view of the drives has it.
    if (!m_fs_backing)
        m_fs_backing = std::make_shared<storage_backing>(*this);
    std::weak_ptr<conn> weak = c;
    m_fs_backing->trash_as(c, std::move(bucket), std::move(prefix), listing_max,
                           [this, weak](fs::fs_err e, std::vector<storage_backing::trashed> found)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (e != fs::fs_err::ok)
        {
            if (e == fs::fs_err::access)
                app_reply(cc, 403, "Access denied.\n");
            else
                app_reply(cc, e == fs::fs_err::not_found ? 404 : 500, "The versions could not be listed.\n");
            return;
        }
        std::string out = "[";
        for (const storage_backing::trashed& t : found)
        {
            out += out.size() > 1 ? ",{" : "{";
            out += "\"key\":\"" + socketley::json::escape(t.key) + "\",\"deleted\":\"" + iso8601(t.deleted_ms) +
                   "\",\"size\":" + std::to_string(t.size) + "}";
        }
        out += "]";
        app_reply(cc, 200, std::move(out), "application/json");
    });
}

void storage_run::dav_restore(const std::shared_ptr<conn>& c, std::string bucket, std::string key)
{
    if (!m_fs_backing)
        m_fs_backing = std::make_shared<storage_backing>(*this);
    std::weak_ptr<conn> weak = c;
    m_fs_backing->restore_trashed_as(c, std::move(bucket), std::move(key), [this, weak](fs::fs_err e)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (e == fs::fs_err::ok)
            app_reply(cc, 204);
        else if (e == fs::fs_err::access)
            app_reply(cc, 403, "Access denied.\n");
        else if (e == fs::fs_err::not_found)
            app_reply(cc, 409, "The file is not in the trash.\n");
        else
            app_reply(cc, 500);
    });
}

// ─── AppleDouble ────────────────────────────────────────────────────────────

void storage_run::dav_apple(const std::shared_ptr<conn>& c, std::string bucket, std::string key)
{
    const size_t slash = key.rfind('/');
    const std::string dir = slash == std::string::npos ? std::string() : key.substr(0, slash + 1);
    const std::string base = dir + key.substr(dir.size() + 2);
    if (!m_fs_backing)
        m_fs_backing = std::make_shared<storage_backing>(*this);
    // Not a file's: the object of that name, if any, as any other.
    const auto as_object = [this](const std::shared_ptr<conn>& cc)
    {
        cc->req.apple_seen = true;
        dav_body(cc);
    };
    std::weak_ptr<conn> weak = c;
    m_store.stat_object(bucket, base, [this, weak, bucket, key, base, as_object](st r, const object_meta& m)
    {
        auto c = weak.lock();
        if (!c || c->dead)
            return;
        const std::string_view method = c->req.method;
        if (r != st::ok)
        {
            if (method == "PUT")
                app_reply(c, 409, "The file this AppleDouble belongs to is not there.\n");
            else
                as_object(c);
            return;
        }
        auto backing = m_fs_backing;
        // The three streams read, then what the method does with them.
        auto ad = std::make_shared<apple_double>();
        auto have = std::make_shared<bool>(false);
        const auto with_streams = [this, backing, c, bucket, base, ad, have](std::function<void()> then)
        {
            backing->read_stream_as(c, bucket, base, std::string(stream_afp_info), [=](fs::fs_err e, std::string info)
            {
                if (e == fs::fs_err::ok && info.size() >= 48)
                {
                    ad->finder = info.substr(16, 32);
                    *have = true;
                }
                backing->read_stream_as(c, bucket, base, std::string(stream_resource), [=](fs::fs_err e2, std::string res)
                {
                    if (e2 == fs::fs_err::ok && !res.empty())
                    {
                        ad->resource = std::move(res);
                        *have = true;
                    }
                    backing->read_stream_as(c, bucket, base, std::string(stream_apple_attrs),
                                            [=](fs::fs_err e3, std::string attrs)
                    {
                        if (e3 == fs::fs_err::ok && !attrs.empty())
                        {
                            ad->attrs = std::move(attrs);
                            *have = true;
                        }
                        then();
                    });
                });
            });
        };
        // The streams of `dst` written from `a`, each it holds, the others removed.
        const auto write_all = [this, backing, c, bucket](std::string dst, apple_double a,
                                                          std::function<void(fs::fs_err)> done)
        {
            // A FinderInfo of nothing (a DELETE's, or all zeros) is none: its stream goes rather than holding zeros.
            const bool no_finder = a.finder.find_first_not_of('\0') == std::string::npos;
            backing->write_stream_as(c, bucket, dst, std::string(stream_afp_info), no_finder ? std::string() : afp_info_of(a.finder),
                                     no_finder, [=](fs::fs_err e)
            {
                if (e != fs::fs_err::ok && !(no_finder && e == fs::fs_err::not_found))
                {
                    done(e);
                    return;
                }
                backing->write_stream_as(c, bucket, dst, std::string(stream_resource), a.resource, a.resource.empty(),
                                         [=](fs::fs_err e2)
                {
                    if (e2 != fs::fs_err::ok && e2 != fs::fs_err::not_found)
                    {
                        done(e2);
                        return;
                    }
                    backing->write_stream_as(c, bucket, dst, std::string(stream_apple_attrs), a.attrs, a.attrs.empty(),
                                             [=](fs::fs_err e3)
                    {
                        done(e3 == fs::fs_err::not_found ? fs::fs_err::ok : e3);
                    });
                });
            });
        };
        const auto status = [](fs::fs_err e) { return fs::http_status(e); };
        if (method == "PUT")
        {
            apple_double a;
            if (!parse_apple_double(c->body, a))
            {
                app_reply(c, 415, "That is no AppleDouble file.\n");
                return;
            }
            write_all(base, std::move(a), [this, c, status](fs::fs_err e)
            {
                if (e == fs::fs_err::ok)
                    app_reply(c, 201, {});
                else
                    app_reply(c, status(e), "The AppleDouble could not be kept.\n");
            });
            return;
        }
        if (method == "DELETE")
        {
            write_all(base, apple_double{}, [this, c, status](fs::fs_err e)
            {
                app_reply(c, e == fs::fs_err::ok ? 204 : status(e), {});
            });
            return;
        }
        if (method == "MOVE")
        {
            // A file's streams went with it when it was renamed; its AppleDouble has nothing left to move.
            app_reply(c, 201, {});
            return;
        }
        with_streams([this, c, bucket, key, base, ad, have, m, as_object, write_all, status]()
        {
            if (c->dead)
                return;
            if (!*have)
            {
                as_object(c);
                return;
            }
            const std::string_view method = c->req.method;
            if (method == "COPY")
            {
                const std::string_view dest = c->req.header("destination");
                std::string decoded, dst_b, dst_k;
                if (!dav_url_rest(dest, c->dav_share.get(), decoded) || decoded.empty() || !dav_destination(c, decoded) ||
                    !split_dav(decoded, dst_b, dst_k, c->dav_share.get()) || dst_b != bucket || !apple_double_key(dst_k))
                {
                    app_reply(c, 400, "An AppleDouble is copied to another one in its bucket.\n");
                    return;
                }
                const size_t s2 = dst_k.rfind('/');
                const std::string ddir = s2 == std::string::npos ? std::string() : dst_k.substr(0, s2 + 1);
                write_all(ddir + dst_k.substr(ddir.size() + 2), *ad, [this, c, status](fs::fs_err e)
                {
                    app_reply(c, e == fs::fs_err::ok ? 201 : status(e), {});
                });
                return;
            }
            const std::string blob = build_apple_double(*ad);
            if (method == "PROPFIND")
            {
                object_meta shown = m;
                shown.size = blob.size();
                shown.content_type = std::string_view("application/octet-stream");
                std::string x(multistatus_head);
                file_response(x, dav_href(bucket, key, c->dav_share.get()), last_name(key), shown);
                x += "</D:multistatus>";
                app_reply(c, 207, shaped_propfind(c->body, std::move(x)), "application/xml; charset=utf-8");
                return;
            }
            response resp;
            resp.status = 200;
            resp.headers.emplace_back("Content-Type", "application/octet-stream");
            resp.head_only = method == "HEAD";
            resp.has_length_override = resp.head_only;
            resp.length_override = blob.size();
            if (!resp.head_only)
                resp.body = blob;
            send_response(c, std::move(resp));
        });
    });
}

}   // namespace socketley::storage
