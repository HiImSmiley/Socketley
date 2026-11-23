// What a script does in a storage runtime: on_request decides whether a request
// goes on, and on_put and on_delete are told what was committed.
//
// All three run on a coroutine, so a hook that asks another runtime something
// -- another storage runtime through socketley.storage, say -- stops itself and
// the loop goes on serving; the connection whose request it holds is not read
// from until it answers.
#include "storage_run.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "s3_xml.h"
#include "storage_instance.h"
#include "../../shared/util/logging.h"

#ifndef SOCKETLEY_NO_LUA
#include "../../shared/lua/lua_context.h"
#include "../../shared/lua/lua_suspend.h"
#include "../../shared/lua/lua_storage_api.h"
#include "../../shared/lua/lua_verdict.h"
#endif

namespace socketley::storage
{

namespace
{

[[maybe_unused]] std::string peer_of(int fd)
{
    struct sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (fd < 0 || ::getpeername(fd, reinterpret_cast<struct sockaddr*>(&ss), &len) != 0)
        return {};
    char host[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET)
    {
        const auto* a = reinterpret_cast<const struct sockaddr_in*>(&ss);
        ::inet_ntop(AF_INET, &a->sin_addr, host, sizeof(host));
        return std::string(host) + ":" + std::to_string(ntohs(a->sin_port));
    }
    if (ss.ss_family == AF_INET6)
    {
        const auto* a = reinterpret_cast<const struct sockaddr_in6*>(&ss);
        ::inet_ntop(AF_INET6, &a->sin6_addr, host, sizeof(host));
        std::string out(1, '[');
        out.append(host).append("]:").append(std::to_string(ntohs(a->sin6_port)));
        return out;
    }
    return "unix";
}

}   // namespace

std::string_view storage_run::operation_name(const s3_request& r)
{
    const bool service = r.bucket.empty();
    const bool bucket_level = !service && r.key.empty();
    const std::string_view m = r.method;
    if (service)
        return m == "GET" ? "ListBuckets" : "Unknown";
    // A browser's form is a PutObject, as S3's policy judges it.
    if (r.form)
        return "PutObject";
    if (r.has_query("acl"))
        return bucket_level ? (m == "GET" ? "GetBucketAcl" : "PutBucketAcl") : (m == "GET" ? "GetObjectAcl" : "PutObjectAcl");
    if (bucket_level && r.has_query("tagging"))
        return m == "GET" ? "GetBucketTagging" : m == "PUT" ? "PutBucketTagging" : m == "DELETE" ? "DeleteBucketTagging" : "Unknown";
    if (bucket_level && r.has_query("ownershipControls"))
        return m == "GET" ? "GetBucketOwnershipControls" : "PutBucketOwnershipControls";
    if (bucket_level && r.has_query("cors"))
        return m == "GET" ? "GetBucketCors" : m == "PUT" ? "PutBucketCors" : m == "DELETE" ? "DeleteBucketCors" : "Unknown";
    if (bucket_level && r.has_query("policyStatus"))
        return m == "GET" ? "GetBucketPolicyStatus" : "Unknown";
    if (bucket_level && r.has_query("policy"))
        return m == "GET" ? "GetBucketPolicy" : m == "PUT" ? "PutBucketPolicy" : m == "DELETE" ? "DeleteBucketPolicy" : "Unknown";
    if (bucket_level && r.has_query("versioning"))
        return m == "GET" ? "GetBucketVersioning" : m == "PUT" ? "PutBucketVersioning" : "Unknown";
    if (bucket_level && r.has_query("versions"))
        return m == "GET" ? "ListObjectVersions" : "Unknown";
    if (bucket_level && r.has_query("encryption"))
        return m == "GET" ? "GetBucketEncryption" : m == "PUT" ? "PutBucketEncryption"
             : m == "DELETE" ? "DeleteBucketEncryption" : "Unknown";
    if (bucket_level && r.has_query("notification"))
        return m == "GET" ? "GetBucketNotificationConfiguration" : m == "PUT" ? "PutBucketNotificationConfiguration"
             : "Unknown";
    if (bucket_level && r.has_query("website"))
        return m == "GET" ? "GetBucketWebsite" : m == "PUT" ? "PutBucketWebsite" : m == "DELETE" ? "DeleteBucketWebsite"
             : "Unknown";
    if (bucket_level && r.has_query("logging"))
        return m == "GET" ? "GetBucketLogging" : m == "PUT" ? "PutBucketLogging" : "Unknown";
    if (bucket_level && r.has_query("publicAccessBlock"))
        return m == "GET" ? "GetPublicAccessBlock" : m == "PUT" ? "PutPublicAccessBlock"
             : m == "DELETE" ? "DeletePublicAccessBlock" : "Unknown";
    if (bucket_level && r.has_query("quota"))
        return m == "GET" ? "GetBucketQuota" : m == "PUT" ? "PutBucketQuota" : m == "DELETE" ? "DeleteBucketQuota"
             : "Unknown";
    if (bucket_level && r.has_query("replication"))
        return m == "GET" ? "GetBucketReplication" : m == "PUT" ? "PutBucketReplication"
             : m == "DELETE" ? "DeleteBucketReplication" : "Unknown";
    if (bucket_level && r.has_query("object-lock"))
        return m == "GET" ? "GetObjectLockConfiguration" : m == "PUT" ? "PutObjectLockConfiguration" : "Unknown";
    if (bucket_level && r.has_query("lifecycle"))
        return m == "GET" ? "GetBucketLifecycleConfiguration" : m == "PUT" ? "PutBucketLifecycleConfiguration"
             : m == "DELETE" ? "DeleteBucketLifecycle" : "Unknown";
    if (bucket_level)
    {
        if (m == "GET")
            return r.has_query("uploads") ? "ListMultipartUploads"
                 : r.has_query("location") ? "GetBucketLocation"
                 : r.get_query("list-type") == "2" ? "ListObjectsV2" : "ListObjects";
        if (m == "PUT")
            return "CreateBucket";
        if (m == "DELETE")
            return "DeleteBucket";
        if (m == "HEAD")
            return "HeadBucket";
        if (m == "POST" && r.has_query("delete"))
            return "DeleteObjects";
        return "Unknown";
    }
    if (r.has_query("tagging"))
        return m == "GET" ? "GetObjectTagging" : m == "PUT" ? "PutObjectTagging"
             : m == "DELETE" ? "DeleteObjectTagging" : "Unknown";
    if (r.has_query("retention"))
        return m == "GET" ? "GetObjectRetention" : m == "PUT" ? "PutObjectRetention" : "Unknown";
    if (r.has_query("legal-hold"))
        return m == "GET" ? "GetObjectLegalHold" : m == "PUT" ? "PutObjectLegalHold" : "Unknown";
    const bool upload = r.has_query("uploadId");
    if (m == "GET")
        return upload ? "ListParts" : r.has_query("attributes") ? "GetObjectAttributes" : "GetObject";
    if (m == "HEAD")
        return "HeadObject";
    if (m == "PUT")
    {
        if (upload && r.has_query("partNumber"))
            return r.has_header("x-amz-copy-source") ? "UploadPartCopy" : "UploadPart";
        return r.has_header("x-amz-copy-source") ? "CopyObject" : "PutObject";
    }
    if (m == "DELETE")
        return upload ? "AbortMultipartUpload" : "DeleteObject";
    if (m == "POST")
    {
        if (r.has_query("uploads"))
            return "CreateMultipartUpload";
        if (upload)
            return "CompleteMultipartUpload";
        if (r.has_query("select"))
            return "SelectObjectContent";
    }
    return "Unknown";
}

#ifndef SOCKETLEY_NO_LUA

namespace
{

// What on_request returned, as the refusal it amounts to or none.  A raise is a
// refusal that says so, because a hook whose failure lets requests through is
// the same defect as one that was never there.
bool read_verdict(lua_State* th, int n, const char* error, std::string_view name, s3_error& deny)
{
    switch (lua_verdict::read(th, n, error))
    {
        // Already said by the suspender, with the callback's name on it.
        case lua_verdict::word::failed:
            deny = make_error("InternalError");
            return true;
        case lua_verdict::word::keep:
        case lua_verdict::word::yes:
            return false;
        case lua_verdict::word::no:
            deny = make_error("AccessDenied");
            return true;
        case lua_verdict::word::other:
            break;
    }
    switch (lua_type(th, 1))
    {
        case LUA_TSTRING:
        {
            size_t len = 0;
            const char* p = lua_tolstring(th, 1, &len);
            deny = make_error(std::string_view(p, len));
            // A code this runtime has no status for is still a refusal, and a
            // client refused is not told the server broke.
            if (deny.status == 500 && deny.code != "InternalError")
                deny.status = 403;
            return true;
        }
        case LUA_TTABLE:
        {
            std::string code = "AccessDenied";
            std::string message;
            int status = 0;
            lua_getfield(th, 1, "deny");
            if (lua_type(th, -1) == LUA_TSTRING)
                code.assign(lua_tostring(th, -1));
            lua_pop(th, 1);
            lua_getfield(th, 1, "message");
            if (lua_type(th, -1) == LUA_TSTRING)
                message.assign(lua_tostring(th, -1));
            lua_pop(th, 1);
            lua_getfield(th, 1, "status");
            if (lua_type(th, -1) == LUA_TNUMBER)
                status = static_cast<int>(lua_tointeger(th, -1));
            lua_pop(th, 1);
            deny = make_error(code);
            if (deny.status == 500 && deny.code != "InternalError")
                deny.status = 403;
            if (!message.empty())
                deny.message = message;
            if (status >= 400 && status <= 599)
                deny.status = status;
            return true;
        }
        default:
            break;
    }
    std::cerr << lua_diag::tag(name) << " on_request returned a "
              << lua_typename(th, lua_type(th, 1))
              << "; return nothing or true to allow, false or an S3 error code to refuse"
              << " -- the request is refused\n";
    deny = make_error("InternalError");
    return true;
}

}   // namespace

bool storage_run::request_hooked()
{
    lua_context* lua = m_owner.lua();
    return lua && lua->has_on_request();
}

void storage_run::hook_request(const std::shared_ptr<conn>& c)
{
    lua_context* lua = m_owner.lua();
    if (!lua || !lua->has_on_request())
    {
        route(c);
        return;
    }

    s3_request& r = c->req;
    sol::state& L = lua->state();
    sol::table req = L.create_table(0, 14);
    req["method"]      = r.method;
    req["operation"]   = std::string(operation_name(r));
    req["bucket"]      = r.bucket;
    req["key"]         = r.key;
    req["path"]        = r.raw_path;
    req["query"]       = r.raw_query;
    req["host"]        = r.host;
    req["request_id"]  = r.request_id;
    req["principal"]   = c->principal;
    req["tls"]         = secure(*c);
    if (c->peer.empty())
        c->peer = peer_of(c->sock());
    req["client"]      = c->peer;
    if (r.has_content_length)
        req["content_length"] = static_cast<double>(r.content_length);
    sol::table headers = L.create_table(0, static_cast<int>(r.headers.size()));
    for (const auto& [k, v] : r.headers)
        headers[k] = v;
    req["headers"] = headers;

    c->ph = phase::hook_wait;
    const uint64_t id = c->id;
    const std::string name(m_owner.get_name());
    auto& sus = lua->suspender();
    sus.set_next_result([this, id, name](lua_State* th, int n, const char* error)
    {
        s3_error deny;
        const bool refuse = read_verdict(th, n, error, name, deny);
        hook_done(id, refuse ? &deny : nullptr);
    });
    lua_suspender::id_t sid = 0;
    sus.start(lua->raw_on_request(), "on_request", lua->callback_timeout_ms(), sid, req);
}

void storage_run::hook_done(uint64_t id, const s3_error* deny)
{
    auto c = find(id);
    if (!c || c->dead || c->ph != phase::hook_wait)
        return;
    c->last_progress = std::chrono::steady_clock::now();
    if (deny)
    {
        // The body of a refused request is not read, so the connection cannot be reused.
        c->req.keep_alive = false;
        send_error(c, *deny, true);
        return;
    }
    route(c);
}

void storage_run::notify_put(std::string_view bucket, std::string_view key, const object_meta& m)
{
    media_put(bucket, key, m);
    av_put(bucket, key, m);
    lua_context* lua = m_owner.lua();
    if (!lua || !lua->has_on_put() || m_stopped)
        return;
    lua_State* L = lua->state().lua_state();
    push_object_info(L, rpc_info_of(m), false, true);
    sol::table t = sol::stack::pop<sol::table>(L);
    lua_suspender::id_t id = 0;
    lua->suspender().start(lua->raw_on_put(), "on_put", lua->callback_timeout_ms(), id,
                           std::string(bucket), std::string(key), t);
}

void storage_run::notify_delete(std::string_view bucket, std::string_view key)
{
    lua_context* lua = m_owner.lua();
    if (!lua || !lua->has_on_delete() || m_stopped)
        return;
    lua_suspender::id_t id = 0;
    lua->suspender().start(lua->raw_on_delete(), "on_delete", lua->callback_timeout_ms(), id,
                           std::string(bucket), std::string(key));
}

bool storage_run::drive_hooked(const char* hook) const
{
    lua_context* lua = m_owner.lua();
    if (!lua)
        return false;
    sol::object f = lua->state()[hook];
    return f.get_type() == sol::type::function;
}

namespace
{

// A drive hook's verdict: nil or true goes on, anything else stops, a raise said by the suspender already.
void drive_verdict(lua_State* th, int n, const char* error, std::string_view name, const char* hook,
                   const std::function<void(bool)>& cb)
{
    const lua_verdict::word w = lua_verdict::read(th, n, error);
    if (w == lua_verdict::word::other)
        std::cerr << lua_diag::tag(name) << " " << hook << " returned a " << lua_typename(th, lua_type(th, 1))
                  << "; return nothing or true to allow, false to refuse -- refused\n";
    cb(w == lua_verdict::word::keep || w == lua_verdict::word::yes);
}

void who_fields(sol::table& t, const fs::who& w)
{
    t["user"]      = w.user;
    t["guest"]     = w.guest;
    t["client"]    = w.address;
    t["protocol"]  = w.protocol;
    t["device"]    = w.device;
    t["principal"] = w.principal;
}

}   // namespace

void storage_run::drive_hook_session(const fs::who& w, std::function<void(bool)> cb)
{
    lua_context* lua = m_owner.lua();
    if (!lua || m_stopped)
    {
        cb(true);
        return;
    }
    sol::protected_function f = lua->state()["on_session"];
    if (!f.valid())
    {
        cb(true);
        return;
    }
    sol::table t = lua->state().create_table(0, 6);
    who_fields(t, w);
    const std::string name(m_owner.get_name());
    auto& sus = lua->suspender();
    sus.set_next_result([name, cb](lua_State* th, int n, const char* error)
    {
        drive_verdict(th, n, error, name, "on_session", cb);
    });
    lua_suspender::id_t sid = 0;
    sus.start(f, "on_session", lua->callback_timeout_ms(), sid, t);
}

void storage_run::drive_hook_file(const fs::who& w, const fs::share& s, const fs::backing::file_ask& a,
                                  std::function<void(bool)> cb)
{
    lua_context* lua = m_owner.lua();
    if (!lua || m_stopped)
    {
        cb(true);
        return;
    }
    sol::protected_function f = lua->state()["on_file"];
    if (!f.valid())
    {
        cb(true);
        return;
    }
    sol::table t = lua->state().create_table(0, 14);
    who_fields(t, w);
    t["share"]     = s.name;
    t["bucket"]    = s.bucket;
    t["key"]       = a.key;
    t["path"]      = a.key.substr(std::min(s.prefix.size(), a.key.size()));
    t["write"]     = a.write;
    t["remove"]    = a.remove;
    t["create"]    = a.create;
    t["directory"] = a.directory;
    const std::string name(m_owner.get_name());
    auto& sus = lua->suspender();
    sus.set_next_result([name, cb](lua_State* th, int n, const char* error)
    {
        drive_verdict(th, n, error, name, "on_file", cb);
    });
    lua_suspender::id_t sid = 0;
    sus.start(f, "on_file", lua->callback_timeout_ms(), sid, t);
}

#else   // SOCKETLEY_NO_LUA

bool storage_run::drive_hooked(const char*) const { return false; }
void storage_run::drive_hook_session(const fs::who&, std::function<void(bool)> cb) { cb(true); }
void storage_run::drive_hook_file(const fs::who&, const fs::share&, const fs::backing::file_ask&,
                                  std::function<void(bool)> cb) { cb(true); }

bool storage_run::request_hooked() { return false; }
void storage_run::hook_request(const std::shared_ptr<conn>& c) { route(c); }
void storage_run::hook_done(uint64_t, const s3_error*) {}
void storage_run::notify_put(std::string_view bucket, std::string_view key, const object_meta& m)
{
    media_put(bucket, key, m);
    av_put(bucket, key, m);
}
void storage_run::notify_delete(std::string_view, std::string_view) {}

#endif

}   // namespace socketley::storage
