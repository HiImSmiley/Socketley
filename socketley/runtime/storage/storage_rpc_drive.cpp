// storage_rpc version 5 (share_P76 5.2, H9b): what the file layer does, asked by another runtime -- a rename without a
// copy, a folder's rename, what changed since, a file's versions and their restore, the drives' sessions and their end
// -- each judged as the S3 requests it stands for, as the user an idp access token names or as the asking runtime on
// a bucket of its own.
#include "storage_run.h"

#include "s3_tagging.h"
#include "storage_fs.h"
#include "storage_instance.h"
#include "../../shared/util/byte_codec.h"

namespace socketley::storage
{

using storage_rpc::op;

namespace
{

storage_rpc::reply refused(std::string code, std::string message)
{
    storage_rpc::reply r;
    r.ok      = false;
    r.code    = std::move(code);
    r.message = std::move(message);
    return r;
}

// The S3 error a file layer's answer stands for.
storage_rpc::reply refused_for(fs::fs_err e)
{
    switch (e)
    {
        case fs::fs_err::access:        return refused("AccessDenied", "Access Denied");
        case fs::fs_err::not_found:     return refused("NoSuchKey", "The specified key does not exist.");
        case fs::fs_err::exists:        return refused("PreconditionFailed", "the new name is taken");
        case fs::fs_err::not_supported: return refused("NotImplemented", "a bucket that keeps versions renames a folder by copying it; rename its keys one at a time");
        case fs::fs_err::name_invalid:  return refused("InvalidArgument", "a folder is not renamed into itself");
        case fs::fs_err::sharing:
        case fs::fs_err::busy:          return refused("SlowDown", "a file under it is open; ask again");
        default:                        return refused("InternalError", fs::name_of(e));
    }
}

// The rows `drive_verb_part` gave, one a line and their fields split by 0x1f.
std::vector<std::vector<std::string>> rows_of(std::string_view part)
{
    std::vector<std::vector<std::string>> out;
    for (size_t at = 0; at < part.size();)
    {
        const size_t nl = std::min(part.find('\n', at), part.size());
        std::vector<std::string> fields;
        for (size_t f = at; f <= nl;)
        {
            const size_t sep = std::min(part.find('\x1f', f), nl);
            fields.emplace_back(part.substr(f, sep - f));
            f = sep + 1;
        }
        out.push_back(std::move(fields));
        at = nl + 1;
    }
    return out;
}

}   // namespace

std::string storage_run::rpc_runtime_of(std::string_view bucket) const
{
    const auto xml = m_store.bucket_tagging(bucket);
    tag_set tags;
    s3_error err;
    if (!xml || !parse_tagging_xml(*xml, tags, err, max_bucket_tags))
        return {};
    for (const auto& [k, v] : tags)
        if (k == rpc_runtime_tag)
            return v;
    return {};
}

void storage_run::serve_rpc_drive(storage_rpc::request rq, std::string from,
                                  std::function<void(op, const storage_rpc::reply&)> answer)
{
    const op kind = rq.kind;
    const auto say = [answer, kind](const storage_rpc::reply& r) { answer(kind, r); };
    fs::who w;
    w.protocol = "rpc";
    w.address  = from.empty() ? std::string("daemon") : "runtime " + from;
    // The daemon, and this storage's own script, are its admins.
    bool admin = from.empty() || from == m_owner.get_name();
    const bool drives_verb = kind == op::sessions || kind == op::disconnect;
    if (!rq.principal.empty())
    {
        socketley::idp::session_verifier::who iw;
        if (!m_idp.enabled() || !m_idp.check_bearer(rq.principal, iw))
        {
            say(refused("AccessDenied", "the principal is no access token of this storage's --idp runtime"));
            return;
        }
        w.user      = iw.username;
        w.account   = iw.sub;
        w.sid       = iw.sid;
        w.issued_ms = iw.issued_ms;
        w.principal = iw.sub;
        admin       = iw.admin;
    }
    else if (!from.empty() && !drives_verb && rq.bucket != from && !rq.bucket.starts_with(from + "-") &&
             rpc_runtime_of(rq.bucket) != from)
    {
        say(refused("AccessDenied", "without a principal the runtime " + from + " reaches only a bucket of its own: " +
                                        from + ", " + from + "-..., or one it made"));
        return;
    }
    if (drives_verb && !admin)
    {
        say(refused("AccessDenied", "only an admin may list or end the network drives' sessions"));
        return;
    }
    if (!m_fs_backing)
        m_fs_backing = std::make_shared<storage_backing>(*this);
    storage_backing& b = *m_fs_backing;
    fs::share s;
    s.name   = rq.bucket;
    s.bucket = rq.bucket;
    s.audit  = 0;
    if (!drives_verb && !m_store.has_bucket(rq.bucket))
    {
        say(refused("NoSuchBucket", "The specified bucket does not exist"));
        return;
    }
    switch (kind)
    {
        case op::move:
            if (rq.key.empty() || rq.to.empty() || rq.key.back() == '/' || rq.to.back() == '/')
            {
                say(refused("InvalidArgument", "move renames a key to another; move_prefix renames a folder"));
                return;
            }
            b.move(w, s, rq.key, rq.to, false, [say](fs::fs_err e)
            {
                say(e == fs::fs_err::ok ? storage_rpc::reply{} : refused_for(e));
            });
            return;
        case op::move_prefix:
            if (rq.key.empty() || rq.key.back() != '/' || rq.to.empty())
            {
                say(refused("InvalidArgument", "move_prefix renames a folder, its name ending in /, to another"));
                return;
            }
            b.move(w, s, rq.key, rq.to.back() == '/' ? rq.to : rq.to + '/', false, [say](fs::fs_err e)
            {
                say(e == fs::fs_err::ok ? storage_rpc::reply{} : refused_for(e));
            });
            return;
        case op::changes_since:
        {
            auto c = b.judge(w, s);
            if (!app_lists(c, rq.bucket, rq.prefix, false))
            {
                say(refused_for(fs::fs_err::access));
                return;
            }
            list_query lq;
            lq.prefix      = rq.prefix;
            lq.start_after = rq.start_after;
            lq.max_keys    = std::clamp<size_t>(rq.max_keys, 1, storage_rpc::max_list);
            const int64_t since = static_cast<int64_t>(rq.since);
            m_node.list(rq.bucket, lq, [say, since](st r, list_page page)
            {
                if (r != st::ok)
                {
                    say(refused("InternalError", status_name(r)));
                    return;
                }
                storage_rpc::reply out;
                out.truncated = page.truncated;
                for (const auto& o : page.objects)
                    if (o.meta.mtime_ms > since)
                        out.objects.push_back(rpc_info_of(o.meta, o.key));
                // The page's end, past which the next page is asked, whatever of it changed.
                if (page.truncated && !page.objects.empty())
                    out.next = page.objects.back().key;
                say(out);
            });
            return;
        }
        case op::versions:
            b.versions(w, s, rq.key, [say, key = rq.key](fs::fs_err e, std::vector<fs::version_entry> vs)
            {
                if (e != fs::fs_err::ok)
                {
                    say(refused_for(e));
                    return;
                }
                storage_rpc::reply out;
                for (const fs::version_entry& v : vs)
                {
                    if (out.objects.size() >= storage_rpc::max_list)
                    {
                        out.truncated = true;
                        break;
                    }
                    storage_rpc::object_info i;
                    i.key      = key;
                    i.size     = v.size;
                    i.etag     = v.etag;
                    i.mtime_ms = v.mtime_ms;
                    i.metadata = {{"version_id", v.id}, {"latest", v.latest ? "1" : ""}, {"marker", v.deleted ? "1" : ""}};
                    out.objects.push_back(std::move(i));
                }
                say(out);
            });
            return;
        case op::restore:
            if (rq.version_id.empty())
            {
                say(refused("InvalidArgument", "restore names the version to make the latest again"));
                return;
            }
            b.restore(w, s, rq.key, rq.version_id, [say](fs::fs_err e)
            {
                say(e == fs::fs_err::ok ? storage_rpc::reply{} : refused_for(e));
            });
            return;
        case op::sessions:
        case op::disconnect:
        {
            // Every shard's drives: this one's rows, then each sibling's.
            std::vector<std::string> words = {kind == op::sessions ? "sessions" : "disconnect"};
            if (kind == op::disconnect)
            {
                if (rq.key.empty())
                {
                    say(refused("InvalidArgument", "disconnect names a session id, a user or an address"));
                    return;
                }
                words.push_back(rq.key);
            }
            auto parts = std::make_shared<std::vector<std::string>>();
            parts->push_back(drive_verb_part(words));
            std::string body = "v";
            for (const std::string& word : words)
            {
                body += word;
                body += '\n';
            }
            m_node.fs_each(std::move(body), [parts](uint32_t, bool ok, std::string_view reply)
            {
                if (ok)
                    parts->emplace_back(reply);
            }, [say, parts, kind]()
            {
                storage_rpc::reply out;
                if (kind == op::disconnect)
                {
                    for (const std::string& p : *parts)
                        out.info.size += std::strtoull(p.c_str(), nullptr, 10);
                    say(out);
                    return;
                }
                // shard, session, user, address, dialect, security, opens, since, device
                for (const std::string& p : *parts)
                    for (const auto& f : rows_of(p))
                    {
                        if (f.size() < 9 || out.objects.size() >= storage_rpc::max_list)
                            continue;
                        storage_rpc::object_info i;
                        i.key      = f[1];
                        i.metadata = {{"user", f[2]}, {"address", f[3]}, {"protocol", "smb " + f[4]},
                                      {"security", f[5]}, {"opens", f[6]}, {"since", f[7]}, {"device", f[8]}};
                        out.objects.push_back(std::move(i));
                    }
                say(out);
            });
            return;
        }
        default:
            say(refused("InvalidRequest", "no such operation"));
            return;
    }
}

}   // namespace socketley::storage
