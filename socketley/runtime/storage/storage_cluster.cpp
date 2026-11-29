// The cluster: the other nodes this runtime sends its changes to, and the changes another node sends it.
#include "storage_run.h"

#include "cluster.h"

#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>

#include <fcntl.h>
#include <unistd.h>

#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/persist/replaced_file.h"

namespace socketley::storage
{

bool storage_run::load_cluster_id(std::string& err)
{
    // Made once, by whichever shard comes first, and new whenever the data is: what tells the other nodes to send all.
    const std::string path = m_store.options().dir + "/.cluster-id";
    for (int attempt = 0; attempt < 2; ++attempt)
    {
        if (const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC); fd >= 0)
        {
            char buf[64];
            const ssize_t n = ::read(fd, buf, sizeof buf);
            ::close(fd);
            std::string id(buf, n > 0 ? static_cast<size_t>(n) : 0);
            while (!id.empty() && (id.back() == '\n' || id.back() == '\r'))
                id.pop_back();
            if (id.size() == 32 && id.find_first_not_of("0123456789abcdef") == std::string::npos)
            {
                m_cluster_id = std::move(id);
                return true;
            }
        }
        char hex_id[40];
        std::snprintf(hex_id, sizeof hex_id, "%016llx%016llx\n", static_cast<unsigned long long>(random_u64()),
                      static_cast<unsigned long long>(random_u64()));
        const std::string id = hex_id;
        // The first shard's id stays, and a later one reads it; one that lost the race to make it reads the winner's.
        if (!create_file_once(path, id, nullptr, 0644))
            continue;
    }
    err = "the cluster id of this node's data in " + path + " can be neither read nor made";
    return false;
}

void storage_run::set_cluster(cluster_config cfg)
{
    m_cluster_self = cfg.self;
    // The other nodes' hosts, which the drives' DFS roots name beside this one.
    m_cluster_hosts.clear();
    for (const replication_target& p : cfg.peers)
        if (!p.http.host.empty())
            m_cluster_hosts.push_back(p.http.host);
    m_cluster_nodes = cfg.peers;
    m_repl.set_sync(cfg.sync, cfg.sync_ms);
    m_repl.set_nodes(std::move(cfg.peers));
    m_store.set_mirror(true);
    // A bucket's change is in the outbox before its client hears it was made.
    // A node being sent everything gets the IAM document and the share links first.
    m_repl.set_seed_first([this]()
    {
        std::vector<std::string> out = share_records();
        if (std::string iam = iam_record(); !iam.empty())
            out.insert(out.begin(), std::move(iam));
        return out;
    });
    m_node.set_bucket_listener([this](char kind, const std::string& bucket, const std::string& owner, uint8_t doc,
                                      const std::string& xml, std::function<void()> then)
    {
        cluster_change cc;
        cc.kind    = 'b';
        cc.bucket  = bucket;
        // A bucket made is sent with the time it was made at, which the other nodes keep, so it is the same bucket there.
        const std::string value = kind == 'c' ? std::to_string(m_store.bucket_created_ms(bucket)) : xml;
        cc.payload = encode_cluster_record({kind, owner, doc, value, {}});
        if (!m_repl.enqueue_nodes(cc))
        {
            then();
            return;
        }
        m_repl.sync(std::move(then));
    });
}

void storage_run::stream_put(std::string_view bucket, uint64_t fid, std::string name, std::string data, bool remove,
                             std::function<void(st)> cb)
{
    // Told the other nodes once it is made here: a file's id is the same on every node, being in its header.
    auto then = [this, b = std::string(bucket), fid, name, data_copy = m_repl.has_nodes() ? data : std::string(),
                 remove, cb = std::move(cb)](st s) mutable
    {
        if (s == st::ok && m_repl.has_nodes())
        {
            if (data_copy.size() > cluster_stream_max)
                LOG_WARN(("storage: the stream " + name + " of a file in " + b + " is past " +
                          std::to_string(cluster_stream_max >> 20) + " MiB and is kept on this node alone").c_str());
            else
            {
                char hex[17];
                std::snprintf(hex, sizeof hex, "%016llx", static_cast<unsigned long long>(fid));
                cluster_change cc;
                cc.kind    = 'a';
                cc.bucket  = b;
                cc.payload = encode_cluster_record({'a', name, static_cast<uint8_t>(remove ? 1 : 0),
                                                    std::move(data_copy), hex});
                m_repl.enqueue_nodes(cc);
            }
        }
        cb(s);
    };
    if (remove)
        m_store.stream_remove(bucket, fid, std::move(name), std::move(then));
    else
        m_store.stream_write(bucket, fid, std::move(name), std::move(data), std::move(then));
}

void storage_run::scrub_found(scrubber::finding f)
{
    const std::string what = f.bucket + "/" + f.key + (f.version_id.empty() ? "" : " (version " + f.version_id + ")");
    const bool plain = m_store.bucket_versioning(f.bucket) == versioning::off;
    // Only a version named by its id, or an object of a bucket that keeps no versions, is taken away to be replaced.
    if (!m_repl.has_nodes() || (f.version_id.empty() && !plain))
    {
        LOG_ERROR(("storage: " + what + " does not hold the bytes its header names; restore it from a copy").c_str());
        return;
    }
    LOG_ERROR(("storage: " + what + " does not hold the bytes its header names, so another node that holds it is "
               "asked for it").c_str());
    const md5_t md5 = f.meta.md5;
    const int64_t mtime = f.meta.mtime_ms;
    // Copied first, since the lambda below takes `f` and the order its arguments are made in is the compiler's.
    std::string bucket = f.bucket, key = f.key, version_id = f.version_id, etag = f.meta.etag();
    m_repl.find_copy(std::move(bucket), std::move(key), std::move(version_id), std::move(etag),
                     [this, f = std::move(f), what, md5, mtime](std::string node)
    {
        if (node.empty())
        {
            ++m_c.scrub_unhealed;
            LOG_ERROR(("storage: no other node holds " + what + " whole; restore it from a copy").c_str());
            return;
        }
        // The corrupt copy goes quietly, and only while it is still the one the scrub read.
        m_store.remove_version_local(f.bucket, f.key, f.version_id, [this, f, node, what](remove_result r)
        {
            if (r.status != st::ok || !r.existed)
            {
                LOG_ERROR(("storage: " + what + " could not be taken away to be replaced (" +
                           std::string(status_name(r.status)) + ")").c_str());
                return;
            }
            if (!m_repl.enqueue_node(node, {'q', f.bucket, f.key, f.version_id, {},
                                            encode_cluster_record({'q', m_cluster_self, 0, {}, f.version_id})}))
            {
                ++m_c.scrub_unhealed;
                LOG_ERROR(("storage: " + what + " was taken away and its copy could not be asked of " + node +
                           "; restore it from a copy").c_str());
                return;
            }
            ++m_c.scrub_heals;
        }, [md5, mtime](const object_meta& m) { return m.md5 == md5 && m.mtime_ms == mtime; }, true,
           change_cause::heal);
    });
}

bool storage_run::cluster_mark(const std::shared_ptr<conn>& c, object_meta& m, s3_error& err)
{
    const s3_request& r = c->req;
    cluster_stamp s;
    if (!parse_cluster_stamp(http_trim_ows(r.header(cluster_stamp_header)), s) || s.tag.marker)
    {
        err = make_error("InvalidRequest");
        err.message = "A write from another node of the cluster names the version and the time it was made with";
        return false;
    }
    // A version waits for this node to hear of the bucket's versioning, which another lane of its node carries.
    if (s.tag.id != "null" && m_store.has_bucket(r.bucket) && m_store.bucket_versioning(r.bucket) == versioning::off)
    {
        err = make_error("SlowDown");
        return false;
    }
    // The write keeps the lock it has at its node, never this bucket's default, and no replication status of its own.
    set_replication_status(m, {});
    clear_lock_extras(m);
    if (const std::string_view v = http_trim_ows(r.header(cluster_retention_header)); !v.empty())
    {
        retention ret;
        if (!retention_from_value(v, ret))
        {
            err = make_error("InvalidRequest");
            return false;
        }
        set_retention_extra(m, ret);
    }
    // Refused as a garbled retention is, rather than stored with no hold at all.
    if (const std::string_view v = http_trim_ows(r.header(cluster_legal_hold_header)); !v.empty())
    {
        if (v != "ON" && v != "OFF")
        {
            err = make_error("InvalidRequest");
            return false;
        }
        set_legal_hold_extra(m, v);
    }
    // The file's id as its node has it (node_headers); one garbled is refused as a garbled lock is.
    if (const std::string_view v = http_trim_ows(r.header(cluster_file_id_header)); !v.empty())
    {
        uint64_t id = 0;
        uint32_t gen = 0;
        const char* b = v.data();
        const bool shaped = v.size() == 25 && v[16] == '.';
        const auto r1 = shaped ? std::from_chars(b, b + 16, id, 16) : std::from_chars_result{b, std::errc::invalid_argument};
        const auto r2 = shaped ? std::from_chars(b + 17, b + 25, gen, 16) : r1;
        if (!shaped || r1.ec != std::errc{} || r1.ptr != b + 16 || r2.ec != std::errc{} || r2.ptr != b + 25 || id == 0)
        {
            err = make_error("InvalidRequest");
            return false;
        }
        set_file_id(m, id, gen);
    }
    set_cluster_extra(m, s);
    return true;
}

void storage_run::op_cluster(const std::shared_ptr<conn>& c)
{
    const s3_request& q = c->req;
    if (!c->cluster || m_cluster_id.empty())
    {
        send_error(c, make_error("AccessDenied"));
        return;
    }
    if (q.method == "GET")
    {
        app_reply(c, 200, m_cluster_id + "\n", "text/plain");
        return;
    }
    if (q.get_query(cluster_query) == "lock")
    {
        op_cluster_lock(c);
        return;
    }
    cluster_record rec;
    if (!decode_cluster_record(c->body, rec) || (rec.kind == 'l' || rec.kind == 'q' || rec.kind == 'v') == q.key.empty() ||
        (rec.kind == 'i' || rec.kind == 'h') != q.bucket.empty() ||
        (rec.kind == 'd' && rec.what >= std::size(all_bucket_docs)) ||
        (rec.kind == 'l' && rec.what != static_cast<uint8_t>(header_change::kind::retention) &&
         rec.what != static_cast<uint8_t>(header_change::kind::legal_hold) &&
         rec.what != static_cast<uint8_t>(header_change::kind::fs) &&
         rec.what != static_cast<uint8_t>(header_change::kind::meta)) ||
        (rec.kind == 'a' && (rec.version_id.size() != 16 ||
                             rec.version_id.find_first_not_of("0123456789abcdef") != std::string::npos ||
                             rec.owner.empty() || rec.owner.size() > 255 || rec.what > 1)) ||
        (rec.kind == 'v' && (rec.value.find('\0') == std::string::npos || rec.owner.empty())))
    {
        send_error(c, make_error("InvalidRequest"));
        return;
    }
    ++m_c.cluster_in;
    std::weak_ptr<conn> weak = c;
    auto answer = [this, weak](st s)
    {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (s != st::ok)
        {
            send_error_st(cc, s);
            return;
        }
        response r;
        r.status = 204;
        send_response(cc, std::move(r));
    };
    switch (rec.kind)
    {
        case 'c':
            m_node.create_bucket(q.bucket, rec.owner, [answer](st s) { answer(s == st::bucket_exists ? st::ok : s); },
                                 true, std::max<int64_t>(0, std::atoll(rec.value.c_str())));
            return;
        case 'r':
            m_node.delete_bucket(q.bucket, [answer](st s) { answer(s == st::no_such_bucket ? st::ok : s); }, true);
            return;
        case 'd':
            m_node.set_doc(static_cast<bucket_doc>(rec.what), q.bucket, std::move(rec.value), answer, true);
            return;
        case 'i':
            answer(iam_take(std::atoll(rec.owner.c_str()), rec.value));
            return;
        case 'h':
            share_take(rec.owner, std::move(rec.value), answer);
            return;
        case 'v':
        {
            // The old name holding the same bytes is renamed here too; otherwise the node that renamed it sends them.
            const size_t nul = rec.value.find('\0');
            const size_t nul2 = rec.value.find('\0', nul + 1);
            std::string from = rec.value.substr(0, nul), etag = rec.value.substr(nul + 1, nul2 - nul - 1);
            const std::string to = q.key, bucket = q.bucket, sender = rec.owner;
            // Another node's change, which no node sends on. The old name's removal is stamped with when the renamed
            // bytes were written, so it takes that version and anything older here, and not a write of the old name a
            // third node made since (a store's removal from another node takes only what is older than its stamp). A
            // sender from before the time was sent names none, and the removal is stamped now as it was.
            change_origin who = origin_of(*c);
            int64_t when = static_cast<int64_t>(m_store.now_ms());
            if (nul2 != std::string::npos)
            {
                int64_t t = 0;
                const char* b = rec.value.data() + nul2 + 1;
                const char* e = rec.value.data() + rec.value.size();
                if (const auto [p, ec] = std::from_chars(b, e, t); ec == std::errc{} && p == e && t > 0)
                    when = t;
            }
            who.stamp = cluster_stamp_text({{static_cast<uint64_t>(when) * 1000, "null", false}, when});
            m_store.stat_object(bucket, from, [this, answer, bucket, from, to, etag, sender, who](st s, const object_meta& m)
            {
                const auto fetch = [this, answer, bucket, to, sender]()
                {
                    ++m_c.cluster_moves_fetched;
                    answer(m_repl.enqueue_node(sender, {'q', bucket, to, {}, {},
                                                        encode_cluster_record({'q', m_cluster_self, 0, {}, {}})})
                               ? st::ok : st::unavailable);
                };
                if (s != st::ok || is_delete_marker(m) || m.etag() != etag)
                {
                    // The old name goes here too, whatever it held, as the rename took it there; then the bytes come.
                    if (s == st::ok && !is_delete_marker(m))
                        m_store.remove_version(bucket, from, {}, [fetch](remove_result) { fetch(); }, false, who);
                    else
                        fetch();
                    return;
                }
                m_store.move(bucket, from, to, true, who, [this, answer, fetch](st r)
                {
                    if (r != st::ok)
                    {
                        fetch();
                        return;
                    }
                    ++m_c.cluster_moves_in;
                    answer(st::ok);
                });
            });
            return;
        }
        case 'a':
        {
            const uint64_t fid = std::strtoull(rec.version_id.c_str(), nullptr, 16);
            if (rec.what == 1)
                m_store.stream_remove(q.bucket, fid, std::move(rec.owner), [answer](st s)
                {
                    answer(s == st::no_such_key ? st::ok : s);
                });
            else
                m_store.stream_write(q.bucket, fid, std::move(rec.owner), std::move(rec.value), answer);
            return;
        }
        case 'q':
            // Another node lost its copy to a disk, and is sent this one again.
            // Not taken when this node is stopping or does not know the asker, which asks again rather than wait.
            answer(m_repl.enqueue_node(rec.owner, {'p', q.bucket, q.key, rec.version_id, {}, {}}) ? st::ok
                                                                                                   : st::unavailable);
            return;
        default:
        {
            header_change change;
            change.what   = static_cast<header_change::kind>(rec.what);
            change.value  = std::move(rec.value);
            change.bypass = true;
            change.who    = origin_of(*c);
            m_store.change_header(q.bucket, q.key, std::move(rec.version_id), std::move(change),
                                  [answer](st s, std::string) { answer(s); });
            return;
        }
    }
}

}   // namespace socketley::storage
