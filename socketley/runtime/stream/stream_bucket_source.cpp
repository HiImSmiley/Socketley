// A topic written from a storage bucket's objects (P3): source=storage://<runtime>/<bucket>[/<prefix>] makes shard 0
// list the prefix after the last key it took, read each new object over the request channel and publish it — every
// line an NDJSON record as `export` writes them ({"key","value","headers"}, or any JSON line as the value), or the
// object whole as one record whose key is the object's — and keep the last key in <state>/meta/bucket-<topic>.
#include "stream_run.h"

#include "stream_instance.h"
#include "../../shared/ipc/runtime_target.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/storage/storage_rpc.h"

namespace socketley::stream
{

namespace
{
constexpr int64_t list_every_ms = 5000;

// One NDJSON line as a record: an object with "value" names its parts, anything else is the value itself.
batch_record record_of_line(std::string_view line, std::string_view object_key)
{
    batch_record r;
    socketley::json::jvalue v;
    if (socketley::json::json_reader(line).document(v) && v.k == socketley::json::jvalue::kind::object)
    {
        const socketley::json::jvalue* value = nullptr;
        for (const auto& [k, m] : v.members)
            if (k == "value")
                value = &m;
        if (value)
        {
            for (const auto& [k, m] : v.members)
            {
                if (k == "key")
                {
                    r.key_null = m.k == socketley::json::jvalue::kind::null;
                    if (m.k == socketley::json::jvalue::kind::string)
                        r.key = m.s;
                    else if (!r.key_null)
                        socketley::json::write_into(r.key, m);
                }
                else if (k == "headers" && m.k == socketley::json::jvalue::kind::object)
                    for (const auto& [hk, hv] : m.members)
                        if (hv.k == socketley::json::jvalue::kind::string && hk.find_first_of("=\n") == std::string::npos &&
                            hv.s.find('\n') == std::string::npos)
                            r.headers += hk + "=" + hv.s + "\n";
            }
            r.value_null = value->k == socketley::json::jvalue::kind::null;
            if (value->k == socketley::json::jvalue::kind::string)
                r.value = value->s;
            else if (!r.value_null)
                socketley::json::write_into(r.value, *value);
            return r;
        }
    }
    r.key = std::string(object_key);
    r.key_null = false;
    r.value = std::string(line);
    return r;
}
}   // namespace

void stream_run::pump_bucket_sources(int64_t now_ms)
{
    // A topic follows its bucket while its settings name one, and stops when they no longer do.
    for (const auto& [name, t] : m_topics.all())
    {
        const auto src = t.configs.find("source");
        auto it = m_bucket_sources.find(name);
        // In a cluster the node leading the topic's first partition follows its bucket, and no other.
        if (src == t.configs.end() || !src->second.starts_with("storage://") ||
            (m_clustered && (t.owners.empty() || !led_on_this_node(t.owners[0]))))
        {
            if (it != m_bucket_sources.end())
                m_bucket_sources.erase(it);
            continue;
        }
        socketley::runtime_target target;
        std::string why;
        if (!socketley::parse_runtime_target(src->second, {socketley::kind_bit(socketley::target_kind::storage), false, 0},
                                             target, why))
            continue;
        if (it != m_bucket_sources.end() &&
            (it->second.runtime != target.runtime || it->second.bucket != target.name || it->second.prefix != target.detail))
        {
            m_bucket_sources.erase(it);
            it = m_bucket_sources.end();
        }
        if (it == m_bucket_sources.end())
        {
            bucket_source bs;
            bs.runtime = target.runtime;
            bs.bucket = target.name;
            bs.prefix = target.detail;
            std::string saved;
            if (socketley::read_file(m_state_dir + "/meta/bucket-" + name, saved))
                bs.after = saved;
            // Where the node that followed it before stood, when that is further on.
            if (const std::string shared = shared_cursor(name); shared.starts_with("bucket:") && shared.substr(7) > bs.after)
                bs.after = shared.substr(7);
            it = m_bucket_sources.emplace(name, std::move(bs)).first;
        }
    }
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
        return;
    for (auto& [name, bs] : m_bucket_sources)
    {
        if (bs.busy || now_ms < bs.next_ms)
            continue;
        bs.busy = true;
        bs.next_ms = now_ms + list_every_ms;
        socketley::storage_rpc::request q;
        q.kind = socketley::storage_rpc::op::list;
        q.bucket = bs.bucket;
        q.prefix = bs.prefix;
        // After the last key taken, or from the prefix itself the first time.
        q.start_after = bs.after;
        q.max_keys = 100;
        const uint64_t cookie = m_next_cookie++;
        m_export_asks[cookie] = [this, alive = m_alive, topic = name](request_status s, std::string_view reply) {
            if (!*alive)
                return;
            auto jt = m_bucket_sources.find(topic);
            if (jt == m_bucket_sources.end())
                return;
            socketley::storage_rpc::reply rep;
            if (s != request_status::ok || !socketley::storage_rpc::decode(reply, socketley::storage_rpc::op::list, rep) ||
                !rep.ok)
            {
                jt->second.state = "the storage did not list: " + (rep.code.empty() ? std::string(request_status_text(s))
                                                                                    : rep.code + " " + rep.message);
                jt->second.busy = false;
                return;
            }
            jt->second.state = "following";
            std::vector<std::string> keys;
            // An object past what one get carries is passed over, named in the state.
            for (const auto& o : rep.objects)
                if (o.key > jt->second.after && !o.key.ends_with("/"))
                {
                    if (o.size > socketley::storage_rpc::max_value)
                        jt->second.skipped = o.key;
                    else
                        keys.push_back(o.key);
                }
            // More waiting: listed again at once.
            if (rep.truncated)
                jt->second.next_ms = 0;
            bucket_object(topic, std::move(keys));
        };
        if (!mgr->requests().post(this, cookie, bs.runtime, socketley::storage_rpc::encode(q), request_class::background))
        {
            m_export_asks.erase(cookie);
            bs.busy = false;
            bs.state = "no storage runtime called " + bs.runtime + " could be asked";
        }
    }
}

// An object's records, ten thousand at a time and each lot after the one before, so a key's records keep their order.
void stream_run::publish_chunks(const std::string& topic, std::shared_ptr<std::vector<batch_record>> records, size_t at,
                                std::function<void(bool, std::string_view)> done)
{
    constexpr size_t lot = 10000;
    if (at >= records->size())
        return done(true, "ok");
    const size_t end = std::min(records->size(), at + lot);
    const std::vector<batch_record> part(records->begin() + static_cast<std::ptrdiff_t>(at),
                                         records->begin() + static_cast<std::ptrdiff_t>(end));
    ask(m_shard, publish_batch_request(topic, part),
        [this, alive = m_alive, topic, records, end, done = std::move(done)](bool ok, std::string_view answer) mutable {
            if (!*alive)
                return;
            if (!ok || answer.starts_with("error") || answer.find("\nerror") != std::string_view::npos)
                return done(ok, answer);
            publish_chunks(topic, records, end, std::move(done));
        });
}

void stream_run::bucket_object(const std::string& topic, std::vector<std::string> keys)
{
    auto it = m_bucket_sources.find(topic);
    if (it == m_bucket_sources.end())
        return;
    bucket_source& bs = it->second;
    auto* mgr = m_owner.get_runtime_manager();
    if (keys.empty() || !mgr)
    {
        bs.busy = false;
        return;
    }
    const std::string key = keys.front();
    keys.erase(keys.begin());
    socketley::storage_rpc::request q;
    q.kind = socketley::storage_rpc::op::get;
    q.bucket = bs.bucket;
    q.key = key;
    const uint64_t cookie = m_next_cookie++;
    m_export_asks[cookie] = [this, alive = m_alive, topic, key, keys = std::move(keys)](request_status s,
                                                                                         std::string_view reply) mutable {
        if (!*alive)
            return;
        auto jt = m_bucket_sources.find(topic);
        if (jt == m_bucket_sources.end())
            return;
        socketley::storage_rpc::reply rep;
        if (s != request_status::ok || !socketley::storage_rpc::decode(reply, socketley::storage_rpc::op::get, rep) || !rep.ok)
        {
            // Asked again at the next listing, from the same key.
            jt->second.state = "an object did not read: " + key;
            jt->second.busy = false;
            return;
        }
        std::vector<batch_record> records;
        const std::string_view data = rep.data;
        // NDJSON when its first line reads as JSON; else the object whole.
        const size_t first_nl = data.find('\n');
        socketley::json::jvalue probe;
        const bool lines = socketley::json::json_reader(data.substr(0, first_nl)).document(probe);
        if (lines)
            for (size_t at = 0; at < data.size();)
            {
                const size_t nl = std::min(data.find('\n', at), data.size());
                std::string_view line = data.substr(at, nl - at);
                at = nl + 1;
                if (!line.empty() && line.back() == '\r')
                    line.remove_suffix(1);
                if (!line.empty())
                    records.push_back(record_of_line(line, key));
            }
        else
        {
            batch_record r;
            r.key = key;
            r.key_null = false;
            r.value = std::string(data);
            records.push_back(std::move(r));
        }
        const size_t n = records.size();
        auto next = [this, alive, topic, key, n, keys = std::move(keys)](bool ok, std::string_view answer) mutable {
            if (!*alive)
                return;
            auto kt = m_bucket_sources.find(topic);
            if (kt == m_bucket_sources.end())
                return;
            if (!ok || answer.starts_with("error") || answer.find("\nerror") != std::string_view::npos)
            {
                kt->second.state = "the records of " + key + " were not taken: " + std::string(answer.substr(0, 120));
                kt->second.busy = false;
                return;
            }
            kt->second.after = key;
            ++kt->second.objects;
            kt->second.records += n;
            socketley::replace_file(m_state_dir + "/meta/bucket-" + topic, key, socketley::durability::data, nullptr);
            share_cursor(topic, "bucket:" + key);
            bucket_object(topic, std::move(keys));
        };
        publish_chunks(topic, std::make_shared<std::vector<batch_record>>(std::move(records)), 0, std::move(next));
    };
    if (!mgr->requests().post(this, cookie, bs.runtime, socketley::storage_rpc::encode(q), request_class::background))
    {
        m_export_asks.erase(cookie);
        bs.busy = false;
    }
}

}   // namespace socketley::stream
