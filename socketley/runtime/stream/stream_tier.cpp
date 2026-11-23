#include "stream_tier.h"

#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <shared_mutex>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "stream_instance.h"
#include "stream_run.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/segment_log_batch.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/util/civil_time.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace
{
// A piece read back from the bucket: at least this, or the batch it begins with when that is larger.
constexpr uint64_t piece_bytes = 4u << 20;
constexpr int64_t manifest_reload_ms = 60000;
// How soon a read replica sees what its origin uploaded.
constexpr int64_t replica_reload_ms = 10000;
constexpr int64_t remote_retain_every_ms = 60000;

std::string base20(int64_t base)
{
    char b[24];
    std::snprintf(b, sizeof b, "%020lld", static_cast<long long>(base));
    return b;
}

int64_t num(const socketley::json::jvalue& v)
{
    int64_t n = 0;
    std::from_chars(v.s.data(), v.s.data() + v.s.size(), n);
    return n;
}

const socketley::json::jvalue* field_of(const socketley::json::jvalue& o, std::string_view name)
{
    for (const auto& [k, v] : o.members)
        if (k == name)
            return &v;
    return nullptr;
}
}   // namespace

std::string manifest_json(const tier_manifest& m)
{
    std::string o = "{\"version\":1,\"topic\":";
    socketley::json::quote_into(o, m.topic);
    o += ",\"topic_id\":";
    socketley::json::quote_into(o, m.topic_id);
    o += ",\"partition\":" + std::to_string(m.partition) + ",\"segments\":[";
    for (size_t i = 0; i < m.segments.size(); ++i)
    {
        const auto& s = m.segments[i];
        o += i ? "," : "";
        o += "{\"base\":" + std::to_string(s.base) + ",\"last\":" + std::to_string(s.last) + ",\"epoch\":" +
             std::to_string(s.epoch) + ",\"size\":" + std::to_string(s.size) + ",\"max_ts\":" + std::to_string(s.max_ts) +
             ",\"name\":";
        socketley::json::quote_into(o, s.name);
        o += "}";
    }
    o += "]}";
    return o;
}

bool parse_manifest(std::string_view text, tier_manifest& m)
{
    socketley::json::jvalue doc;
    socketley::json::json_reader rd(text);
    if (!rd.document(doc))
        return false;
    const auto* topic = field_of(doc, "topic");
    const auto* id = field_of(doc, "topic_id");
    const auto* part = field_of(doc, "partition");
    const auto* segs = field_of(doc, "segments");
    if (!topic || !id || !part || !segs || segs->k != socketley::json::jvalue::kind::array)
        return false;
    m = tier_manifest{};
    m.topic = topic->s;
    m.topic_id = id->s;
    m.partition = static_cast<int32_t>(num(*part));
    for (const auto& s : segs->items)
    {
        remote_segment r;
        const auto* base = field_of(s, "base");
        const auto* last = field_of(s, "last");
        const auto* name = field_of(s, "name");
        if (!base || !last || !name)
            return false;
        r.base = num(*base);
        r.last = num(*last);
        if (const auto* e = field_of(s, "epoch"))
            r.epoch = static_cast<int32_t>(num(*e));
        if (const auto* z = field_of(s, "size"))
            r.size = static_cast<uint64_t>(num(*z));
        if (const auto* t = field_of(s, "max_ts"))
            r.max_ts = num(*t);
        r.name = name->s;
        // A name of its own making only: no path may be named through the manifest.
        if (r.name.find('/') != std::string::npos || r.name.find("..") != std::string::npos || r.last < r.base)
            return false;
        m.segments.push_back(std::move(r));
    }
    return true;
}

tier::tier(stream_run& run, event_loop& loop, file_io& io, hash_pool& resolver, socketley::storage::storage_target target,
           socketley::storage::storage_credentials cred, std::string data_dir, uint64_t cache_bytes,
           std::string cluster_id, std::string owner)
    : m_run(run), m_loop(loop), m_io(io), m_resolver(resolver), m_target(std::move(target)), m_cred(std::move(cred)),
      m_cache_dir(std::move(data_dir) + "/tier-cache"), m_cache_limit(cache_bytes), m_cluster_id(std::move(cluster_id)),
      m_owner(std::move(owner))
{
    ::mkdir(m_cache_dir.c_str(), 0700);
}

tier::~tier()
{
    *m_alive = false;
    m_cache.erase_if([](const std::string&, cache_entry& e) {
        if (e.fd >= 0)
            ::close(e.fd);
        ::unlink(e.path.c_str());
        return true;
    });
}

void tier::stop()
{
    *m_alive = false;
    if (m_client)
        m_client->stop();
}

std::string tier::key_of(std::string_view topic, int32_t index)
{
    return std::string(topic) + "/" + std::to_string(index);
}

std::string tier::prefix_of(const part_state& s) const
{
    return (s.cluster.empty() ? m_cluster_id : s.cluster) + "/" + s.topic + "-" + s.topic_id + "/" +
           std::to_string(s.index) + "/";
}

tier::part_state* tier::state(const std::string& topic, int32_t index)
{
    auto it = m_parts.find(key_of(topic, index));
    return it == m_parts.end() ? nullptr : &it->second;
}

const tier::part_state* tier::state(const std::string& topic, int32_t index) const
{
    auto it = m_parts.find(key_of(topic, index));
    return it == m_parts.end() ? nullptr : &it->second;
}

bool tier::ready()
{
    if (m_client)
        return true;
    socketley::http_target t;
    std::string why;
    if (!m_target.url.empty())
    {
        if (!socketley::parse_http_url(m_target.url, t, why))
            return false;
    }
    else
    {
        // A storage runtime of this daemon, over loopback at its port.
        auto* mgr = m_run.m_owner.get_runtime_manager();
        if (!mgr)
            return false;
        uint16_t port = 0;
        {
            std::shared_lock lock(mgr->mutex);
            if (const runtime_instance* rt = mgr->get(m_target.runtime); rt && rt->get_type() == runtime_storage)
                port = rt->get_port();
        }
        if (!port)
        {
            if (!m_told_unreachable)
                LOG_WARN(("stream " + m_owner + ": the tier's storage runtime " + m_target.runtime +
                          " is not running; segments wait for it").c_str());
            m_told_unreachable = true;
            return false;
        }
        if (!socketley::parse_http_url("http://127.0.0.1:" + std::to_string(port), t, why))
            return false;
    }
    m_client = std::make_unique<socketley::storage::s3_client>(m_loop, m_io, m_resolver, t, m_cred, "socketley-stream-tier",
                                                               "stream " + m_owner + " tier");
    return true;
}

void tier::watch(const topic_meta& t, partition& p, bool leads)
{
    auto [it, made] = m_parts.try_emplace(key_of(t.name, p.index));
    part_state& s = it->second;
    if (made)
    {
        s.topic = t.name;
        s.topic_id = topic_store::id_text(t.id);
        s.index = p.index;
        if (auto rr = t.configs.find("remote.readreplica"); rr != t.configs.end())
            s.cluster = rr->second;
        // Nothing goes from the disk until the bucket's manifest says what it holds.
        p.log->set_retain_limit(p.log->start());
    }
    // A read replica uploads nothing and lets nothing in the bucket go: the origin cluster does both.
    if (!s.cluster.empty())
        leads = false;
    const bool now_leads = leads && !s.leads;
    s.leads = leads;
    if (!s.loaded)
        return load_manifest(s);
    if (now_leads)
    {
        // The sealed segments past what the bucket holds, queued.
        const int64_t from = s.m.segments.empty() ? -1 : s.m.segments.back().last + 1;
        const auto segs = p.log->segments();
        for (size_t i = 0; i + 1 < segs.size(); ++i)
            if (segs[i].sealed && segs[i + 1].base > from && segs[i].base >= from)
            {
                s.queue.emplace_back(segs[i].base, segs[i + 1].base);
                s.paths[segs[i].base] = segs[i].path;
            }
        upload_next(s);
    }
}

void tier::forget(const std::string& topic, int32_t index)
{
    m_parts.erase(key_of(topic, index));
    if (partition* p = m_run.local(topic, index); p && p->log)
        p->log->set_retain_limit(INT64_MAX);
}

void tier::sealed(const std::string& topic, int32_t index, int64_t base, int64_t end, const std::string& path)
{
    part_state* s = state(topic, index);
    if (!s || !s->leads)
        return;
    s->queue.emplace_back(base, end);
    s->paths[base] = path;
    if (s->loaded)
        upload_next(*s);
}

void tier::set_limit(part_state& s)
{
    partition* p = m_run.local(s.topic, s.index);
    if (!p || !p->log)
        return;
    p->log->set_retain_limit(s.m.segments.empty() ? p->log->start() : s.m.segments.back().last + 1);
}

void tier::load_manifest(part_state& s)
{
    if (s.loading || !ready())
        return;
    s.loading = true;
    const std::string key = key_of(s.topic, s.index);
    m_client->get(m_target.bucket, prefix_of(s) + "manifest.json", 0, -1, 16u << 20,
                  [this, alive = m_alive, key](socketley::storage::s3_client::result r) {
                      if (!*alive)
                          return;
                      auto it = m_parts.find(key);
                      if (it == m_parts.end())
                          return;
                      part_state& st = it->second;
                      st.loading = false;
                      st.last_reload_ms = socketley::wall::now_ms_coarse();
                      tier_manifest m;
                      if (r.ok && parse_manifest(r.body, m))
                          st.m = std::move(m);
                      else if (r.status == 404)
                          st.m = tier_manifest{st.topic, st.topic_id, st.index, {}};
                      else
                          return;   // asked again at a tick
                      const bool first = !st.loaded;
                      st.loaded = true;
                      // A log that has nothing past what the bucket holds (a topic restored from it, a new disk)
                      // begins where the bucket ends, so what comes next follows it.
                      if (partition* q = m_run.local(st.topic, st.index);
                          q && q->log && !st.m.segments.empty() && q->log->end() <= st.m.segments.back().last)
                          q->log->start_at(st.m.segments.back().last + 1);
                      set_limit(st);
                      if (first && st.leads)
                      {
                          st.leads = false;
                          if (const topic_meta* t = m_run.m_topics.find(st.topic))
                              if (partition* p = m_run.local(st.topic, st.index))
                                  watch(*t, *p, true);
                      }
                  });
}

void tier::upload_next(part_state& s)
{
    if (s.uploading || s.queue.empty() || !s.leads || !s.loaded || !ready())
        return;
    const auto [base, end] = s.queue.front();
    // Already there (a restart, or another leader before this one).
    if (!s.m.segments.empty() && base <= s.m.segments.back().last)
    {
        s.queue.pop_front();
        s.paths.erase(base);
        return upload_next(s);
    }
    partition* p = m_run.local(s.topic, s.index);
    const topic_meta* t = m_run.m_topics.find(s.topic);
    const std::string path = s.paths[base];
    const int fd = path.empty() ? -1 : ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    struct stat st{};
    if (!p || !t || fd < 0 || ::fstat(fd, &st) != 0)
    {
        if (fd >= 0)
            ::close(fd);
        s.queue.pop_front();
        s.paths.erase(base);
        return upload_next(s);
    }
    event_loop* loop = &m_loop;
    auto file = std::shared_ptr<int>(new int(fd), [loop](int* x) {
        loop->close_fd(*x);
        delete x;
    });
    s.uploading = true;
    remote_segment seg;
    seg.base = base;
    seg.last = end - 1;
    seg.epoch = epoch_of(*t, static_cast<size_t>(s.index));
    seg.size = static_cast<uint64_t>(st.st_size);
    for (const auto& si : p->log->segments())
        if (si.base == base)
            seg.max_ts = si.max_ts;
    seg.name = base20(base) + "-" + std::to_string(seg.epoch);
    const std::string prefix = prefix_of(s), dir = p->log->dir(), key = key_of(s.topic, s.index);
    // Audit topics go to a bucket under Object Lock, kept for their retention.
    std::vector<std::pair<std::string, std::string>> lock;
    if (topic_is_daemons(s.topic) && s.topic == "socketley.audit")
    {
        int64_t keep = 7ll * 86400000;
        if (auto it = t->configs.find("retention.ms"); it != t->configs.end())
            std::from_chars(it->second.data(), it->second.data() + it->second.size(), keep);
        if (keep > 0)
        {
            lock.emplace_back("x-amz-object-lock-mode", "COMPLIANCE");
            lock.emplace_back("x-amz-object-lock-retain-until-date",
                              socketley::civil::iso8601_of(socketley::wall::now_ms() + keep));
        }
    }
    const auto failed = [this, alive = m_alive, key](std::string why) {
        if (!*alive)
            return;
        ++upload_failures;
        auto it = m_parts.find(key);
        if (it == m_parts.end())
            return;
        it->second.uploading = false;
        LOG_WARN(("stream " + m_owner + ": a segment of " + it->second.topic + "/" + std::to_string(it->second.index) +
                  " did not go to the tier: " + why + "; it is tried again").c_str());
    };
    // The side files, read now (small), each an object after the log.
    std::vector<std::pair<std::string, std::string>> sides;
    for (const char* ext : {".index", ".timeindex"})
        if (std::string text; socketley::read_file(dir + "/" + base20(base) + ext, text))
            sides.emplace_back(ext, std::move(text));
    if (std::string text; socketley::read_file(dir + "/" + base20(end) + ".snapshot", text))
        sides.emplace_back(".snapshot", std::move(text));
    if (std::string text; socketley::read_file(dir + "/leader-epoch-checkpoint", text))
        sides.emplace_back(".epochs", std::move(text));
    if (std::string text; socketley::read_file(dir + "/aborted-txns", text))
        sides.emplace_back(".txnindex", std::move(text));
    auto rest = std::make_shared<std::vector<std::pair<std::string, std::string>>>(std::move(sides));
    m_client->put_file(
        m_target.bucket, prefix + seg.name + ".log", file, 0, seg.size,
        [this, alive = m_alive, key, prefix, seg, rest, failed, lock](socketley::storage::s3_client::result r) {
            if (!*alive)
                return;
            if (!r.ok)
                return failed(r.why);
            // Each side file, then the manifest with the segment in it.
            auto left = std::make_shared<size_t>(rest->size() + 1);
            auto bad = std::make_shared<std::string>();
            const auto step = [this, alive, key, prefix, seg, left, bad, failed] {
                if (!*alive || --*left > 0)
                    return;
                if (!bad->empty())
                    return failed(*bad);
                auto it = m_parts.find(key);
                if (it == m_parts.end())
                    return;
                part_state& st = it->second;
                tier_manifest next = st.m;
                next.segments.push_back(seg);
                m_client->put(m_target.bucket, prefix + "manifest.json", manifest_json(next),
                              [this, alive, key, seg, next, failed](socketley::storage::s3_client::result mr) {
                                  if (!*alive)
                                      return;
                                  if (!mr.ok)
                                      return failed(mr.why);
                                  auto jt = m_parts.find(key);
                                  if (jt == m_parts.end())
                                      return;
                                  part_state& done = jt->second;
                                  done.m = next;
                                  done.uploading = false;
                                  uploaded_bytes += seg.size;
                                  if (!done.queue.empty() && done.queue.front().first == seg.base)
                                  {
                                      done.queue.pop_front();
                                      done.paths.erase(seg.base);
                                  }
                                  set_limit(done);
                                  upload_next(done);
                              });
            };
            for (const auto& [ext, text] : *rest)
                m_client->put(m_target.bucket, prefix + seg.name + ext, text,
                              [alive, bad, step](socketley::storage::s3_client::result sr) {
                                  if (!*alive)
                                      return;
                                  if (!sr.ok && bad->empty())
                                      *bad = sr.why;
                                  step();
                              }, lock);
            step();
        },
        lock);
}

void tier::retain(part_state& s, int64_t now_ms)
{
    if (!s.leads || !s.loaded || s.uploading || s.m.segments.empty() || !m_client)
        return;
    const topic_meta* t = m_run.m_topics.find(s.topic);
    partition* p = m_run.local(s.topic, s.index);
    if (!t || !p || !p->log)
        return;
    int64_t ms = 7ll * 86400000, bytes = -1;
    if (auto it = t->configs.find("retention.ms"); it != t->configs.end())
        std::from_chars(it->second.data(), it->second.data() + it->second.size(), ms);
    else
        ms = m_run.m_defaults.retention_ms;
    if (auto it = t->configs.find("retention.bytes"); it != t->configs.end())
        std::from_chars(it->second.data(), it->second.data() + it->second.size(), bytes);
    // The topic's whole retention, over the bucket and the disk together; never what the disk has not let go yet.
    uint64_t total = p->log->bytes();
    for (const auto& seg : s.m.segments)
        total += seg.size;
    size_t n = 0;
    for (; n < s.m.segments.size(); ++n)
    {
        const auto& seg = s.m.segments[n];
        const bool old = ms >= 0 && seg.max_ts >= 0 && seg.max_ts < now_ms - ms;
        const bool big = bytes >= 0 && total - seg.size >= static_cast<uint64_t>(bytes);
        if (!old && !big)
            break;
        total -= seg.size;
    }
    if (n == 0)
        return;
    tier_manifest next = s.m;
    std::vector<remote_segment> gone(next.segments.begin(), next.segments.begin() + static_cast<long>(n));
    next.segments.erase(next.segments.begin(), next.segments.begin() + static_cast<long>(n));
    const std::string key = key_of(s.topic, s.index), prefix = prefix_of(s);
    s.uploading = true;
    // The manifest first, so a reader never finds a segment named whose objects are gone; then the objects.
    m_client->put(m_target.bucket, prefix + "manifest.json", manifest_json(next),
                  [this, alive = m_alive, key, prefix, next, gone](socketley::storage::s3_client::result r) {
                      if (!*alive)
                          return;
                      auto it = m_parts.find(key);
                      if (it == m_parts.end())
                          return;
                      it->second.uploading = false;
                      if (!r.ok)
                          return;
                      it->second.m = next;
                      for (const auto& seg : gone)
                          for (const char* ext : {".log", ".index", ".timeindex", ".snapshot", ".epochs", ".txnindex"})
                              m_client->remove(m_target.bucket, prefix + seg.name + ext, [](auto) {});
                      upload_next(it->second);
                  });
}

void tier::tick(int64_t now_ms)
{
    if (!ready())
        return;
    m_client->tick(std::chrono::steady_clock::now());
    const bool retain_now = now_ms - m_last_retain_ms >= remote_retain_every_ms;
    if (retain_now)
        m_last_retain_ms = now_ms;
    for (auto& [key, s] : m_parts)
    {
        if (!s.loaded)
        {
            load_manifest(s);
            continue;
        }
        // A follower's view of what the bucket holds, so it lets go only of that.
        if (!s.leads && now_ms - s.last_reload_ms >= (s.cluster.empty() ? manifest_reload_ms : replica_reload_ms))
        {
            s.loaded = true;
            s.last_reload_ms = now_ms;
            const std::string k = key;
            m_client->get(m_target.bucket, prefix_of(s) + "manifest.json", 0, -1, 16u << 20,
                          [this, alive = m_alive, k](socketley::storage::s3_client::result r) {
                              if (!*alive)
                                  return;
                              auto it = m_parts.find(k);
                              tier_manifest m;
                              if (it != m_parts.end() && r.ok && parse_manifest(r.body, m))
                              {
                                  it->second.m = std::move(m);
                                  set_limit(it->second);
                                  // A read replica's empty log moves on to where the origin's bucket now ends, and
                                  // its readers are woken for what came.
                                  part_state& st = it->second;
                                  if (!st.cluster.empty() && !st.m.segments.empty())
                                      if (partition* q = m_run.local(st.topic, st.index);
                                          q && q->log && q->log->end() <= st.m.segments.back().last)
                                      {
                                          q->log->start_at(st.m.segments.back().last + 1);
                                          m_run.wake_fetches(*q);
                                      }
                              }
                          });
            continue;
        }
        upload_next(s);
        if (retain_now)
            retain(s, now_ms);
    }
}

int64_t tier::remote_start(const std::string& topic, int32_t index) const
{
    const part_state* s = state(topic, index);
    return s && !s->m.segments.empty() ? s->m.segments.front().base : -1;
}

int64_t tier::remote_last(const std::string& topic, int32_t index) const
{
    const part_state* s = state(topic, index);
    return s && !s->m.segments.empty() ? s->m.segments.back().last : -1;
}

int64_t tier::remote_bytes(const std::string& topic, int32_t index) const
{
    const part_state* s = state(topic, index);
    int64_t n = 0;
    if (s)
        for (const auto& seg : s->m.segments)
            n += static_cast<int64_t>(seg.size);
    return n;
}

int64_t tier::offset_for_time(const std::string& topic, int32_t index, int64_t ts) const
{
    const part_state* s = state(topic, index);
    if (!s)
        return -1;
    for (const auto& seg : s->m.segments)
        if (seg.max_ts >= ts)
            return seg.base;
    return -1;
}

uint64_t tier::backlog() const
{
    uint64_t n = 0;
    for (const auto& [k, s] : m_parts)
        n += s.queue.size();
    return n;
}

void tier::fetch_index(part_state& s, const remote_segment& seg, std::function<void()> wake)
{
    if (!s.index_loading.insert(seg.base).second)
        return;
    const std::string key = key_of(s.topic, s.index);
    const int64_t base = seg.base;
    m_client->get(m_target.bucket, prefix_of(s) + seg.name + ".index", 0, -1, 32u << 20,
                  [this, alive = m_alive, key, base, wake](socketley::storage::s3_client::result r) {
                      if (!*alive)
                          return;
                      auto it = m_parts.find(key);
                      if (it == m_parts.end())
                          return;
                      it->second.index_loading.erase(base);
                      std::vector<std::pair<int32_t, int32_t>> ix;
                      // An index that is not there is an empty one: the segment read from its start.
                      if (r.ok)
                          for (size_t at = 0; at + 8 <= r.body.size(); at += 8)
                              ix.emplace_back(seglog::load_be32(r.body.data() + at), seglog::load_be32(r.body.data() + at + 4));
                      else if (r.status != 404)
                          return;
                      // A few segments' indexes kept, the rest asked again.
                      if (it->second.indexes.size() >= 64)
                          it->second.indexes.erase(it->second.indexes.begin());
                      it->second.indexes[base] = std::move(ix);
                      if (wake)
                          wake();
                  });
}

void tier::fetch_piece(part_state& s, const remote_segment& seg, uint64_t pos, uint64_t size, std::function<void()> wake)
{
    const std::string ckey = key_of(s.topic, s.index) + "/" + std::to_string(seg.base) + "/" + std::to_string(pos);
    if (!m_fetching.insert(ckey).second)
        return;
    m_client->get(m_target.bucket, prefix_of(s) + seg.name + ".log", static_cast<int64_t>(pos), static_cast<int64_t>(size),
                  size + 1024,
                  [this, alive = m_alive, ckey, pos, wake, pkey = key_of(s.topic, s.index), seg](socketley::storage::s3_client::result r) {
                      if (!*alive)
                          return;
                      m_fetching.erase(ckey);
                      if (!r.ok)
                          return;
                      // Whole batches only; a batch longer than the piece asked for whole.
                      uint64_t whole = 0;
                      while (whole + seglog::batch_header <= r.body.size())
                      {
                          seglog::batch_view b;
                          if (!seglog::batch_view::parse_header(r.body.data() + whole, b))
                              break;
                          if (whole + b.size() > r.body.size())
                          {
                              if (whole == 0)
                                  if (auto it = m_parts.find(pkey); it != m_parts.end())
                                      fetch_piece(it->second, seg, pos, b.size(), wake);
                              break;
                          }
                          whole += b.size();
                      }
                      if (whole == 0)
                          return;
                      static uint64_t counter = 0;
                      const std::string path = m_cache_dir + "/" + std::to_string(::getpid()) + "-" + std::to_string(++counter);
                      const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
                      if (fd < 0)
                          return;
                      if (::write(fd, r.body.data(), whole) != static_cast<ssize_t>(whole))
                      {
                          ::close(fd);
                          ::unlink(path.c_str());
                          return;
                      }
                      auto [e, made] = m_cache.use(ckey);
                      if (!made && e->fd >= 0)
                      {
                          cache_bytes -= e->len;
                          ::close(e->fd);
                          ::unlink(e->path.c_str());
                      }
                      *e = cache_entry{fd, path, pos, whole};
                      cache_bytes += whole;
                      evict();
                      if (wake)
                          wake();
                  });
}

void tier::evict()
{
    while (cache_bytes > m_cache_limit)
    {
        auto [key, e] = m_cache.coldest();
        if (!key)
            return;
        cache_bytes -= std::min(cache_bytes, e->len);
        if (e->fd >= 0)
            ::close(e->fd);
        ::unlink(e->path.c_str());
        m_cache.erase(*key);
    }
}

tier::got tier::read(const std::string& topic, int32_t index, int64_t offset, uint32_t max, seglog::span& out,
                     std::function<void()> wake)
{
    part_state* s = state(topic, index);
    if (!s || !s->loaded || !ready())
        return s ? got::pending : got::none;
    const remote_segment* seg = nullptr;
    for (const auto& r : s->m.segments)
        if (r.base <= offset && offset <= r.last)
            seg = &r;
    if (!seg)
        return got::none;
    auto ix = s->indexes.find(seg->base);
    if (ix == s->indexes.end())
    {
        fetch_index(*s, *seg, std::move(wake));
        return got::pending;
    }
    // The batch at or before the offset, as the index places it.
    uint64_t pos = 0;
    for (const auto& [rel, p] : ix->second)
    {
        if (seg->base + rel > offset)
            break;
        pos = static_cast<uint64_t>(p);
    }
    // A piece on the disk that holds that position.
    const std::string prefix = key_of(topic, index) + "/" + std::to_string(seg->base) + "/";
    const cache_entry* hit = nullptr;
    std::string hit_key;
    m_cache.erase_if([&](const std::string& k, cache_entry& e) {
        if (!hit && k.starts_with(prefix) && e.start <= pos && pos < e.start + e.len)
        {
            hit = &e;
            hit_key = k;
        }
        return false;
    });
    if (!hit)
    {
        fetch_piece(*s, *seg, pos, std::min<uint64_t>(piece_bytes, seg->size > pos ? seg->size - pos : piece_bytes),
                    std::move(wake));
        return got::pending;
    }
    m_cache.touch(hit_key);
    ++reads;
    out.fd = hit->fd;
    out.pos = pos - hit->start;
    out.len = static_cast<uint32_t>(std::min<uint64_t>(hit->start + hit->len - pos, max));
    out.first = offset;
    return got::ok;
}

std::string tier::status() const
{
    std::string out;
    for (const auto& [k, s] : m_parts)
    {
        out += s.topic + "\t" + std::to_string(s.index) + "\t" + (s.leads ? "leader" : "follower") + "\t" +
               std::to_string(s.m.segments.size()) + "\t";
        int64_t bytes = 0;
        for (const auto& seg : s.m.segments)
            bytes += static_cast<int64_t>(seg.size);
        out += std::to_string(bytes) + "\t" +
               (s.m.segments.empty() ? std::string("-") : std::to_string(s.m.segments.front().base) + "-" +
                                                            std::to_string(s.m.segments.back().last)) +
               "\t" + std::to_string(s.queue.size()) + "\t" + (s.loaded ? "ok" : "loading") + "\n";
    }
    return out;
}

void tier::find_manifests(const std::string& topic, std::function<void(bool, std::string)> done,
                          const std::string& cluster)
{
    if (!ready())
        return done(false, "the tier's storage cannot be reached");
    struct walk
    {
        std::map<std::string, std::pair<std::string, int32_t>> found;   // topic → (id, partitions)
        std::function<void(bool, std::string)> done;
    };
    auto w = std::make_shared<walk>();
    w->done = std::move(done);
    // Every manifest.json in the bucket: "<cluster>/<topic>-<id>/<partition>/manifest.json".
    auto page = std::make_shared<std::function<void(std::string)>>();
    *page = [this, alive = m_alive, w, page, topic, cluster](std::string token) {
        m_client->list(m_target.bucket, cluster.empty() ? std::string() : cluster + "/", token,
                       [this, alive, w, page, topic, cluster](socketley::storage::s3_client::result r) {
            if (!*alive)
                return;
            if (!r.ok)
                return w->done(false, r.why);
            for (size_t at = 0;;)
            {
                const size_t i = r.body.find("<Key>", at);
                if (i == std::string::npos)
                    break;
                const size_t j = r.body.find("</Key>", i);
                if (j == std::string::npos)
                    break;
                const std::string key = r.body.substr(i + 5, j - i - 5);
                at = j;
                if (!key.ends_with("/manifest.json"))
                    continue;
                // <cluster>/<topic>-<id>/<partition>/manifest.json
                const size_t a = key.find('/'), b = key.find('/', a + 1), c = key.find('/', b + 1);
                if (a == std::string::npos || b == std::string::npos || c == std::string::npos)
                    continue;
                if (!cluster.empty() && key.substr(0, a) != cluster)
                    continue;
                const std::string tid = key.substr(a + 1, b - a - 1);
                const size_t dash = tid.rfind('-');
                if (dash == std::string::npos || dash + 1 >= tid.size())
                    continue;
                // The id is hex after the last dash; the topic is what comes before.
                const std::string name = tid.substr(0, dash), id = tid.substr(dash + 1);
                int32_t p = 0;
                std::from_chars(key.data() + b + 1, key.data() + c, p);
                if (!topic.empty() && name != topic)
                    continue;
                auto& f = w->found[name];
                f.first = id;
                f.second = std::max(f.second, p + 1);
            }
            if (const size_t i = r.body.find("<NextContinuationToken>"); i != std::string::npos)
                if (const size_t j = r.body.find("</NextContinuationToken>", i); j != std::string::npos)
                    return (*page)(r.body.substr(i + 23, j - i - 23));
            std::string out;
            for (const auto& [name, f] : w->found)
                out += name + " " + f.first + " " + std::to_string(f.second) + "\n";
            w->done(true, out);
        });
    };
    (*page)("");
}

// ─── the run's side ─────────────────────────────────────────────────────────

int64_t stream_run::log_start(const partition& p) const
{
    if (m_tier)
        if (const int64_t r = m_tier->remote_start(p.topic, p.index); r >= 0 && r < p.log->start())
            return r;
    return p.log->start();
}

void stream_run::watch_tier(int64_t now_ms)
{
    if (!m_tier)
        return;
    if (now_ms - m_last_tier_watch_ms >= 5000)
    {
        m_last_tier_watch_ms = now_ms;
        for (auto& [name, parts] : m_parts)
        {
            const topic_meta* t = m_topics.find(name);
            for (auto& p : parts)
            {
                if (!p || !p->log || !t)
                    continue;
                if (tiered(*t))
                    m_tier->watch(*t, *p, p->leader);
                else if (m_tier->remote_start(name, p->index) >= 0 || m_tier->backlog())
                    m_tier->forget(name, p->index);
            }
        }
    }
    m_tier->tick(now_ms);
}

void stream_run::tier_verb(uint64_t ticket, std::string_view payload)
{
    socketley::bytes::reader r(payload);
    uint8_t vb = 0;
    if (!r.marker(command_prefix) || !r.u8(vb))
        return complete(ticket, "error: no stream command");
    if (!m_tier)
        return complete(ticket, static_cast<verb>(vb) == verb::tier_status
                                    ? std::string()
                                    : std::string("error: the stream has no tier (--storage, --credentials)"));
    if (static_cast<verb>(vb) == verb::tier_status)
        return complete(ticket, m_tier->status());
    std::string topic;
    if (!r.bytes(topic, 255))
        return complete(ticket, "error: the command is cut off");
    if (std::string why; !runtime_admin_may(acl_op::create, acl_resource::cluster, "kafka-cluster", why))
        return complete(ticket, why);
    if (m_shard != 0)
        return complete(ticket, "error: a restore is shard 0's to make");
    // `tier replica <cluster>`: the topics another cluster tiered into this bucket, made read replicas of it.
    std::string replica_of;
    if (!r.bytes(replica_of, 255))
        replica_of.clear();
    if (!replica_of.empty() && replica_of == m_cluster_id)
        return complete(ticket, "error: " + replica_of + " is this stream's own cluster id; tier restore makes its topics");
    // Each topic the bucket's manifests name and the stream does not have, made with their id and partitions;
    // its partitions then begin where the bucket ends, and reads below go to it.
    m_tier->find_manifests(topic, [this, alive = m_alive, ticket, replica_of](bool ok, std::string lines) {
        if (!*alive)
            return;
        if (!ok)
            return complete(ticket, "error: " + lines);
        size_t made = 0;
        for (size_t at = 0; at < lines.size();)
        {
            const size_t nl = std::min(lines.find('\n', at), lines.size());
            const std::string line = lines.substr(at, nl - at);
            at = nl + 1;
            const size_t a = line.find(' '), b = line.find(' ', a + 1);
            if (a == std::string::npos || b == std::string::npos)
                continue;
            const std::string name = line.substr(0, a), id = line.substr(a + 1, b - a - 1);
            int32_t parts = 0;
            std::from_chars(line.data() + b + 1, line.data() + line.size(), parts);
            std::string raw;
            if (m_topics.find(name) || parts < 1 || parts > 10000 || !socketley::hex_decode(id, raw) || raw.size() != 16)
                continue;
            topic_meta t;
            t.name = name;
            std::memcpy(t.id.data(), raw.data(), 16);
            t.configs["remote.storage.enable"] = "true";
            if (!replica_of.empty())
                t.configs["remote.readreplica"] = replica_of;
            auto load = broker_loads();
            auto rload = replica_loads();
            const int32_t rf = static_cast<int32_t>(std::min<size_t>(m_owner.get_replicas(), std::max<size_t>(1, m_nodes.nodes.size())));
            for (int32_t i = 0; i < parts; ++i)
            {
                t.owners.push_back(least_loaded(load));
                if (rf > 1)
                {
                    t.replicas.push_back(place_replicas(t.owners.back(), rf, rload));
                    t.isr.push_back(t.replicas.back());
                    t.epochs.push_back(0);
                }
            }
            m_topics.put(std::move(t));
            ++made;
        }
        if (made)
        {
            std::string why;
            if (!save_topics(why))
                return complete(ticket, "error: " + why);
            if (!open_partitions(why))
                LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + why).c_str());
            tell_siblings();
        }
        complete(ticket, std::to_string(made) + (replica_of.empty() ? " topics restored from the bucket"
                                                                    : " read replicas made of cluster " + replica_of));
    }, replica_of);
}

}   // namespace socketley::stream
