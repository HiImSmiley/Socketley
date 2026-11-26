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
#include "../../shared/persist/page_cache.h"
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
// Pieces fetched past the one a consumer reads, so the next is on the disk when it gets there; and the bucket's
// connections, so the partitions read at once do not wait on each other.
constexpr unsigned pieces_ahead = 2;
constexpr unsigned tier_lanes = 4;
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

}   // namespace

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
                                                               "stream " + m_owner + " tier", tier_lanes);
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
        if (auto c = t.configs.find("remote.storage.cluster"); c != t.configs.end())
            s.cluster = c->second;
        s.index = p.index;
        if (auto rr = t.configs.find("remote.readreplica"); rr != t.configs.end())
        {
            s.cluster = rr->second;
            s.replica = true;
        }
        // Nothing goes from the disk until the bucket's manifest says what it holds.
        p.log->set_retain_limit(p.log->start());
    }
    // A read replica uploads nothing and lets nothing in the bucket go: the origin cluster does both.
    if (s.replica)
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
        [this, alive = m_alive, key, prefix, seg, rest, failed, lock, file](socketley::storage::s3_client::result r) {
            if (!*alive)
                return;
            if (!r.ok)
                return failed(r.why);
            // In the bucket now: the segment's pages let go of the cache (shared/persist/page_cache.h), a local read
            // of a sealed segment being rare once consumers are caught up. On the cleaner's thread, which writes back
            // what is not yet synced first, through a descriptor of its own; with no such thread, the clean pages only.
            if (m_run.m_cleaner.enabled())
            {
                if (const int d = ::dup(*file); d >= 0)
                    m_run.m_cleaner.submit(0, [d] {
                        socketley::page_cache::drop(d, 0, 0);
                        ::close(d);
                    }, [] {});
            }
            else
                socketley::page_cache::drop(*file, 0, 0, true);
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
        if (!s.leads && now_ms - s.last_reload_ms >= (s.replica ? replica_reload_ms : manifest_reload_ms))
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
                                  if (st.replica && !st.m.segments.empty())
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
    auto [waiting, first] = s.index_loading.try_emplace(seg.base);
    if (wake)
        waiting->second.push_back(std::move(wake));
    if (!first)
        return;
    const std::string key = key_of(s.topic, s.index);
    const int64_t base = seg.base;
    m_client->get(m_target.bucket, prefix_of(s) + seg.name + ".index", 0, -1, 32u << 20,
                  [this, alive = m_alive, key, base](socketley::storage::s3_client::result r) {
                      if (!*alive)
                          return;
                      auto it = m_parts.find(key);
                      if (it == m_parts.end())
                          return;
                      std::vector<std::function<void()>> wakes;
                      if (auto w = it->second.index_loading.find(base); w != it->second.index_loading.end())
                      {
                          wakes = std::move(w->second);
                          it->second.index_loading.erase(w);
                      }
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
                      for (auto& w : wakes)
                          w();
                  });
}

void tier::fetch_piece(part_state& s, const remote_segment& seg, uint64_t pos, uint64_t size, std::function<void()> wake,
                       unsigned ahead)
{
    const std::string prefix = key_of(s.topic, s.index) + "/" + std::to_string(seg.base) + "/";
    // One on its way already that holds the position: woken with it.
    for (auto it = m_fetching.lower_bound(prefix); it != m_fetching.end() && it->first.starts_with(prefix); ++it)
        if (it->second.start <= pos && pos < it->second.start + std::max<uint64_t>(it->second.size, 1))
        {
            if (wake)
                it->second.wakes.push_back(std::move(wake));
            return;
        }
    const std::string ckey = prefix + std::to_string(pos);
    in_flight& f = m_fetching[ckey];
    f.start = pos;
    f.size = size;
    if (wake)
        f.wakes.push_back(std::move(wake));
    m_client->get(m_target.bucket, prefix_of(s) + seg.name + ".log", static_cast<int64_t>(pos), static_cast<int64_t>(size),
                  size + 1024,
                  [this, alive = m_alive, ckey, pos, ahead, pkey = key_of(s.topic, s.index), seg](socketley::storage::s3_client::result r) {
                      if (!*alive)
                          return;
                      // The piece's waiters, taken once it is settled: a fetch that comes while it is written to the
                      // disk joins them, rather than asking the bucket for it again.
                      const auto settle = [this, ckey] {
                          std::vector<std::function<void()>> wakes;
                          if (auto fl = m_fetching.find(ckey); fl != m_fetching.end())
                          {
                              wakes = std::move(fl->second.wakes);
                              m_fetching.erase(fl);
                          }
                          return wakes;
                      };
                      if (!r.ok)
                      {
                          settle();
                          return;
                      }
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
                              {
                                  auto ws = std::make_shared<std::vector<std::function<void()>>>(settle());
                                  if (auto it = m_parts.find(pkey); it != m_parts.end())
                                      fetch_piece(it->second, seg, pos, b.size(), [ws] {
                                          for (auto& w : *ws)
                                              w();
                                      }, ahead);
                                  return;
                              }
                              break;
                          }
                          whole += b.size();
                      }
                      if (whole == 0)
                      {
                          settle();
                          return;
                      }
                      static uint64_t counter = 0;
                      const std::string path = m_cache_dir + "/" + std::to_string(::getpid()) + "-" + std::to_string(++counter);
                      const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
                      if (fd < 0)
                      {
                          settle();
                          return;
                      }
                      // Written through the ring, the loop not waiting on the disk, the piece's bytes held until then.
                      auto body = std::make_shared<std::string>(std::move(r.body));
                      const char* data = body->data();
                      const auto written = [this, alive, body, fd, path, ckey, pos, whole, ahead, pkey, seg,
                                            settle](int64_t res) {
                          if (!*alive)
                              return;
                          auto wakes = settle();
                          if (res != static_cast<int64_t>(whole))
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
                          for (auto& w : wakes)
                              w();
                          if (ahead > 0)
                              if (auto it = m_parts.find(pkey); it != m_parts.end())
                                  read_ahead(it->second, seg, pos + whole, ahead - 1);
                      };
                      if (!m_io.pwrite(fd, data, static_cast<uint32_t>(whole), 0, written))
                      {
                          ::close(fd);
                          ::unlink(path.c_str());
                          settle();
                      }
                  });
}

const tier::cache_entry* tier::cached(const std::string& prefix, uint64_t pos, std::string* key)
{
    const cache_entry* hit = nullptr;
    m_cache.erase_if([&](const std::string& k, cache_entry& e) {
        if (!hit && k.starts_with(prefix) && e.start <= pos && pos < e.start + e.len)
        {
            hit = &e;
            if (key)
                *key = k;
        }
        return false;
    });
    return hit;
}

void tier::read_ahead(part_state& s, const remote_segment& seg, uint64_t pos, unsigned ahead)
{
    const remote_segment* at = &seg;
    if (pos >= seg.size)
    {
        // The segment read to its end: the next one from its start, its index with it.
        at = nullptr;
        for (const auto& r : s.m.segments)
            if (r.base > seg.last && (!at || r.base < at->base))
                at = &r;
        if (!at)
            return;
        pos = 0;
        if (!s.indexes.contains(at->base))
            fetch_index(s, *at, {});
    }
    if (pos >= at->size || cached(key_of(s.topic, s.index) + "/" + std::to_string(at->base) + "/", pos, nullptr))
        return;
    fetch_piece(s, *at, pos, std::min<uint64_t>(piece_bytes, at->size - pos), {}, ahead);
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
    // The answer begins with the batch that holds the offset, whole even past `max` (KIP-74), not with the index's
    // entry before it: cut at `max` or at a piece's end, it held only batches before the offset and part of that one,
    // which a client takes for a message too large and asks for again, at the same offset, without end.
    const std::string prefix = key_of(topic, index) + "/" + std::to_string(seg->base) + "/";
    for (int round = 0; round < 16; ++round)
    {
        std::string hit_key;
        const cache_entry* hit = cached(prefix, pos, &hit_key);
        if (!hit)
        {
            fetch_piece(*s, *seg, pos, std::min<uint64_t>(piece_bytes, seg->size > pos ? seg->size - pos : piece_bytes),
                        std::move(wake), pieces_ahead);
            return got::pending;
        }
        uint64_t at = pos;
        uint32_t first = 0;
        while (at < hit->start + hit->len)
        {
            char h[seglog::batch_header];
            seglog::batch_view b;
            if (::pread(hit->fd, h, sizeof h, static_cast<off_t>(at - hit->start)) != static_cast<ssize_t>(sizeof h) ||
                !seglog::batch_view::parse_header(h, b))
                return got::none;
            if (b.last_offset() >= offset)
            {
                first = b.size();
                break;
            }
            at += b.size();
        }
        // Every batch of this piece lies before the offset: its batch is in the piece after.
        if (!first)
        {
            pos = at;
            continue;
        }
        m_cache.touch(hit_key);
        ++reads;
        out.fd = hit->fd;
        out.pos = at - hit->start;
        out.len = static_cast<uint32_t>(std::min<uint64_t>(hit->start + hit->len - at, std::max<uint64_t>(max, first)));
        out.first = offset;
        // The pieces after this one asked for now, so they are on the disk when the consumer gets to them (after the
        // span is taken: a fetch answered at once may evict the entry).
        read_ahead(*s, *seg, hit->start + hit->len, pieces_ahead);
        return got::ok;
    }
    return got::none;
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
        struct topic_found
        {
            std::string id, cluster;
            int32_t partitions{0};
        };
        std::map<std::string, topic_found> found;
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
                const std::string from = key.substr(0, a), tid = key.substr(a + 1, b - a - 1);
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
                f.id = id;
                f.cluster = from;
                f.partitions = std::max(f.partitions, p + 1);
            }
            if (const size_t i = r.body.find("<NextContinuationToken>"); i != std::string::npos)
                if (const size_t j = r.body.find("</NextContinuationToken>", i); j != std::string::npos)
                    return (*page)(r.body.substr(i + 23, j - i - 23));
            std::string out;
            for (const auto& [name, f] : w->found)
                out += name + " " + f.id + " " + std::to_string(f.partitions) + " " + f.cluster + "\n";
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
            // "<topic> <id> <partitions> <cluster id it is kept under>"
            const size_t a = line.find(' '), b = line.find(' ', a + 1), d = line.find(' ', b + 1);
            if (a == std::string::npos || b == std::string::npos || d == std::string::npos)
                continue;
            const std::string name = line.substr(0, a), id = line.substr(a + 1, b - a - 1), cluster = line.substr(d + 1);
            int32_t parts = 0;
            std::from_chars(line.data() + b + 1, line.data() + d, parts);
            std::string raw;
            // A name from the bucket is a topic name only when a client could have made it, never the broker's own.
            if (m_topics.find(name) || !topic_store::name_refusal(name).empty() || topic_is_daemons(name) || parts < 1 ||
                parts > 10000 || !socketley::hex_decode(id, raw) || raw.size() != 16)
                continue;
            topic_meta t;
            t.name = name;
            std::memcpy(t.id.data(), raw.data(), 16);
            t.configs["remote.storage.enable"] = "true";
            if (!replica_of.empty())
                t.configs["remote.readreplica"] = replica_of;
            else if (!cluster.empty() && cluster != m_cluster_id)
                t.configs["remote.storage.cluster"] = cluster;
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
