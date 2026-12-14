#include "object_store.h"
#include "../../shared/util/string_fill.h"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <mutex>

#include <fcntl.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../shared/util/byte_codec.h"
#include "../../shared/util/crc.h"
#include "bucket_policy.h"
#include "disk_chain.h"
#include "drive_parts.h"
#include "lifecycle.h"
#include "s3_tagging.h"
#include "s3_cors.h"
#include "s3_encryption.h"
#include "s3_names.h"
#include "s3_notify.h"
#include "s3_quota.h"
#include "s3_website.h"
#include "s3_public_access.h"
#include "s3_logging.h"
#include "s3_replication.h"
#include "s3_object_lock.h"
#include "s3_versioning.h"
#include "shard_owner.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/wall_clock.h"
#include "../../shared/util/number_parse.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/spare_buffers.h"
#include "../../shared/util/utf8.h"
#include "../../shared/util/unicode.h"

namespace socketley::storage
{

namespace
{

constexpr size_t compact_chunk = 256 * 1024;
// Journal bytes written and unsynced that force a sync under a load that never idles.
constexpr uint64_t journal_sync_bytes = 1u << 20;
// From this size a commit over an object swaps its body in (commit_staged), where ext4 would write it out first.
constexpr uint64_t swap_from_bytes = 1u << 20;
// The copies the blocking thread may have waiting or running (its lane's cap, hash_pool::try_submit): one more is
// pumped on the ring.
constexpr size_t blocking_copies_max = 4;

// The name of object directory `n`: the first two hex digits of a key's hash.
std::string hex_byte(uint8_t n)
{
    static constexpr char digits[] = "0123456789abcdef";
    return {digits[n >> 4], digits[n & 15]};
}

}   // namespace

const char* status_name(st s)
{
    switch (s)
    {
        case st::ok:                  return "ok";
        case st::no_such_bucket:      return "no such bucket";
        case st::no_such_key:         return "no such key";
        case st::bucket_exists:       return "bucket exists";
        case st::bucket_not_empty:    return "bucket not empty";
        case st::invalid_bucket_name: return "invalid bucket name";
        case st::key_too_long:        return "key too long";
        case st::metadata_too_large:  return "metadata too large";
        case st::too_large:           return "too large";
        case st::bad_digest:          return "bad digest";
        case st::storage_full:        return "storage full";
        case st::busy:                return "busy";
        case st::precondition_failed: return "precondition failed";
        case st::io_error:            return "i/o error";
        case st::cancelled:           return "cancelled";
        case st::no_such_version:     return "no such version";
        case st::delete_marker:       return "delete marker";
        case st::unavailable:         return "unavailable";
        case st::locked:              return "locked";
        case st::invalid_bucket_state: return "invalid bucket state";
        case st::quota_exceeded:      return "quota exceeded";
        case st::invalid_key_name:    return "invalid key name";
        case st::not_supported:       return "not supported here";
    }
    return "unknown";
}

st key_name_status(std::string_view key)
{
    if (key.empty() || key.size() > max_key_bytes)
        return st::key_too_long;
    return utf8::valid(key) ? st::ok : st::invalid_key_name;
}

object_store::object_store(event_loop& loop, file_io& io, store_options opts)
    : m_loop(&loop), m_io(&io), m_opts(std::move(opts)), m_alive(std::make_shared<bool>(true))
{
    m_started_ms = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                             std::chrono::system_clock::now().time_since_epoch()).count());
    if (m_opts.nshards == 0)
        m_opts.nshards = 1;
    if (const char* e = settings::text("SOCKETLEY_STORAGE_KILL_AFTER_RENAME"))
        m_kill_after_rename = e;
    if (const char* e = settings::text("SOCKETLEY_STORAGE_KILL_MID_APPLY"))
        m_kill_mid_apply = e;
    m_apply_no_lease = settings::flag("SOCKETLEY_STORAGE_APPLY_NO_LEASE", false);
    if (const char* e = settings::text("SOCKETLEY_STORAGE_KILL_AFTER_EVENT"))
        m_kill_after_event = e;
    if (const char* e = settings::text("SOCKETLEY_STORAGE_KILL_IN_MOVE"))
        m_kill_in_move = e;
    if (const char* e = settings::text("SOCKETLEY_STORAGE_HOLD_CONFIRM"))
        m_hold_confirm = e;
    // The hot-object budget per shard, 0 to keep nothing.
    if (const auto v = settings::number<uint64_t>("SOCKETLEY_STORAGE_HOT_BYTES"))
        m_hot_budget = *v;
    // A lower compaction floor, for a test that wants compactions without thousands of writes.
    if (const auto v = settings::number<uint64_t>("SOCKETLEY_STORAGE_COMPACT_FLOOR"))
        m_opts.compact_floor = *v;
    // A test switch, no user option: a test that edits object files on disk keeps every body a file.
    if (const auto v = settings::number<uint64_t>("SOCKETLEY_STORAGE_SEG_MAX"))
        m_opts.seg_max = *v;
    m_seg_ring = std::make_unique<seglog::ring_owner>(loop);
}

const std::string& object_store::hot_id(std::string_view bucket_name, std::string_view key)
{
    m_hot_scratch.assign(bucket_name);
    m_hot_scratch.push_back('\0');
    m_hot_scratch.append(key);
    return m_hot_scratch;
}

const std::string* object_store::hot_get(std::string_view bucket_name, std::string_view key,
                                         const object_meta& current)
{
    if (m_hot.empty())
        return nullptr;
    const auto h = m_hot.locate(hot_id(bucket_name, key));
    if (!h)
        return nullptr;
    hot_entry& e = m_hot.value(h);
    if (!same_version(e.meta, current))
    {
        m_hot_bytes -= held_bytes(m_hot.key(h), e);
        m_hot.erase(h);
        return nullptr;
    }
    m_hot.touch(h);
    return &e.body;
}

bool object_store::hot_find(std::string_view bucket_name, std::string_view key, hot_hit& out)
{
    if (m_hot.empty())
        return false;
    const auto h = m_hot.locate(hot_id(bucket_name, key));
    if (!h)
        return false;
    hot_entry& e = m_hot.value(h);
    // A copy of another shard's key has no record here, and is current until its owner's drop.
    if (e.live && !same_version(e.meta, *e.live))
    {
        m_hot_bytes -= held_bytes(m_hot.key(h), e);
        m_hot.erase(h);
        return false;
    }
    m_hot.touch(h);
    out.meta    = e.live ? e.live : &e.meta;
    out.body    = e.body.size() == e.meta.size ? &e.body : nullptr;
    out.head    = &e.head;
    out.foreign = !e.live;
    return true;
}

void object_store::hot_put(std::string_view bucket_name, std::string_view key, const object_meta& read,
                           std::string_view body)
{
    if (m_hot_budget == 0 || body.size() != read.size || read.size > hot_max_object)
        return;
    // A read that raced a commit brought in the old version, which must not outlive it.
    const object_meta* cur = find(bucket_name, key);
    if (!cur || !same_version(*cur, read))
        return;
    hot_insert(hot_id(bucket_name, key), read, body, cur);
}

void object_store::hot_insert(const std::string& id, const object_meta& read, std::string_view body,
                              const object_meta* live)
{
    // A delete marker is answered as no object, which a held copy would answer as an empty one.
    if (is_delete_marker(read))
        return;
    // The bytes of an object under a client's key are opened for whoever holds it, and never kept for the next reader.
    if (!body.empty() && sse_mode_of(read) == sse_mode::c)
        return;
    if (const auto h = m_hot.locate(id))
    {
        // A copy of the metadata alone gives way to one of the whole body.
        const hot_entry& e = m_hot.value(h);
        if (e.body.size() == e.meta.size || body.size() != read.size)
            return;
        m_hot_bytes -= held_bytes(id, e);
    }
    // A full cache trades the coldest copy's storage for this one's, rather than freeing one and allocating the other.
    std::string kept_body, kept_head;
    if (m_hot_bytes + body.size() + id.size() > m_hot_budget && !m_hot.empty())
    {
        const auto [old_id, old] = m_hot.coldest();
        if (old && *old_id != id && old->body.capacity() >= body.size())
        {
            m_hot_bytes -= held_bytes(*old_id, *old);
            kept_body = std::move(old->body);
            kept_head = std::move(old->head);
            m_hot.pop_coldest();
        }
    }
    kept_body.assign(body);
    kept_head.clear();
    hot_entry& e = *m_hot.use(id).first;
    e = hot_entry{std::move(kept_body), read, std::move(kept_head), live};
    m_hot_bytes += held_bytes(id, e);
    while (m_hot_bytes > m_hot_budget && !m_hot.empty())
    {
        // Every entry pinned leaves the cache over its budget until one is unpinned.
        const auto [old_id, old] = m_hot.coldest();
        if (!old_id)
            break;
        m_hot_bytes -= held_bytes(*old_id, *old);
        m_hot.pop_coldest();
    }
}

// Zero stands for every key, which a dropped bucket is, and all ones for no key, so no key's hash is either.
static uint64_t drop_hash(std::string_view id)
{
    const uint64_t h = std::hash<std::string_view>{}(id);
    return h == 0 ? 1 : h == ~uint64_t{0} ? h - 1 : h;
}

void object_store::hot_note_drop(uint64_t id_hash)
{
    m_drop_ring[m_drop_epoch % drop_ring_size] = id_hash;
    ++m_drop_epoch;
}

bool object_store::hot_foreign_fresh(std::string_view bucket_name, std::string_view key, uint64_t epoch)
{
    return m_hot_budget != 0 && loc_fresh(bucket_name, key, epoch);
}

bool object_store::loc_fresh(std::string_view bucket_name, std::string_view key, uint64_t epoch)
{
    const bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
        return false;
    // A read that began before a drop and ended after it may hold the version the drop replaced.
    if (m_drop_epoch == epoch)
        return true;
    if (m_drop_epoch - epoch > drop_ring_size)
        return false;
    const uint64_t h = drop_hash(hot_id(bucket_name, key));
    for (uint64_t e = epoch; e != m_drop_epoch; ++e)
        if (m_drop_ring[e % drop_ring_size] == 0 || m_drop_ring[e % drop_ring_size] == h)
            return false;
    return true;
}

void object_store::hot_put_foreign(std::string_view bucket_name, std::string_view key, uint64_t epoch,
                                   const object_meta& read, std::string_view body)
{
    const bool whole = body.size() == read.size && read.size <= hot_max_object;
    if ((!whole && !body.empty()) || !hot_foreign_fresh(bucket_name, key, epoch))
        return;
    const std::string& id = hot_id(bucket_name, key);
    if (!m_peers || held_foreign(id))
    {
        hot_insert(id, read, body, nullptr);
        return;
    }
    // The hold its place was read with is on its way, and keeps this copy too when it says the version is current.
    if (!m_loc_asked.empty())
        if (const auto it = m_loc_asked.find(id); it != m_loc_asked.end())
        {
            it->second = {true, epoch, read, std::string(body)};
            return;
        }
    // The owner first says the version read is current, and drops this shard with the change that replaces it.
    auto alive = m_alive;
    m_peers->hold(owner_of(bucket_name, key), std::string(bucket_name), std::string(key), read,
        [this, alive, epoch, read, b = std::string(bucket_name), k = std::string(key), kept = std::string(body)](bool current)
        {
            if (!*alive || !current || !hot_foreign_fresh(b, k, epoch))
                return;
            hot_insert(hot_id(b, k), read, kept, nullptr);
        });
}

bool object_store::held_foreign(const std::string& id)
{
    // A place or a copy of another shard's key is kept only from its owner's hold to its drop, which takes both.
    if (!m_foreign_at.empty() && m_foreign_at.contains(id))
        return true;
    if (m_hot.empty())
        return false;
    const auto h = m_hot.locate(id);
    return h && !m_hot.value(h).live;
}

void object_store::loc_put_foreign(std::string_view bucket_name, std::string_view key, uint64_t epoch,
                                   const object_meta& read, const std::shared_ptr<seg_file>& f, uint64_t pos,
                                   uint32_t len, bool held)
{
    if (epoch == unkept_epoch || !loc_fresh(bucket_name, key, epoch))
        return;
    const auto put = [this, w = std::weak_ptr<seg_file>(f), pos, len](std::string_view b, std::string_view k)
    {
        if (m_foreign_at.size() >= foreign_at_max)
            m_foreign_at.clear();
        m_foreign_at.insert_or_assign(std::string(hot_id(b, k)), foreign_loc{w, pos, len});
    };
    // Kept as a hot copy is: the owner says the version read is current, and drops this shard when the key changes.
    const std::string& id = hot_id(bucket_name, key);
    if (held || !m_peers || held_foreign(id))
    {
        put(bucket_name, key);
        return;
    }
    auto alive = m_alive;
    m_loc_asked.try_emplace(id);
    m_peers->hold(owner_of(bucket_name, key), std::string(bucket_name), std::string(key), read,
        [this, alive, epoch, read, put, b = std::string(bucket_name), k = std::string(key)](bool current)
        {
            if (!*alive)
                return;
            loc_wait w;
            if (const auto it = m_loc_asked.find(hot_id(b, k)); it != m_loc_asked.end())
            {
                w = std::move(it->second);
                m_loc_asked.erase(it);
            }
            if (!current)
                return;
            if (loc_fresh(b, k, epoch))
                put(b, k);
            if (w.copy && same_version(w.read, read) && hot_foreign_fresh(b, k, w.epoch))
                hot_insert(hot_id(b, k), w.read, w.body, nullptr);
        });
}

int object_store::kept_open(std::string_view bucket_name, std::string_view key, const object_meta& current,
                           uint64_t& data_off)
{
    if (m_kept.empty())
        return -1;
    const auto it = m_kept.find(hot_id(bucket_name, key));
    if (it == m_kept.end())
        return -1;
    const kept_file& k = it->second;
    const bucket* b = find_bucket(bucket_name);
    // The index names the version, as for a held copy: every change to a key's record drops it through hot_drop first.
    if (!b || b->closing || !same_version(k.meta, current))
    {
        ::close(k.fd);
        m_kept.erase(it);
        return -1;
    }
    const int fd = ::fcntl(k.fd, F_DUPFD_CLOEXEC, 0);
    if (fd >= 0)
        data_off = k.data_off;
    return fd;
}

void object_store::keep_open(std::string_view bucket_name, std::string_view key, const object_meta& read, int fd,
                             uint64_t data_off)
{
    if (read.size <= hot_max_object || is_delete_marker(read) || is_encrypted(read) || is_compressed(read) ||
        is_tiered(read))
        return;
    // A read that raced a commit brought in the old version, which must not outlive it.
    const object_meta* cur = find(bucket_name, key);
    if (!cur || !same_version(*cur, read))
        return;
    const int own = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (own < 0)
        return;
    if (m_kept.size() >= kept_max)
        kept_clear();
    auto [it, fresh] = m_kept.try_emplace(std::string(hot_id(bucket_name, key)));
    if (!fresh)
        ::close(it->second.fd);
    it->second = kept_file{own, data_off, read};
}

void object_store::kept_drop(std::string_view bucket_name, std::string_view key)
{
    if (m_kept.empty())
        return;
    const auto it = m_kept.find(hot_id(bucket_name, key));
    if (it == m_kept.end())
        return;
    ::close(it->second.fd);
    m_kept.erase(it);
}

void object_store::kept_drop_bucket(std::string_view bucket_name)
{
    for (auto it = m_kept.begin(); it != m_kept.end();)
    {
        if (std::string_view(it->first).substr(0, it->first.find('\0')) == bucket_name)
        {
            ::close(it->second.fd);
            it = m_kept.erase(it);
        }
        else
            ++it;
    }
}

void object_store::kept_clear()
{
    for (auto& [id, k] : m_kept)
        ::close(k.fd);
    m_kept.clear();
}

void object_store::hot_invalidate(std::string_view bucket_name, std::string_view key)
{
    hot_note_drop(drop_hash(hot_id(bucket_name, key)));
    hot_drop(bucket_name, key);
}

void object_store::hot_forget_owner(uint32_t shard)
{
    hot_note_drop(0);
    std::erase_if(m_foreign_at, [&](const auto& e)
    {
        const size_t z = e.first.find('\0');
        return owner_of(std::string_view(e.first).substr(0, z), std::string_view(e.first).substr(z + 1)) == shard;
    });
    m_hot.erase_if([&](const std::string& id, const hot_entry& e) {
        const size_t z = id.find('\0');
        if (owner_of(std::string_view(id).substr(0, z), std::string_view(id).substr(z + 1)) != shard)
            return false;
        m_hot_bytes -= held_bytes(id, e);
        return true;
    });
}

void object_store::hot_drop(std::string_view bucket_name, std::string_view key)
{
    kept_drop(bucket_name, key);
    if (!m_foreign_at.empty())
        if (const auto it = m_foreign_at.find(hot_id(bucket_name, key)); it != m_foreign_at.end())
            m_foreign_at.erase(it);
    if (m_hot.empty())
        return;
    const auto h = m_hot.locate(hot_id(bucket_name, key));
    if (!h)
        return;
    m_hot_bytes -= held_bytes(m_hot.key(h), m_hot.value(h));
    m_hot.erase(h);
}

void object_store::hot_drop_bucket(std::string_view bucket_name)
{
    kept_drop_bucket(bucket_name);
    std::erase_if(m_foreign_at, [&](const auto& e)
    {
        return std::string_view(e.first).substr(0, e.first.find('\0')) == bucket_name;
    });
    hot_note_drop(0);
    m_hot.erase_if([&](const std::string& id, const hot_entry& e) {
        if (std::string_view(id).substr(0, id.find('\0')) != bucket_name)
            return false;
        m_hot_bytes -= held_bytes(id, e);
        return true;
    });
}

uint32_t object_store::owner_of(std::string_view bucket_name, std::string_view key) const
{
    if (m_opts.nshards == 1)
        return 0;
    return object_owner(bucket_name, key, m_opts.nshards);
}

st object_store::quota_room(const bucket& b, uint64_t add, uint64_t held, bool grows) const
{
    // Each shard holds its share of a quota, as it does of --max-bytes.
    const auto share = [this](uint64_t q) { return m_opts.nshards <= 1 ? q : (q + m_opts.nshards - 1) / m_opts.nshards; };
    if (const auto& q = b.quota)
    {
        if (q->max_bytes && b.bytes - std::min(b.bytes, held) + add > share(q->max_bytes))
            return st::quota_exceeded;
        if (q->max_objects && grows && b.objects.size() + b.nversions + 1 > share(q->max_objects))
            return st::quota_exceeded;
    }
    if (m_owner_quota)
        if (const uint64_t uq = m_owner_quota(b.owner); uq)
        {
            uint64_t owned = 0;
            for (const auto& [n, bp] : m_buckets)
                if (bp->owner == b.owner)
                    owned += bp->bytes;
            if (owned - std::min(owned, held) + add > share(uq))
                return st::quota_exceeded;
        }
    return st::ok;
}

object_store::space_report object_store::space_of(std::string_view bucket_name) const
{
    space_report r;
    r.store_bytes = m_totals.bytes + m_reserved;
    r.store_limit = m_opts.max_bytes;
    const auto it = m_buckets.find(bucket_name);
    if (it == m_buckets.end())
        return r;
    const bucket& b = *it->second;
    r.bucket_bytes = b.bytes;
    if (b.quota)
        r.bucket_limit = b.quota->max_bytes;
    if (m_owner_quota)
        if (const uint64_t uq = m_owner_quota(b.owner); uq)
        {
            r.owner_limit = uq;
            for (const auto& [n, bp] : m_buckets)
                if (bp->owner == b.owner)
                    r.owner_bytes += bp->bytes;
        }
    return r;
}

uint64_t object_store::quota() const
{
    if (m_opts.nshards <= 1)
        return m_opts.max_bytes;
    return (m_opts.max_bytes + m_opts.nshards - 1) / m_opts.nshards;
}

object_store::~object_store()
{
    if (*m_alive)
        close(false);
}

uint64_t object_store::now_ms() const
{
    return static_cast<uint64_t>(wall::now_ms());
}

std::string object_store::tmp_name() const
{
    const std::array<uint64_t, 2> r{random_u64(), random_u64()};
    std::string n;
    n.reserve(10 + 1 + 2 * sizeof r);
    n += std::to_string(m_opts.shard);
    n += '.';
    socketley::hex_encode_to(n, r.data(), sizeof r);
    return n;
}

// ─── The pool of files for small puts ───────────────────────────────────────

namespace
{

// Files made at a time, the count below which more are made, and a bound on
// the descriptors every bucket's pool holds together.
constexpr uint32_t pool_batch  = 16;
constexpr uint32_t pool_low    = 8;
constexpr uint32_t pool_fd_cap = 256;

}   // namespace

bool object_store::take_pooled(bucket& b, std::string& name, int& fd)
{
    if (b.pool.empty())
    {
        pool_refill(b);
        return false;
    }
    name = std::move(b.pool.back().first);
    fd   = b.pool.back().second;
    b.pool.pop_back();
    --m_pool_fds;
    pool_refill(b);
    return true;
}

void object_store::pool_refill(bucket& b)
{
    if (b.closing || b.pool_making > 0 || b.pool.size() >= pool_low ||
        m_pool_fds + pool_batch > pool_fd_cap)
        return;
    if (b.pool_fd < 0)
    {
        pool_open_dir(b);
        return;
    }
    b.pool_making = pool_batch;
    auto alive = m_alive;
    const std::string bname = b.name;
    const uint64_t    gen   = b.gen;
    auto made = std::make_shared<std::vector<std::pair<std::string, int>>>();
    // The bucket these files were made for, and not one made again under its name since.
    auto same = [this, bname, gen]() -> bucket*
    {
        bucket* bp = find_bucket(bname);
        return bp && bp->gen == gen ? bp : nullptr;
    };
    auto discard = [this, same](std::vector<std::pair<std::string, int>>& files)
    {
        bucket* bp = same();
        for (auto& [n, fd] : files)
        {
            m_loop->close_fd(fd);
            if (bp)
                if (!m_io->unlinkat(bp->pool_fd, n, 0, [](int64_t) {})) {}
        }
        files.clear();
    };
    // A file joins the pool only once a sync of pool/ that began after it was made has ended.
    auto one_done = [this, alive, made, same, discard]()
    {
        bucket* bp = same();
        if (!bp)
        {
            discard(*made);
            return;
        }
        if (--bp->pool_making > 0)
            return;
        sync_pool(*bp, [this, alive, made, same, discard](bool ok)
        {
            if (!*alive)
                return;
            bucket* bq = same();
            if (!bq || !ok || bq->closing)
            {
                discard(*made);
                return;
            }
            for (auto& f : *made)
                bq->pool.push_back(std::move(f));
            m_pool_fds += static_cast<uint32_t>(made->size());
            made->clear();
        });
    };
    for (uint32_t i = 0; i < pool_batch; ++i)
    {
        std::string name = tmp_name();
        const bool q = m_io->openat(b.pool_fd, name, O_WRONLY | O_CREAT | O_EXCL, 0600,
            [this, alive, name, made, one_done](int64_t fd)
            {
                if (!*alive)
                    return;
                if (fd >= 0)
                    made->emplace_back(name, static_cast<int>(fd));
                one_done();
            });
        if (!q)
            one_done();
    }
}

void object_store::pool_open_dir(bucket& b)
{
    // pool/ is itself a name in the bucket directory, durable before a file in it can be.
    b.pool_making = 1;
    auto alive = m_alive;
    const std::string bname = b.name;
    const uint64_t    gen   = b.gen;
    auto same = [this, bname, gen]() -> bucket*
    {
        bucket* bp = find_bucket(bname);
        return bp && bp->gen == gen ? bp : nullptr;
    };
    auto give_up = [same]()
    {
        if (bucket* bp = same())
            bp->pool_making = 0;
    };
    const bool q = m_io->mkdirat(b.dir_fd, "pool", 0700, [this, alive, same, give_up](int64_t r)
    {
        if (!*alive)
            return;
        bucket* bp = same();
        if (!bp || (r < 0 && r != -EEXIST))
        {
            give_up();
            return;
        }
        const bool q2 = m_io->openat(bp->dir_fd, "pool", O_RDONLY | O_DIRECTORY, 0,
            [this, alive, same, give_up](int64_t fd)
            {
                if (!*alive)
                    return;
                bucket* bq = same();
                if (!bq || fd < 0)
                {
                    if (fd >= 0)
                        m_loop->close_fd(static_cast<int>(fd));
                    give_up();
                    return;
                }
                const bool q3 = m_io->fsync(bq->dir_fd, false, [this, alive, same, give_up, fd](int64_t r3)
                {
                    if (!*alive)
                        return;
                    ++m_totals.fsyncs;
                    bucket* bs = same();
                    if (!bs || r3 < 0)
                    {
                        m_loop->close_fd(static_cast<int>(fd));
                        give_up();
                        return;
                    }
                    bs->pool_fd      = static_cast<int>(fd);
                    bs->pool_making  = 0;
                    pool_refill(*bs);
                });
                if (!q3)
                {
                    m_loop->close_fd(static_cast<int>(fd));
                    give_up();
                }
            });
        if (!q2)
            give_up();
    });
    if (!q)
        give_up();
}

void object_store::pool_close(bucket& b)
{
    for (auto& [n, fd] : b.pool)
        m_loop->close_fd(fd);
    m_pool_fds -= std::min<uint32_t>(m_pool_fds, static_cast<uint32_t>(b.pool.size()));
    b.pool.clear();
    if (b.pool_fd >= 0)
        m_loop->close_fd(b.pool_fd);
    b.pool_fd = -1;
}

void object_store::sync_pool(bucket& b, std::function<void(bool)> cb)
{
    b.pool_sync_next.push_back(std::move(cb));
    if (!b.pool_syncing)
        sync_pool_round(b.name);
}

void object_store::sync_pool_round(const std::string& bucket_name)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->pool_sync_next.empty())
        return;
    b->pool_syncing = true;
    auto round = std::make_shared<std::vector<std::function<void(bool)>>>(std::move(b->pool_sync_next));
    b->pool_sync_next.clear();
    auto alive = m_alive;
    auto end = [this, alive, bucket_name, round](int64_t r)
    {
        if (!*alive)
            return;
        if (bucket* bp = find_bucket(bucket_name))
            bp->pool_syncing = false;
        for (auto& c : *round)
            c(r >= 0);
        sync_pool_round(bucket_name);
    };
    if (!m_io->sync(b->pool_fd, false, [this, alive, end](int64_t r)
        {
            if (*alive)
                ++m_totals.fsyncs;
            end(r);
        }))
        end(-EIO);
}

void object_store::drop_tmp(bucket& b, const std::string& tmp, bool pooled, std::function<void()> then)
{
    // A record's body (commit_request::image) has no file to drop.
    if (tmp.empty())
    {
        then();
        return;
    }
    if (!pooled)
    {
        if (!m_io->unlinkat(b.tmp_fd, tmp, 0, [](int64_t) {})) {}
        then();
        return;
    }
    // A whole pooled file left under its name would be rolled forward by the next start.
    auto alive = m_alive;
    const std::string bname = b.name;
    const bool q = m_io->unlinkat(b.pool_fd, tmp, 0, [this, alive, bname, then](int64_t)
    {
        if (!*alive)
            return;
        bucket* bp = find_bucket(bname);
        if (!bp)
        {
            then();
            return;
        }
        sync_pool(*bp, [this, then](bool ok)
        {
            if (!ok)
                m_sync_lost = true;
            then();
        });
    });
    if (!q)
    {
        m_sync_lost = true;
        then();
    }
}

object_store::bucket* object_store::find_bucket(std::string_view name)
{
    auto it = m_buckets.find(name);
    return it == m_buckets.end() ? nullptr : it->second.get();
}

const object_store::bucket* object_store::find_bucket(std::string_view name) const
{
    auto it = m_buckets.find(name);
    return it == m_buckets.end() ? nullptr : it->second.get();
}

bool object_store::has_bucket(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b && !b->closing;
}

std::vector<bucket_info> object_store::buckets() const
{
    std::vector<bucket_info> out;
    out.reserve(m_buckets.size());
    for (const auto& [name, b] : m_buckets)
        if (!b->closing)
            out.push_back({name, b->created_ms, b->owner});
    return out;
}

store_totals object_store::totals() const
{
    store_totals t = m_totals;
    t.buckets    = m_buckets.size();
    t.pool_ready = m_pool_fds;
    return t;
}

bool object_store::working() const
{
    if (m_inflight > 0 || !m_creating.empty())
        return true;
    for (const auto& [name, b] : m_buckets)
        if (b->j.frozen || b->active_puts > 0)
            return true;
    return false;
}

bool object_store::busy() const
{
    if (working())
        return true;
    for (const auto& [name, b] : m_buckets)
        if (b->j.writing || (b->seg && !b->seg->settled()) || b->seg_dirs_pending)
            return true;
    return false;
}

const object_meta* object_store::find(std::string_view bucket_name, std::string_view key) const
{
    const bucket* b = find_bucket(bucket_name);
    if (!b)
        return nullptr;
    auto it = b->objects.find(key);
    return it == b->objects.end() ? nullptr : &it->second;
}

void object_store::begin_upload(std::string_view bucket_name, const std::string& key, const object_meta& m)
{
    if (bucket* b = find_bucket(bucket_name))
        b->uploads.insert_or_assign(key, m);
}

void object_store::update_upload(std::string_view bucket_name, std::string_view key, uint64_t size, int64_t mtime_ms)
{
    bucket* b = find_bucket(bucket_name);
    if (!b)
        return;
    if (const auto it = b->uploads.find(key); it != b->uploads.end())
    {
        it->second.size = size;
        it->second.mtime_ms = mtime_ms;
    }
}

void object_store::end_upload(std::string_view bucket_name, std::string_view key)
{
    if (bucket* b = find_bucket(bucket_name))
        if (const auto it = b->uploads.find(key); it != b->uploads.end())
            b->uploads.erase(it);
}

const object_meta* object_store::find_upload(std::string_view bucket_name, std::string_view key) const
{
    const bucket* b = find_bucket(bucket_name);
    if (!b)
        return nullptr;
    const auto it = b->uploads.find(key);
    return it == b->uploads.end() ? nullptr : &it->second;
}

void object_store::stat_object(std::string_view bucket_name, std::string_view key,
                               std::function<void(st, const object_meta&)> cb)
{
    if (!m_durable.empty() &&
        durable_hold(bucket_name, key, [this, b = std::string(bucket_name), k = std::string(key), cb]() mutable
        {
            stat_object_now(b, k, std::move(cb));
        }))
        return;
    stat_object_now(bucket_name, key, std::move(cb));
}

bool object_store::stat_known(std::string_view bucket_name, std::string_view key, st& r, const object_meta*& m) const
{
    if (!m_durable.empty())
        return false;
    const bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
    {
        r = st::no_such_bucket;
        m = nullptr;
        return true;
    }
    if (!owns(bucket_name, key))
        return false;
    m = find(bucket_name, key);
    if (!m)
        m = latest_marker(bucket_name, key);
    r = m && !is_delete_marker(*m) ? st::ok : st::no_such_key;
    return true;
}

std::optional<bool> object_store::file_known(std::string_view bucket_name, std::string_view key) const
{
    st r;
    const object_meta* m;
    if (!stat_known(bucket_name, key, r, m) || r == st::no_such_bucket)
        return std::nullopt;
    return r == st::ok;
}

void object_store::stat_object_own(std::string_view bucket_name, std::string_view key,
                                   std::function<void(st, const object_meta&)> cb)
{
    stat_object_now(bucket_name, key, std::move(cb));
}

void object_store::stat_object_now(std::string_view bucket_name, std::string_view key,
                                   std::function<void(st, const object_meta&)> cb)
{
    const bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
    {
        cb(st::no_such_bucket, object_meta{});
        return;
    }
    if (owns(bucket_name, key))
    {
        const object_meta* m = find(bucket_name, key);
        if (!m)
            m = latest_marker(bucket_name, key);
        cb(m && !is_delete_marker(*m) ? st::ok : st::no_such_key, m ? *m : object_meta{});
        return;
    }
    stat_foreign(bucket_name, key, std::move(cb));
}

void object_store::stat_foreign(std::string_view bucket_name, std::string_view key,
                                std::function<void(st, const object_meta&)> cb)
{
    hot_hit hot;
    if (hot_find(bucket_name, key, hot))
    {
        cb(st::ok, *hot.meta);
        return;
    }
    // Another shard's key: its file is the truth and any shard may read it.
    const uint64_t epoch = m_drop_epoch;
    open_object(bucket_name, key, 0,
                [this, cb, epoch, b = std::string(bucket_name), k = std::string(key)](open_result o)
    {
        if (o.fd >= 0)
            m_loop->close_fd(o.fd);
        if (o.status == st::ok)
            hot_put_foreign(b, k, epoch, o.meta, {});
        // A delete marker's metadata goes with its no_such_key, for the headers that say what it is.
        cb(o.status, o.meta);
    });
}

namespace
{

// A page built from a walk, which is what a sibling shard is answered with.
class page_builder final : public list_visitor
{
public:
    explicit page_builder(list_page& out) : m_out(out) {}

    void object(const std::string& key, const object_meta& meta) override
    {
        m_out.objects.push_back({key, meta});
    }
    void prefix(std::string common) override { m_out.prefixes.push_back(std::move(common)); }
    void truncated(const std::string& resume_at) override
    {
        m_out.truncated = true;
        m_out.resume_at = resume_at;
    }

private:
    list_page& m_out;
};

}   // namespace

st object_store::list(std::string_view bucket_name, const list_query& q, list_page& out) const
{
    out = list_page{};
    // Room for a folder's worth up front, not grown from one entry; a larger listing grows from there.
    out.objects.reserve(std::min<size_t>(q.max_keys, 128));
    page_builder builder(out);
    return list_walk(bucket_name, q, builder);
}

st object_store::list_walk(std::string_view bucket_name, const list_query& q, list_visitor& v) const
{
    const bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
        return st::no_such_bucket;

    if (q.max_keys == 0)
        return st::ok;

    // The inclusive lower bound the walk starts at, from whichever of a resume
    // point, a start-after key and the prefix reaches furthest.
    std::string lower = q.prefix;
    if (q.has_resume)
    {
        if (q.resume_at > lower)
            lower = q.resume_at;
    }
    else if (!q.start_after.empty())
    {
        const std::string after = q.start_after + '\0';
        if (after > lower)
            lower = after;
    }

    // The index, and with with_uploads the files being uploaded here, walked as one in key order; a key in both is
    // the index's (an upload is only of a key with no object).
    using key_map = std::map<std::string, object_meta, std::less<>>;
    const key_map* ups = q.with_uploads && !b->uploads.empty() ? &b->uploads : nullptr;
    auto it = b->objects.lower_bound(lower);
    key_map::const_iterator ut = ups ? ups->lower_bound(lower) : key_map::const_iterator{};
    // The entry the walk is at, of whichever of the two is first; null at the end of both.
    const auto current = [&]() -> const key_map::value_type*
    {
        if (ups)
        {
            while (ut != ups->end() && it != b->objects.end() && ut->first == it->first)
                ++ut;
            if (ut != ups->end() && (it == b->objects.end() || ut->first < it->first))
                return &*ut;
        }
        return it != b->objects.end() ? &*it : nullptr;
    };
    const auto seek = [&](const std::string& next)
    {
        it = next.empty() ? b->objects.end() : b->objects.lower_bound(next);
        if (ups)
            ut = next.empty() ? ups->end() : ups->lower_bound(next);
    };
    size_t count = 0;
    for (const key_map::value_type* c = current(); c && c->first.starts_with(q.prefix); c = current())
    {
        if (count >= q.max_keys)
        {
            v.truncated(c->first);
            break;
        }
        const std::string& key = c->first;
        if (!q.delimiter.empty())
        {
            const size_t pos = key.find(q.delimiter, q.prefix.size());
            if (pos != std::string::npos)
            {
                std::string cp = key.substr(0, pos + q.delimiter.size());
                // Every key under the prefix is one entry, so the walk jumps
                // past all of them instead of stepping over each.
                const std::string next = prefix_successor(cp);
                // A marker that is itself a rolled-up prefix means the caller
                // has that prefix already, and not the keys behind it; a marker
                // that is a key below it was a key, and the prefix is news.
                const bool seen = !q.has_resume && !q.start_after.empty() && cp == q.start_after;
                if (!seen)
                {
                    v.prefix(std::move(cp));
                    ++count;
                }
                seek(next);
                continue;
            }
        }
        v.object(key, c->second);
        ++count;
        if (it != b->objects.end() && c == &*it)
            ++it;
        else
            ++ut;
    }
    return st::ok;
}

// ─── Journal ────────────────────────────────────────────────────────────────

void object_store::journal_append(bucket& b, std::string_view record, std::function<void(bool)> cb)
{
    b.j.pending.append(record);
    ++b.j.pending_records;
    b.j.pending_cbs.push_back(std::move(cb));
    journal_kick(b);
}

void object_store::journal_kick(bucket& b)
{
    if (b.j.writing || b.j.frozen)
        return;

    // Records written and not synced are made durable past a bound, before a
    // compaction and for whoever waits on the journal, and not whenever the
    // queue drains: that sync would sit in front of the next put's own.
    if (b.j.dirty && (b.j.dirty_bytes >= journal_sync_bytes ||
                      (b.j.pending.empty() && (!b.j.idle_cbs.empty() || compact_due(b)))))
    {
        b.j.writing = true;
        const std::string name = b.name;
        auto alive = m_alive;
        auto done = [this, alive, name](int64_t r)
        {
            if (!*alive)
                return;
            bucket* bp = find_bucket(name);
            if (!bp)
                return;
            ++m_totals.fsyncs;
            if (r < 0)
                m_journal_lost = true;
            bp->j.dirty       = false;
            bp->j.dirty_bytes = 0;
            bp->j.writing     = false;
            journal_kick(*bp);
        };
        if (!m_io->sync(b.j.fd, true, done))
            done(-EIO);
        return;
    }
    if (b.j.pending.empty())
    {
        maybe_compact(b);
        if (!b.j.idle_cbs.empty() && !b.j.frozen && !b.j.writing)
        {
            auto cbs = std::move(b.j.idle_cbs);
            b.j.idle_cbs.clear();
            for (auto& c : cbs)
                c();
        }
        return;
    }

    b.j.inflight.swap(b.j.pending);
    b.j.pending.clear();
    b.j.inflight_records = b.j.pending_records;
    b.j.pending_records  = 0;
    b.j.inflight_cbs.swap(b.j.pending_cbs);
    b.j.pending_cbs.clear();
    b.j.writing = true;

    const std::string name = b.name;
    auto alive = m_alive;
    // Failing the writers in one place, because a refused submission and a
    // failed completion end the same way.
    auto finish = [this, alive, name](bool ok)
    {
        if (!*alive)
            return;
        bucket* bp = find_bucket(name);
        if (!bp)
            return;
        auto cbs = std::move(bp->j.inflight_cbs);
        bp->j.inflight_cbs.clear();
        if (ok)
        {
            bp->j.off += bp->j.inflight.size();
            bp->j.records += bp->j.inflight_records;
            bp->j.dirty = true;
            bp->j.dirty_bytes += bp->j.inflight.size();
            m_totals.journal_records += bp->j.inflight_records;
        }
        else
            m_journal_lost = true;
        bp->j.inflight.clear();
        bp->j.inflight_records = 0;
        bp->j.writing = false;
        for (auto& c : cbs)
            if (c)
                c(ok);
        if (bucket* again = find_bucket(name))
            journal_kick(*again);
    };

    const bool queued = m_io->pwrite(
        b.j.fd, b.j.inflight.data(), static_cast<uint32_t>(b.j.inflight.size()), b.j.off,
        [this, alive, name, finish](int64_t r)
        {
            if (!*alive)
                return;
            if (!find_bucket(name))
                return;
            if (r < 0)
                LOG_WARN(("storage: appending to the journal of " + name + " failed").c_str());
            finish(r >= 0);
        });
    if (!queued)
        finish(false);
}

bool object_store::compact_due(const bucket& b) const
{
    return b.j.records >= m_opts.compact_floor && b.j.records >= 2 * (b.objects.size() + b.nversions + 1) &&
           b.j.records >= b.j.compact_after;
}

void object_store::maybe_compact(bucket& b)
{
    if (b.closing || b.j.frozen || b.j.writing || b.j.dirty || !compact_due(b))
        return;

    b.j.frozen = true;
    ++m_inflight;
    const std::string name = b.name;
    auto alive = m_alive;
    const std::string file = "index." + std::to_string(m_opts.shard) + ".new";
    const bool queued = m_io->openat(
        b.dir_fd, file, O_WRONLY | O_CREAT | O_TRUNC, 0600,
        [this, alive, name](int64_t fd)
        {
            if (!*alive)
                return;
            bucket* bp = find_bucket(name);
            if (!bp)
                return;
            if (fd < 0)
            {
                compact_finish(name, false);
                return;
            }
            bp->dump_fd  = static_cast<int>(fd);
            bp->dump_off      = 0;
            bp->dump_key.clear();
            bp->dump_versions = false;
            bp->dump_done     = false;
            compact_step(alive, name);
        });
    if (!queued)
        compact_finish(name, false);
}

void object_store::compact_step(std::shared_ptr<bool> alive, const std::string& name)
{
    bucket* b = find_bucket(name);
    if (!b)
        return;

    auto buf = std::make_shared<std::string>();
    if (b->dump_off == 0)
        *buf = encode_journal_header(m_opts.shard, m_opts.nshards);
    // The cursor is a key and not an iterator, since a delete between two pieces may erase the entry it is at.
    bool wrote_records = false;
    if (!b->dump_versions)
    {
        auto it = b->objects.lower_bound(b->dump_key);
        for (; it != b->objects.end() && buf->size() < compact_chunk; ++it, wrote_records = true)
            encode_latest(*buf, *b, it->first, it->second);
        b->dump_versions = it == b->objects.end();
        b->dump_key      = b->dump_versions ? std::string{} : it->first;
    }
    if (b->dump_versions && !b->dump_done && buf->size() < compact_chunk)
    {
        auto it = b->versions.lower_bound(b->dump_key);
        for (; it != b->versions.end() && buf->size() < compact_chunk; ++it, wrote_records = true)
            for (const object_meta& m : it->second)
                encode_version_record(*buf, it->first, m);
        b->dump_done = it == b->versions.end();
        if (!b->dump_done)
            b->dump_key = it->first;
    }

    if (buf->empty() || (!wrote_records && b->dump_off != 0))
    {
        // Every record is written: synced, swapped in, and the directory synced.
        const std::string live = "index." + std::to_string(m_opts.shard);
        const bool queued = m_io->fsync(b->dump_fd, true,
            [this, alive, name, live](int64_t r)
            {
                if (!*alive)
                    return;
                bucket* bp = find_bucket(name);
                if (!bp)
                    return;
                if (r < 0)
                {
                    compact_finish(name, false);
                    return;
                }
                ++m_totals.fsyncs;
                const bool q = m_io->renameat(bp->dir_fd, live + ".new", bp->dir_fd, live,
                    [this, alive, name](int64_t r2)
                    {
                        if (!*alive)
                            return;
                        bucket* bq = find_bucket(name);
                        if (!bq)
                            return;
                        if (r2 < 0)
                        {
                            compact_finish(name, false);
                            return;
                        }
                        const bool q2 = m_io->fsync(bq->dir_fd, false,
                            [this, alive, name](int64_t r3)
                            {
                                if (!*alive)
                                    return;
                                ++m_totals.fsyncs;
                                compact_finish(name, r3 >= 0);
                            });
                        if (!q2)
                            compact_finish(name, false);
                    });
                if (!q)
                    compact_finish(name, false);
            });
        if (!queued)
            compact_finish(name, false);
        return;
    }

    const bool queued = m_io->pwrite(b->dump_fd, buf->data(), static_cast<uint32_t>(buf->size()),
                                     b->dump_off,
        [this, alive, name, buf](int64_t r)
        {
            if (!*alive)
                return;
            bucket* bp = find_bucket(name);
            if (!bp)
                return;
            if (r < 0)
            {
                compact_finish(name, false);
                return;
            }
            bp->dump_off += buf->size();
            compact_step(alive, name);
        });
    if (!queued)
        compact_finish(name, false);
}

void object_store::compact_finish(const std::string& name, bool ok)
{
    bucket* b = find_bucket(name);
    if (!b)
        return;

    if (ok)
    {
        // Appends resume on the new file, which holds every live object and
        // whatever the old one's tail said that is still true.
        if (b->j.fd >= 0)
            m_loop->close_fd(b->j.fd);
        m_totals.journal_records = m_totals.journal_records - b->j.records + b->objects.size() + b->nversions;
        b->j.fd      = b->dump_fd;
        b->j.off     = b->dump_off;
        b->j.records = b->objects.size() + b->nversions;
        b->dump_fd   = -1;
        ++m_totals.compactions;
    }
    else
    {
        LOG_WARN(("storage: compacting the journal of " + name + " failed; it is tried again later").c_str());
        if (b->dump_fd >= 0)
        {
            m_loop->close_fd(b->dump_fd);
            b->dump_fd = -1;
        }
        if (!m_io->unlinkat(b->dir_fd, "index." + std::to_string(m_opts.shard) + ".new", 0,
                            [](int64_t) {})) {}
        b->j.compact_after = b->j.records + m_opts.compact_floor;
    }
    b->j.frozen = false;
    --m_inflight;
    journal_kick(*b);
}

// ─── Lanes: one commit at a time per key ────────────────────────────────────

void object_store::lane_enter(bucket& b, const std::string& key, std::function<void()> run)
{
    auto it = b.lanes.find(key);
    if (it == b.lanes.end())
    {
        b.lanes.emplace(key, std::vector<std::function<void()>>{});
        run();
        return;
    }
    it->second.push_back(std::move(run));
}

void object_store::lane_leave(const std::string& bucket_name, const std::string& key)
{
    bucket* b = find_bucket(bucket_name);
    if (!b)
        return;
    auto it = b->lanes.find(key);
    if (it == b->lanes.end())
        return;
    if (it->second.empty())
    {
        b->lanes.erase(it);
        return;
    }
    auto next = std::move(it->second.front());
    it->second.erase(it->second.begin());
    next();
}

void object_store::count_change(bucket& b, std::string_view key)
{
    ++b.folder_changes[std::string()];
    for (size_t at = key.find('/'); at != std::string_view::npos; at = key.find('/', at + 1))
        if (at + 1 < key.size())
            ++b.folder_changes[std::string(key.substr(0, at + 1))];
}

void object_store::name_change(bucket& b, std::string_view key)
{
    std::string_view k = key;
    if (!k.empty() && k.back() == '/')
        k.remove_suffix(1);
    const size_t slash = k.rfind('/');
    const std::string folder(slash == std::string_view::npos ? std::string_view{} : k.substr(0, slash + 1));
    const int64_t now = static_cast<int64_t>(now_ms());
    b.folder_named_ms[folder] = now;
    // A share's root has no marker; a folder's own marker made or removed is no name change of itself.
    if (!folder.empty())
    {
        const bool first = m_folder_times_due.empty();
        m_folder_times_due[b.name + '\0' + folder] = now;
        if (first && m_folder_due_listener)
            m_folder_due_listener();
    }
}

std::vector<std::tuple<std::string, std::string, int64_t>> object_store::take_folder_times_due()
{
    std::vector<std::tuple<std::string, std::string, int64_t>> out;
    for (const auto& [k, ms] : std::exchange(m_folder_times_due, {}))
    {
        const size_t nul = k.find('\0');
        out.emplace_back(k.substr(0, nul), k.substr(nul + 1), ms);
    }
    return out;
}

void object_store::restore_folder_time(std::string_view bucket_name, std::string_view folder, int64_t ms)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || folder.empty() || folder.back() != '/')
        return;
    int64_t& at = b->folder_named_ms[std::string(folder)];
    at = std::max(at, ms);
    const bool first = m_folder_times_due.empty();
    int64_t& due = m_folder_times_due[std::string(bucket_name) + '\0' + std::string(folder)];
    due = std::max(due, ms);
    if (first && m_folder_due_listener)
        m_folder_due_listener();
}

void object_store::sync_names(std::function<void(st)> cb)
{
    // A sync begun from now: the change waited for may be another shard's (a commit its owner made and answered), in
    // no count here, and one syncfs covers the file system every shard writes to.
    m_names.changed();
    m_names.when_synced([cb = std::move(cb)](bool ok) { cb(ok ? st::ok : st::io_error); });
}

void object_store::names_syncfs(std::function<void(bool)> done)
{
    // One syncfs covers the file system every shard writes to: the folders a removal or rename changed, the object
    // files a relaxed commit wrote, the journal.
    auto result = std::make_shared<int>(0);
    const int fd = m_root_fd;
    const auto run = [fd, result]() { *result = ::syncfs(fd) == 0 ? 0 : errno; };
    hash_pool* pool = m_blocking ? m_blocking() : nullptr;
    if (!pool)
        pool = m_hash;
    if (!pool || !pool->enabled())
    {
        run();
        ++m_totals.names_syncs;
        done(*result == 0);
        return;
    }
    // Counted as work under way, so a stop's drain lets it finish.
    ++m_inflight;
    pool->submit(0, run, [this, alive = m_alive, result, done = std::move(done)]()
    {
        if (!*alive)
            return;
        --m_inflight;
        ++m_totals.names_syncs;
        done(*result == 0);
    });
}

void object_store::write_folder_times(std::function<void()> then)
{
    auto due = std::exchange(m_folder_times_due, {});
    if (due.empty())
    {
        then();
        return;
    }
    auto left = std::make_shared<size_t>(due.size());
    auto done = std::make_shared<std::function<void()>>(std::move(then));
    for (const auto& [k, ms] : due)
    {
        const size_t nul = k.find('\0');
        fs::time_set t;
        const int64_t ft = fs::filetime_of_ms_sub(ms, 0);
        t.with(fs::time_written, ft).with(fs::time_changed, ft);
        header_change ch;
        ch.what  = header_change::kind::times;
        ch.value = times_change_value(t);
        change_header(std::string_view(k).substr(0, nul), std::string_view(k).substr(nul + 1), {}, std::move(ch),
                      [left, done](st r, std::string)
        {
            if (r != st::ok && r != st::no_such_key)
                LOG_WARN((std::string("storage: a folder's time is not written into its marker: ") + status_name(r)).c_str());
            if (--*left == 0)
                (*done)();
        });
    }
}

void object_store::note_change(const bucket& b, const std::string& key)
{
    const auto it = b.objects.find(key);
    m_changes.push_back({++m_change_seq, b.name, key, it == b.objects.end() || is_delete_marker(it->second)});
    if (m_changes.size() > m_opts.changes_kept)
    {
        m_changes_lost[m_changes.front().bucket] = m_changes.front().seq;
        m_changes.pop_front();
    }
}

uint64_t object_store::changes_lost(std::string_view bucket_name) const
{
    const auto it = m_changes_lost.find(std::string(bucket_name));
    return it == m_changes_lost.end() ? 0 : it->second;
}

bool object_store::changes_after(std::string_view bucket_name, std::string_view prefix, uint64_t after, size_t max,
                                 std::vector<change_event>& out, bool& more) const
{
    out.clear();
    more = false;
    if (after < changes_lost(bucket_name) || after > m_change_seq)
        return false;
    // The ring is in order: the first change past `after` is found by its number.
    const auto from = std::lower_bound(m_changes.begin(), m_changes.end(), after + 1,
                                       [](const change_event& e, uint64_t s) { return e.seq < s; });
    for (auto it = from; it != m_changes.end(); ++it)
        if (it->bucket == bucket_name && std::string_view(it->key).substr(0, prefix.size()) == prefix)
        {
            if (out.size() == max)
            {
                more = true;
                break;
            }
            out.push_back(*it);
        }
    return true;
}

uint64_t object_store::changes_mark(std::string_view bucket_name, std::string_view prefix) const
{
    for (auto it = m_changes.rbegin(); it != m_changes.rend(); ++it)
        if (it->bucket == bucket_name && std::string_view(it->key).substr(0, prefix.size()) == prefix)
            return it->seq;
    return changes_lost(bucket_name);
}

uint64_t object_store::folder_change_count(std::string_view bucket_name, std::string_view folder)
{
    bucket* b = find_bucket(bucket_name);
    if (!b)
        return 0;
    const auto it = b->folder_changes.find(std::string(folder));
    return it == b->folder_changes.end() ? 0 : it->second;
}

int64_t object_store::folder_named_ms(std::string_view bucket_name, std::string_view folder)
{
    bucket* b = find_bucket(bucket_name);
    if (!b)
        return 0;
    const auto it = b->folder_named_ms.find(std::string(folder));
    return it == b->folder_named_ms.end() ? 0 : it->second;
}

void object_store::apply_put(bucket& b, const std::string& key, const object_meta& meta)
{
    hot_drop(b.name, key);
    count_change(b, key);
    // The record of the version replaced is read by nobody now; a commit of a record names its own after this.
    seg_forget(b, key);
    auto it = b.objects.find(key);
    // A name made (or a delete marker's removed one back), removed by a delete marker, or replaced by another file
    // (a rename over it brings that file's id); a write of the file's bytes keeps its id and is no change of names.
    if (it == b.objects.end() || is_delete_marker(it->second) || is_delete_marker(meta) ||
        file_id_of(it->second, b.name, key) != file_id_of(meta, b.name, key))
        name_change(b, key);
    if (it != b.objects.end())
    {
        b.bytes -= it->second.size;
        m_totals.bytes -= it->second.size;
        // An object put over another may carry another id (an S3 PUT over a renamed file's): the old one goes.
        if (b.by_id_built)
            if (const auto bit = b.by_id.find(file_id_of(it->second, b.name, key));
                bit != b.by_id.end() && bit->second == key)
                b.by_id.erase(bit);
        it->second = meta;
    }
    else
    {
        b.objects.emplace(key, meta);
        ++m_totals.objects;
        if (b.folded_built)
            if (std::string f = fold_key(key); f != key)
                b.folded[f].push_back(key);
    }
    if (b.by_id_built)
        b.by_id[file_id_of(meta, b.name, key)] = key;
    b.bytes += meta.size;
    m_totals.bytes += meta.size;
    ++m_totals.puts;
    if (m_key_listener)
        m_key_listener(b.name, key);
    note_change(b, key);
}

void object_store::invalidate_siblings(const std::string& bucket_name, const std::string& key,
                                       std::function<void()> next)
{
    if (!m_peers || m_opts.nshards <= 1)
    {
        next();
        return;
    }
    m_peers->invalidate(bucket_name, key, std::move(next));
}

void object_store::apply_delete(bucket& b, const std::string& key)
{
    hot_drop(b.name, key);
    count_change(b, key);
    seg_forget(b, key);
    auto it = b.objects.find(key);
    if (it == b.objects.end())
    {
        note_change(b, key);
        return;
    }
    if (!is_delete_marker(it->second))
        name_change(b, key);
    b.bytes -= it->second.size;
    m_totals.bytes -= it->second.size;
    --m_totals.objects;
    // Told before the erase, since `key` may be the map's own.
    if (m_key_listener)
        m_key_listener(b.name, key);
    if (b.by_id_built)
        if (const auto bit = b.by_id.find(file_id_of(it->second, b.name, key)); bit != b.by_id.end() && bit->second == key)
            b.by_id.erase(bit);
    b.objects.erase(it);
    ++m_totals.deletes;
    if (b.folded_built)
        if (std::string f = fold_key(key); f != key)
            if (auto fit = b.folded.find(f); fit != b.folded.end())
            {
                std::erase(fit->second, key);
                if (fit->second.empty())
                    b.folded.erase(fit);
            }
    note_change(b, key);
}

std::string object_store::fold_key(std::string_view key)
{
    std::string n, f;
    if (!unicode::nfc(key, n) || !unicode::fold(n, f))
        return std::string(key);
    return f;
}

std::string object_store::key_of_id(std::string_view bucket_name, uint64_t fid, const uint32_t* gen)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || !fid)
        return {};
    if (!b->by_id_built)
    {
        b->by_id.reserve(b->objects.size());
        for (const auto& [k, m] : b->objects)
            b->by_id[file_id_of(m, b->name, k)] = k;
        b->by_id_built = true;
    }
    const auto it = b->by_id.find(fid);
    if (it == b->by_id.end())
        return {};
    if (gen)
        if (const auto o = b->objects.find(it->second); o == b->objects.end() || file_generation(o->second) != *gen)
            return {};
    return it->second;
}

std::vector<std::string> object_store::folded_keys(std::string_view bucket_name, std::string_view folded)
{
    bucket* b = find_bucket(bucket_name);
    if (!b)
        return {};
    if (!b->folded_built)
    {
        for (const auto& [k, m] : b->objects)
            if (std::string f = fold_key(k); f != k)
                b->folded[std::move(f)].push_back(k);
        b->folded_built = true;
    }
    const auto it = b->folded.find(std::string(folded));
    return it == b->folded.end() ? std::vector<std::string>{} : it->second;
}

const object_meta* object_store::latest_here(std::string_view name, std::string_view key) const
{
    const bucket* b = find_bucket(name);
    if (!b || b->closing)
        return nullptr;
    const auto it = b->objects.find(key);
    return it == b->objects.end() ? nullptr : &it->second;
}

bool object_store::walk_here(std::string_view name, const std::string& after, bool from_start, size_t n,
                             const std::function<void(const std::string&, const object_meta&)>& fn) const
{
    const bucket* b = find_bucket(name);
    if (!b || b->closing)
        return false;
    auto it = from_start ? b->objects.begin() : b->objects.upper_bound(after);
    for (; it != b->objects.end() && n > 0; ++it, --n)
        fn(it->first, it->second);
    return it != b->objects.end();
}

// ─── The directory an object goes into ──────────────────────────────────────

void object_store::ensure_dirs(const std::string& bucket_name, const std::string& rel,
                               std::function<void(int, st)> cb, bool repaired)
{
    bucket* b = find_bucket(bucket_name);
    if (!b)
    {
        cb(-1, st::no_such_bucket);
        return;
    }
    const std::string leaf = rel.substr(0, 2);
    auto alive = m_alive;
    // The 256 directories are made and synced with the bucket, so this opens
    // one; the repair is for a directory somebody removed.
    const bool q = m_io->openat(b->data_fd, leaf, O_RDONLY | O_DIRECTORY, 0,
        [this, alive, bucket_name, rel, leaf, cb, repaired](int64_t fd)
        {
            if (!*alive)
                return;
            bucket* bp = find_bucket(bucket_name);
            if (!bp)
            {
                if (fd >= 0)
                    m_loop->close_fd(static_cast<int>(fd));
                cb(-1, st::no_such_bucket);
                return;
            }
            if (fd >= 0)
            {
                cb(static_cast<int>(fd), st::ok);
                return;
            }
            if (fd != -ENOENT || repaired)
            {
                cb(-1, errno_status(fd));
                return;
            }
            const bool q2 = m_io->mkdirat(bp->data_fd, leaf, 0700,
                [this, alive, bucket_name, rel, cb](int64_t r)
                {
                    if (!*alive)
                        return;
                    bucket* bq = find_bucket(bucket_name);
                    if (!bq)
                    {
                        cb(-1, st::no_such_bucket);
                        return;
                    }
                    if (r < 0 && r != -EEXIST)
                    {
                        cb(-1, errno_status(r));
                        return;
                    }
                    const bool q3 = m_io->fsync(bq->data_fd, false,
                        [this, alive, bucket_name, rel, cb](int64_t r3)
                        {
                            if (!*alive)
                                return;
                            ++m_totals.fsyncs;
                            if (r3 < 0)
                            {
                                cb(-1, st::io_error);
                                return;
                            }
                            ensure_dirs(bucket_name, rel, cb, true);
                        });
                    if (!q3)
                        cb(-1, st::io_error);
                });
            if (!q2)
                cb(-1, st::io_error);
        });
    if (!q)
        cb(-1, st::io_error);
}

// ─── Commit ─────────────────────────────────────────────────────────────────

st check_delete_condition(const delete_condition& c, const object_meta& current)
{
    if (!c.if_match.empty() && !etag_list_matches(c.if_match, current.etag()))
        return st::precondition_failed;
    if (c.mtime_s >= 0 && current.mtime_ms / 1000 != c.mtime_s)
        return st::precondition_failed;
    if (c.size >= 0 && current.size != static_cast<uint64_t>(c.size))
        return st::precondition_failed;
    return st::ok;
}

st check_put_condition(const put_condition& c, const object_meta* current)
{
    if (!c.if_match.empty())
    {
        if (!current)
            return st::no_such_key;
        if (!etag_list_matches(c.if_match, current->etag()))
            return st::precondition_failed;
    }
    if (!c.if_none_match.empty() && current && etag_list_matches(c.if_none_match, current->etag()))
        return st::precondition_failed;
    return st::ok;
}

void object_store::commit(commit_request req, std::function<void(put_result)> cb)
{
    const uint32_t owner = owner_of(req.bucket, req.key);
    if (owner == m_opts.shard)
    {
        commit_local(std::move(req), std::move(cb));
        return;
    }

    // The body is on the shared disk already, so the owner is sent the name
    // and the metadata and nothing else.
    bucket* b = find_bucket(req.bucket);
    if (!m_peers || !b || b->closing)
    {
        if (b && !b->closing && !req.tmp_name.empty())
            if (!m_io->unlinkat(b->tmp_fd, req.tmp_name, 0, [](int64_t) {})) {}
        cb({b && !b->closing ? st::io_error : st::no_such_bucket, req.meta});
        return;
    }
    ++b->active_ops;
    ++m_inflight;

    auto alive = m_alive;
    const std::string bname = req.bucket;
    const std::string tmp   = req.tmp_name;
    const object_meta meta  = req.meta;
    m_peers->commit(owner, std::move(req), [this, alive, bname, tmp, meta, cb](put_result r)
    {
        if (!*alive)
            return;
        --m_inflight;
        if (bucket* bp = find_bucket(bname))
        {
            --bp->active_ops;
            // A body that did not become the object is nobody's, and a name
            // the owner already renamed is not there to remove.
            if (r.status != st::ok && !tmp.empty())
                if (!m_io->unlinkat(bp->tmp_fd, tmp, 0, [](int64_t) {})) {}
        }
        // The owner's answer carries only the version it gave, which goes on the metadata the body was written with.
        const object_meta given = std::move(r.meta);
        r.meta = meta;
        if (has_version(given))
            set_version_extra(r.meta, version_of(given));
        cb(std::move(r));
    });
}

void object_store::commit_local(commit_request req, std::function<void(put_result)> cb)
{
    bucket* b = find_bucket(req.bucket);
    // A refusal before the commit starts lets go of a body descriptor it was handed.
    const auto refuse = [this, &req, &cb](st s)
    {
        if (req.body_fd >= 0)
            m_loop->close_fd(req.body_fd);
        cb({s, req.meta});
    };
    if (!b || b->closing)
    {
        refuse(st::no_such_bucket);
        return;
    }
    if (!owns(req.bucket, req.key))
    {
        // A request the caller routed wrongly, which must not write a journal
        // that another shard's key would then be missing from.
        LOG_WARN(("storage: a commit for a key that shard " + std::to_string(owner_of(req.bucket, req.key)) +
                  " owns reached shard " + std::to_string(m_opts.shard)).c_str());
        if (!req.tmp_name.empty() && !m_io->unlinkat(b->tmp_fd, req.tmp_name, 0, [](int64_t) {})) {}
        refuse(st::io_error);
        return;
    }
    // The owner decides whether a write makes a version, so it writes nothing by a versioning it may hold an old copy of.
    if (!versioning_settled(*b))
    {
        if (!req.tmp_name.empty() && !m_io->unlinkat(b->tmp_fd, req.tmp_name, 0, [](int64_t) {})) {}
        refuse(st::unavailable);
        return;
    }
    ++b->active_ops;
    ++m_inflight;

    auto c   = std::make_shared<commit_state>();
    c->alive = m_alive;
    c->cb    = std::move(cb);
    c->req   = std::move(req);
    lane_enter(*b, c->req.key, [this, c]()
    {
        const commit_request& rq = c->req;
        bucket* bp = find_bucket(rq.bucket);
        if (!bp)
        {
            commit_done(c, st::no_such_bucket);
            return;
        }
        if (rq.cond.any())
        {
            const auto cur = bp->objects.find(rq.key);
            if (const st cs = check_put_condition(rq.cond, cur == bp->objects.end() ? nullptr : &cur->second);
                cs != st::ok)
            {
                // From the directory it was written to: a small body may be pooled, and a pooled file left whole
                // would be rolled forward by the next start -- the write it refused, made after all.
                commit_refuse(c, cs);
                return;
            }
        }
        // Another node's write is made when it is newer than what this node has of the key, and past the quotas,
        // which that node judged it by.
        cluster_stamp stamp;
        const bool cluster = !rq.moved && cluster_stamp_of(rq.meta, stamp);
        // A bucket that keeps no versions would put this write in the place of the one there; one a retention holds (a
        // share's `worm` sets one on a bucket without versioning, which S3's object lock never is) stays, as a held
        // null version does in vop_behind. Another node's write was judged there, and a drive's commit by its open:
        // the file layer refuses an open to change a held file, and an open made before the hold commits its writes in
        // turn (the empty file a CREATE made first, then its bytes, which the hold of the first would otherwise refuse).
        if (!cluster && !rq.who.drive && !versioned(*bp, rq.key))
            if (const auto cur = bp->objects.find(rq.key);
                cur != bp->objects.end() && lock_holds(cur->second, static_cast<int64_t>(now_ms()), false))
            {
                commit_refuse(c, st::locked);
                return;
            }
        if (cluster)
            if (const st cv = cluster_verdict(*bp, rq.key, rq.meta, stamp); cv != st::ok)
            {
                commit_refuse(c, cv);
                return;
            }
        // --max-bytes is judged here for every write but another node's, whichever path it came by: a landing shard
        // judged it from a sample of the owner's bytes, and a drive's file skipped begin_put (audit R12-H3).
        if (m_opts.max_bytes && !rq.moved && !cluster)
        {
            const auto old = bp->objects.find(rq.key);
            const uint64_t held = old == bp->objects.end() || versioned(*bp, rq.key) ? 0 : old->second.size;
            if (m_totals.bytes - held + rq.meta.size > quota())
            {
                commit_refuse(c, st::storage_full);
                return;
            }
        }
        // The bucket's quota and its owner's are judged here, where every write of the key is, one at a time.
        if (!cluster && !rq.moved)
        {
            const auto old = bp->objects.find(rq.key);
            const bool keeps_old = versioned(*bp, rq.key);
            const uint64_t held = old == bp->objects.end() || keeps_old ? 0 : old->second.size;
            if (const st q = quota_room(*bp, rq.meta.size, held, old == bp->objects.end() || keeps_old); q != st::ok)
            {
                commit_refuse(c, q);
                return;
            }
        }
        if (rq.in_place)
        {
            commit_apply(c);
            return;
        }
        // The version is decided before the event is staged, which names it.
        const bool restamp = decide_version(*bp, c->req);
        c->ticket = stage_change(*bp, commit_note(rq));
        if (killed_after_event(c->ticket, rq.key))
            return;
        if (rq.body_fd < 0)
        {
            commit_staged(c, restamp);
            return;
        }
        // The body's sync runs beside the event's, and the commit goes on once the body is durable; a relaxed
        // commit's is the next commit's to make.
        const int fd = rq.body_fd;
        if (rq.relaxed)
        {
            m_loop->close_fd(fd);
            c->req.body_fd = -1;
            commit_staged(c, restamp);
            return;
        }
        if (!m_io->sync(fd, true, [this, c, restamp, fd](int64_t r)
            {
                if (!*c->alive)
                    return;
                ++m_totals.fsyncs;
                m_loop->close_fd(fd);
                c->req.body_fd = -1;
                if (r < 0)
                {
                    commit_refuse(c, errno_status(r));
                    return;
                }
                commit_staged(c, restamp);
            }))
            commit_refuse(c, st::io_error);
    });
}

void object_store::sync_object(std::string_view bucket_name, std::string_view key, std::function<void(st)> cb)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
    {
        cb(st::no_such_bucket);
        return;
    }
    const std::string rel = object_rel_path(key);
    const std::string dir = rel.substr(0, rel.find('/'));
    const int data_fd = b->data_fd;
    auto fd = std::make_shared<int>(-1);
    auto ch = std::make_shared<disk_chain>(m_alive);
    ch->then([this, data_fd, rel, fd](file_io::done d)
    {
        return m_io->openat(data_fd, rel, O_RDONLY | O_CLOEXEC, 0, [fd, d](int64_t r)
        {
            if (r >= 0)
                *fd = static_cast<int>(r);
            d(r);
        });
    });
    ch->then([this, fd](file_io::done d) { return m_io->sync(*fd, true, std::move(d)); });
    ch->then([this, data_fd, dir, fd](file_io::done d)
    {
        m_loop->close_fd(*fd);
        *fd = -1;
        return m_io->openat(data_fd, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, [fd, d](int64_t r)
        {
            if (r >= 0)
                *fd = static_cast<int>(r);
            d(r);
        });
    });
    ch->then([this, fd](file_io::done d) { return m_io->sync(*fd, false, std::move(d)); });
    ch->run([this, fd, cb](int64_t r)
    {
        if (*fd >= 0)
            m_loop->close_fd(*fd);
        *fd = -1;
        // A key with no file now had its name taken by a commit that synced its own.
        cb(r >= 0 || r == -ENOENT ? st::ok : errno_status(r));
    });
}

bool object_store::decide_version(const bucket& b, commit_request& rq) const
{
    if (!versioned(b, rq.key) || stamp_holds(b, rq.key, rq.meta))
        return false;
    cluster_stamp cs;
    const bool exact = cluster_stamp_of(rq.meta, cs);
    if (exact && has_version(rq.meta) && version_of(rq.meta).id == cs.tag.id && version_seq_of(rq.meta) == cs.tag.seq)
        return false;
    set_version_extra(rq.meta, next_version(b, rq.key, false, replica_source_of(rq.meta), exact ? &cs.tag : nullptr));
    return true;
}

change_note object_store::commit_note(const commit_request& rq)
{
    change_note n;
    n.bucket = rq.bucket;
    n.key    = rq.key;
    n.who    = rq.who;
    n.event  = ev_put;
    switch (rq.cause)
    {
        case change_cause::post:     n.event = ev_post; break;
        case change_cause::copy:     n.event = ev_copy; break;
        case change_cause::complete: n.event = ev_complete; break;
        default:                     break;
    }
    n.has_object = true;
    n.size       = rq.meta.size;
    n.etag       = rq.meta.etag();
    n.mtime_ms   = rq.meta.mtime_ms;
    n.tags        = std::string(tags_of(rq.meta));
    n.replication = std::string(replication_status_of(rq.meta));
    if (has_version(rq.meta))
        n.version_id = version_of(rq.meta).id;
    if (rq.moved)
        n.renamed_from = rq.moved_from;
    return n;
}

void object_store::commit_staged(const commit_ptr& c, bool restamp)
{
    const commit_request& rq = c->req;
    bucket* bp = find_bucket(rq.bucket);
    if (!bp)
    {
        commit_done(c, st::no_such_bucket);
        return;
    }
    // A record is a record unless the bucket came to keep versions meanwhile or its log will not take it: then a file.
    if (!rq.image.empty())
    {
        if (restamp || versioned(*bp, rq.key) || !seg_log(*bp))
            seg_to_tmp(c, restamp);
        else
            commit_seg(c);
        return;
    }
    // A change of the bucket's versioning while the body was synced gives it another version, and its event with it.
    if (decide_version(*bp, c->req))
    {
        restamp = true;
        if (c->ticket)
        {
            const uint64_t was = c->ticket;
            c->ticket = stage_change(*bp, commit_note(rq));
            m_sink->settle(was, false, []() {});
        }
    }
    if (restamp || versioned(*bp, rq.key))
    {
        // The latest a version keeps is moved into versions/ as its file, so a record is written out first.
        as_file(rq.bucket, rq.key, [this, c, restamp](st s)
        {
            if (!*c->alive)
                return;
            if (s != st::ok)
            {
                commit_refuse(c, s);
                return;
            }
            const commit_request& rv = c->req;
            const uint64_t ticket = c->ticket;
            commit_versioned(rv.bucket, rv.key, rv.tmp_name, rv.pooled, rv.meta, restamp,
                             [this, c](bool made) { commit_release(*c, made); },
                             [this, ticket, cb = std::move(c->cb)](put_result r)
                             {
                                 after_staged(ticket, [cb, r = std::move(r)]() mutable { cb(std::move(r)); });
                             });
        });
        return;
    }
    c->rel = object_rel_path(rq.key);
    // The object's directory is opened for the sync of its entry after the rename; with no sync to make (a relaxed
    // commit, --fsync interval or never) nor a pooled body's link, the rename goes in without it (10,000 small files
    // through SFTP opened it twice each), and a directory found missing then is made as before.
    if (c->req.relaxed)
        names_unsynced_now();
    if (!c->req.pooled && (c->req.relaxed || m_io->relaxed()))
    {
        commit_into(c, -1, st::ok);
        return;
    }
    ensure_dirs(rq.bucket, c->rel, [this, c](int leaf, st why) { commit_into(c, leaf, why); });
}

void object_store::commit_into(const commit_ptr& c, int leaf, st why)
{
    if (!*c->alive)
        return;
    bucket* bq = find_bucket(c->req.bucket);
    if (!bq || why != st::ok)
    {
        commit_refuse(c, why == st::ok ? st::no_such_bucket : why);
        return;
    }
    const auto let_leaf_go = [this](int fd)
    {
        if (fd >= 0)
            m_loop->close_fd(fd);
    };
    // Over an object that is there, a body that is not pooled is swapped in (RENAME_EXCHANGE) and the old file,
    // in tmp/ now, unlinked after: ext4 writes out a file renamed over another (auto_da_alloc) before the rename
    // returns, which held a 1 GiB drive commit over the empty object its CREATE made for seconds, the ring's
    // other file work behind it. A crash between the two leaves the old file in tmp/, which recovery removes. A
    // swap refused (no object there after all, a file system without it) is the rename as before. Pooled bodies
    // keep the rename: their names in pool/ are what a restart rolls forward. A small body keeps it too: its
    // flush is next to nothing, and the swap's second name and the unlink after cost more (10,000 x 16 KiB
    // through SFTP: 0.1 ms more CPU a file, 20-30 % fewer files a second).
    const bool swap = !c->req.pooled && c->req.meta.size >= swap_from_bytes && bq->objects.contains(c->req.key);
    auto renamed = std::make_shared<std::function<void(int64_t, bool)>>(
        [this, c, leaf, let_leaf_go](int64_t r, bool swapped)
        {
            if (!*c->alive)
                return;
            bucket* br = find_bucket(c->req.bucket);
            if (!br)
            {
                let_leaf_go(leaf);
                commit_done(c, st::no_such_bucket);
                return;
            }
            // Gone without its directory opened: the directory is made (or found) as ensure_dirs does, and the rename
            // tried again with it.
            if (leaf < 0 && r == -ENOENT)
            {
                ensure_dirs(c->req.bucket, c->rel, [this, c](int l, st w)
                {
                    if (l < 0 && w == st::ok)
                        w = st::io_error;
                    commit_into(c, l, w);
                });
                return;
            }
            if (r < 0)
            {
                let_leaf_go(leaf);
                commit_refuse(c, errno_status(r));
                return;
            }
            if (swapped)
                if (!m_io->unlinkat(br->tmp_fd, c->req.tmp_name, 0, [](int64_t) {})) {}
            if (!m_kill_after_rename.empty() && c->req.key.starts_with(m_kill_after_rename))
                ::raise(SIGKILL);
            if (c->req.pooled)
            {
                // A file in front of a record ends the record before the answer, which a pooled commit gives at once.
                seg_end_record(*br, c->req.key, c->req.meta.mtime_ms, [this, c, leaf, let_leaf_go](bool ok)
                {
                    if (!*c->alive)
                        return;
                    bucket* bp2 = find_bucket(c->req.bucket);
                    if (!bp2 || !ok)
                    {
                        let_leaf_go(leaf);
                        commit_done(c, bp2 ? st::io_error : st::no_such_bucket);
                        return;
                    }
                    commit_pooled(*bp2, c, leaf);
                });
                return;
            }
            // The rename is in the directory now and durable once the
            // directory is synced; only then may the journal say so. A relaxed commit leaves that sync to the
            // commit after it, whose rename is in the same directory.
            const auto synced_leaf = [this, c, leaf, let_leaf_go](int64_t r2)
            {
                if (!*c->alive)
                    return;
                ++m_totals.fsyncs;
                let_leaf_go(leaf);
                bucket* bs = find_bucket(c->req.bucket);
                if (!bs)
                {
                    commit_done(c, st::no_such_bucket);
                    return;
                }
                if (r2 < 0)
                {
                    commit_done(c, st::io_error);
                    return;
                }
                // The object is durable: its file is synced, renamed and its
                // directory synced.  The journal record is only the index
                // of it, written behind the answer and synced in a group. A record of the key it replaces is
                // ended first, so the answered write has one home.
                seg_end_record(*bs, c->req.key, c->req.meta.mtime_ms, [this, c](bool ok)
                {
                    if (!*c->alive)
                        return;
                    bucket* bt = find_bucket(c->req.bucket);
                    if (!bt || !ok)
                    {
                        commit_done(c, bt ? st::io_error : st::no_such_bucket);
                        return;
                    }
                    std::string rec;
                    encode_put_record(rec, c->req.key, c->req.meta);
                    journal_append(*bt, rec, nullptr);
                    apply_put(*bt, c->req.key, c->req.meta);
                    invalidate_siblings(c->req.bucket, c->req.key, [this, c]() { commit_done(c, st::ok); });
                });
            };
            // No directory opened: there was no sync to make (commit_staged).
            if (c->req.relaxed || leaf < 0)
            {
                synced_leaf(0);
                return;
            }
            const bool q2 = m_io->sync(leaf, false, synced_leaf);
            if (!q2)
            {
                let_leaf_go(leaf);
                commit_done(c, st::io_error);
            }
        });
    const bool q = swap
        ? m_io->renameat(bq->tmp_fd, c->req.tmp_name, bq->data_fd, c->rel,
              [this, c, leaf, renamed, let_leaf_go](int64_t r)
              {
                  if (!*c->alive)
                      return;
                  bucket* br = find_bucket(c->req.bucket);
                  if (!br || (r != -ENOENT && r != -EINVAL && r != -EOPNOTSUPP))
                  {
                      (*renamed)(r, r == 0);
                      return;
                  }
                  if (!m_io->renameat(br->tmp_fd, c->req.tmp_name, br->data_fd, c->rel,
                                      [renamed](int64_t r2) { (*renamed)(r2, false); }))
                  {
                      let_leaf_go(leaf);
                      commit_refuse(c, st::io_error);
                  }
              }, RENAME_EXCHANGE)
        : m_io->renameat(c->req.pooled ? bq->pool_fd : bq->tmp_fd, c->req.tmp_name, bq->data_fd, c->rel,
                         [renamed](int64_t r) { (*renamed)(r, false); });
    if (!q)
    {
        let_leaf_go(leaf);
        commit_refuse(c, st::io_error);
    }
}

// ─── Commits in place ───────────────────────────────────────────────────────

namespace
{

// What the steps of a commit in place hand each other across the hash pool.
struct apply_work
{
    int         data_fd{-1};
    int         tmp_fd{-1};
    std::string rel;
    std::string journal;
    std::string key;
    uint64_t    ino{0};
    uint64_t    dev{0};
    object_meta base;
    int         fd{-1};
    int64_t     result{0};
    bool        kill{false};
    // Written in and not synced, the journal left as it is: its staging syncs the file in its next round, and a start
    // applies the journal again till then.
    bool        relaxed{false};
    // A test's (SOCKETLEY_STORAGE_APPLY_NO_LEASE): a file system that takes no lease (EINVAL) is written into without.
    bool        no_lease{false};
};

std::once_flag sigio_ignored;

// The key's file opened for the commit when it is still the base the journal was written over and no other descriptor
// has it open, under a lease that holds every open of it until the lease is let go of; -EBUSY, the file untouched,
// when it is not.
int64_t take_for_apply(apply_work& w)
{
    // A lease's break signals the process, which has nothing to do then but let the holder finish.
    std::call_once(sigio_ignored, [] { ::signal(SIGIO, SIG_IGN); });
    const int fd = ::openat(w.data_fd, w.rel.c_str(), O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? -EBUSY : -errno;
    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_ino != w.ino || st.st_dev != w.dev ||
        (::fcntl(fd, F_SETLEASE, F_WRLCK) != 0 && !(w.no_lease && errno == EINVAL)))
    {
        ::close(fd);
        return -EBUSY;
    }
    std::string head;
    const ssize_t n = ::pread(fd, header_room(head), header_read_bytes, 0);
    decoded_header d;
    if (n > 0)
    {
        head.resize(static_cast<size_t>(n));
        d = decode_object_header(head);
    }
    // A rename whose old name no longer holds this file is settled whatever its slot still says, as a start judges it
    // (audit S5); one whose old name still does is written anew, so the old name keeps its bytes.
    struct stat old{};
    const bool unsettled = !d.moved_from.empty() &&
                           ::fstatat(w.data_fd, object_rel_path(d.moved_from).c_str(), &old, 0) == 0 &&
                           old.st_ino == st.st_ino && old.st_dev == st.st_dev;
    if (n <= 0 || d.status != header_status::ok || d.key != w.key || !same_version(d.meta, w.base) || unsettled ||
        static_cast<uint64_t>(st.st_size) != d.header_len + w.base.size)
    {
        ::fcntl(fd, F_SETLEASE, F_UNLCK);
        ::close(fd);
        return -EBUSY;
    }
    w.fd = fd;
    return 0;
}

// The journal applied to the file taken, the file synced and let go of, and the journal removed once it is not needed.
int64_t apply_taken(apply_work& w)
{
    int64_t r = -EIO;
    const int jfd = ::openat(w.tmp_fd, w.journal.c_str(), O_RDONLY | O_CLOEXEC);
    apply_plan p;
    uint64_t data_at = 0;
    if (jfd >= 0 && read_apply_journal(jfd, p, data_at) && p.key == w.key && p.ino == w.ino && p.dev == w.dev &&
        same_version(p.from, w.base))
        r = apply_journal(jfd, data_at, w.fd, p, w.kill, !w.relaxed);
    if (jfd >= 0)
        ::close(jfd);
    ::fcntl(w.fd, F_SETLEASE, F_UNLCK);
    ::close(w.fd);
    w.fd = -1;
    // A journal applied and synced is not needed again: emptied, and its staging removes it when it ends (an empty one
    // a start finds is not sound and goes). One applied unsynced (relaxed) is what a start applies until its staging
    // syncs the file; one that was not applied stays for the next start.
    if (r == 0 && !w.relaxed)
        if (const int t = ::openat(w.tmp_fd, w.journal.c_str(), O_WRONLY | O_TRUNC | O_CLOEXEC); t >= 0)
            ::close(t);
    return r;
}

}   // namespace

void object_store::commit_apply(const commit_ptr& c)
{
    const commit_request& rq = c->req;
    bucket* bp = find_bucket(rq.bucket);
    if (!bp)
    {
        commit_done(c, st::no_such_bucket);
        return;
    }
    // Only a version no other is kept beside is written over, and only while it is still the one the journal was
    // written against.
    const auto cur = bp->objects.find(rq.key);
    // A record has no file of its own to write over, so its caller commits a whole file, which takes it out of the log.
    if (!m_hash || versioned(*bp, rq.key) || cur == bp->objects.end() || !same_version(cur->second, rq.base) ||
        bp->seg_at.contains(rq.key))
    {
        commit_refuse(c, st::not_supported);
        return;
    }
    // The descriptor this shard keeps for the next GET would keep the lease from being had.
    kept_drop(rq.bucket, rq.key);
    auto w      = std::make_shared<apply_work>();
    w->data_fd  = bp->data_fd;
    w->tmp_fd   = bp->tmp_fd;
    w->rel      = object_rel_path(rq.key);
    w->journal  = rq.tmp_name;
    w->key      = rq.key;
    w->ino      = rq.base_ino;
    w->dev      = rq.base_dev;
    w->base     = rq.base;
    w->kill     = !m_kill_mid_apply.empty() && rq.key.starts_with(m_kill_mid_apply);
    w->relaxed  = rq.relaxed;
    w->no_lease = m_apply_no_lease;
    const uint32_t lane = m_hash->next_lane();
    m_hash->submit(lane, [w]() { w->result = take_for_apply(*w); }, [this, c, w, lane]()
    {
        if (!*c->alive)
        {
            if (w->fd >= 0)
                ::close(w->fd);
            return;
        }
        if (w->result < 0)
        {
            commit_refuse(c, w->result == -EBUSY ? st::not_supported : errno_status(w->result));
            if (w->fd >= 0)
                ::close(w->fd);
            return;
        }
        bucket* bq = find_bucket(c->req.bucket);
        if (!bq)
        {
            ::close(w->fd);
            commit_done(c, st::no_such_bucket);
            return;
        }
        c->ticket = stage_change(*bq, commit_note(c->req));
        m_hash->submit(lane, [w]() { w->result = apply_taken(*w); }, [this, c, w]()
        {
            if (*c->alive)
                commit_applied(c, w->result);
        });
    });
}

void object_store::commit_applied(const commit_ptr& c, int64_t r)
{
    if (r < 0)
    {
        // The file may be part written: its journal stays, and the next start applies it again.
        LOG_WARN(("storage: a commit in place of \"" + c->req.key + "\" failed (" + std::string(std::strerror(static_cast<int>(-r))) +
                  "); the next start applies its journal again").c_str());
        commit_done(c, errno_status(r));
        return;
    }
    bucket* bs = find_bucket(c->req.bucket);
    if (!bs)
    {
        commit_done(c, st::no_such_bucket);
        return;
    }
    ++m_totals.fsyncs;
    std::string rec;
    encode_put_record(rec, c->req.key, c->req.meta);
    journal_append(*bs, rec, nullptr);
    apply_put(*bs, c->req.key, c->req.meta);
    invalidate_siblings(c->req.bucket, c->req.key, [this, c]() { commit_done(c, st::ok); });
}

void object_store::commit_release(const commit_state& c, bool made)
{
    if (c.req.body_fd >= 0)
        m_loop->close_fd(c.req.body_fd);
    if (bucket* bp = find_bucket(c.req.bucket))
        --bp->active_ops;
    --m_inflight;
    lane_settle(c.req.bucket, c.req.key, c.ticket, made);
}

void object_store::commit_done(const commit_ptr& c, st s)
{
    if (!*c->alive)
        return;
    commit_release(*c, s == st::ok);
    after_staged(c->ticket, [c, s]() { c->cb({s, c->req.meta}); });
}

void object_store::commit_refuse(const commit_ptr& c, st s)
{
    bucket* bp = find_bucket(c->req.bucket);
    if (!bp)
    {
        commit_done(c, s);
        return;
    }
    drop_tmp(*bp, c->req.tmp_name, c->req.pooled, [this, c, s]() { commit_done(c, s); });
}

void object_store::commit_pooled(bucket& b, const commit_ptr& c, int leaf)
{
    // Answered at the rename: the body and the pool name it was written under
    // were durable before it, so a crash that takes the rename leaves a whole
    // file the next start rolls forward.
    apply_put(b, c->req.key, c->req.meta);

    // The key's next operation waits for both syncs, since a pool file whose
    // removal is not durable would be rolled forward over it.
    auto part = [this, c](bool good)
    {
        if (!*c->alive)
            return;
        c->synced = c->synced && good;
        if (--c->syncs_left > 0)
            return;
        if (!c->synced)
        {
            m_sync_lost = true;
            LOG_WARN(("storage: syncing the directories of an answered put to " + c->req.bucket + "/" + c->req.key +
                      " failed; the next start reads the files again").c_str());
        }
        if (bucket* bs = find_bucket(c->req.bucket))
        {
            std::string rec;
            encode_put_record(rec, c->req.key, c->req.meta);
            journal_append(*bs, rec, nullptr);
        }
        commit_release(*c, true);
    };
    if (!m_io->sync(leaf, false, [this, c, leaf, part](int64_t r)
        {
            if (!*c->alive)
                return;
            ++m_totals.fsyncs;
            m_loop->close_fd(leaf);
            part(r >= 0);
        }))
    {
        m_loop->close_fd(leaf);
        part(false);
    }
    sync_pool(b, part);
    invalidate_siblings(c->req.bucket, c->req.key,
                        [this, c]() { after_staged(c->ticket, [c]() { c->cb({st::ok, c->req.meta}); }); });
}

void object_store::remove(std::string_view bucket_name, std::string_view key_sv,
                          std::function<void(st, bool)> cb)
{
    remove_version(bucket_name, key_sv, {}, [cb = std::move(cb)](remove_result r) { cb(r.status, r.existed); });
}

void object_store::remove_local(std::string_view bucket_name, std::string_view key_sv,
                                std::function<void(st, bool)> cb, std::function<bool(const object_meta&)> only_if,
                                change_cause cause, change_origin who)
{
    remove_version_local(bucket_name, key_sv, {}, [cb = std::move(cb)](remove_result r) { cb(r.status, r.existed); },
                         std::move(only_if), false, cause, std::move(who));
}

void object_store::remove_version(std::string_view bucket_name, std::string_view key_sv, std::string version_id,
                                  std::function<void(remove_result)> cb, bool bypass, change_origin who,
                                  delete_condition cond)
{
    const uint32_t owner = owner_of(bucket_name, key_sv);
    if (owner == m_opts.shard)
    {
        remove_version_local(bucket_name, key_sv, std::move(version_id), std::move(cb), {}, bypass,
                             change_cause::remove, std::move(who), std::move(cond));
        return;
    }

    bucket* b = find_bucket(bucket_name);
    if (!m_peers || !b || b->closing)
    {
        cb({b && !b->closing ? st::io_error : st::no_such_bucket});
        return;
    }
    ++b->active_ops;
    ++m_inflight;
    auto alive = m_alive;
    const std::string bname(bucket_name);
    m_peers->remove(owner, bname, std::string(key_sv), std::move(version_id), bypass, std::move(who),
                    [this, alive, bname, cb](remove_result r)
    {
        if (!*alive)
            return;
        --m_inflight;
        if (bucket* bp = find_bucket(bname))
            --bp->active_ops;
        cb(std::move(r));
    }, std::move(cond));
}

void object_store::remove_version_local(std::string_view bucket_name, std::string_view key_sv,
                                        std::string version_id, std::function<void(remove_result)> cb,
                                        std::function<bool(const object_meta&)> only_if, bool bypass,
                                        change_cause cause, change_origin who, delete_condition cond)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
    {
        cb({st::no_such_bucket});
        return;
    }
    if (!owns(bucket_name, key_sv))
    {
        LOG_WARN(("storage: a delete for a key that shard " + std::to_string(owner_of(bucket_name, key_sv)) +
                  " owns reached shard " + std::to_string(m_opts.shard)).c_str());
        cb({st::io_error});
        return;
    }
    if (!versioning_settled(*b))
    {
        cb({st::unavailable});
        return;
    }
    ++b->active_ops;
    ++m_inflight;

    // What every step of the removal shares, so a step's callback holds one pointer and not copies of the rest.
    struct removal
    {
        std::shared_ptr<bool>         alive;
        std::string                   bname, key, dir, version_id;
        bool                          existed{false};
        bool                          bypass{false};
        change_cause                  cause{change_cause::remove};
        // The removed file's id, whose streams go with it (but not a rename's old name).
        uint64_t                      fid{0};
        change_origin                 who;
        delete_condition              cond;
        // The events the removal staged, 0 for none.
        uint64_t                      ticket{0};
        std::function<void(remove_result)> cb;
        std::function<bool(const object_meta&)> only_if;
    };
    using removal_ptr = std::shared_ptr<removal>;
    auto rm   = std::make_shared<removal>();
    rm->alive = m_alive;
    rm->bname = std::string(bucket_name);
    rm->key   = std::string(key_sv);
    rm->version_id = std::move(version_id);
    rm->cb    = std::move(cb);
    rm->only_if = std::move(only_if);
    rm->bypass  = bypass;
    rm->cause   = cause;
    rm->who     = std::move(who);
    rm->cond    = std::move(cond);

    const auto done = [this](const removal_ptr& r, st s, bool existed)
    {
        if (!*r->alive)
            return;
        if (bucket* bp = find_bucket(r->bname))
            --bp->active_ops;
        --m_inflight;
        lane_settle(r->bname, r->key, r->ticket, s == st::ok);
        after_staged(r->ticket, [r, s, existed]() { r->cb({s, existed}); });
    };

    // The unlink is durable, so the object cannot come back whatever happens to the record that says it is gone.
    const auto journal_it = [this, done](const removal_ptr& r)
    {
        bucket* br = find_bucket(r->bname);
        if (!br)
        {
            done(r, st::no_such_bucket, false);
            return;
        }
        std::string rec;
        encode_delete_record(rec, r->key, static_cast<int64_t>(now_ms()));
        journal_append(*br, rec, nullptr);
        apply_delete(*br, r->key);
        // Its streams went with the file (8.2.5); a stream left by a crash before this is the scrubber's.
        if (r->fid)
            streams_drop(r->bname, r->fid);
        invalidate_siblings(r->bname, r->key, [done, r]() { done(r, st::ok, r->existed); });
    };

    lane_enter(*b, rm->key, [this, rm, done, journal_it]()
    {
        bucket* bp = find_bucket(rm->bname);
        if (!bp)
        {
            done(rm, st::no_such_bucket, false);
            return;
        }
        if (!rm->version_id.empty() || versioned(*bp, rm->key))
        {
            auto release = [this, bname = rm->bname, key = rm->key](uint64_t ticket, bool made)
            {
                if (bucket* bq = find_bucket(bname))
                    --bq->active_ops;
                --m_inflight;
                lane_settle(bname, key, ticket, made);
            };
            // The latest a delete marker covers is kept under its id as its file, so a record is written out first.
            as_file(rm->bname, rm->key, [this, rm, release, done](st s)
            {
                if (!*rm->alive)
                    return;
                if (s != st::ok)
                {
                    done(rm, s, false);
                    return;
                }
                remove_versioned(rm->bname, rm->key, rm->version_id, std::move(rm->only_if), rm->bypass, rm->cause,
                                 std::move(rm->who), release, std::move(rm->cb), std::move(rm->cond));
            });
            return;
        }
        const auto found = bp->objects.find(rm->key);
        rm->existed = found != bp->objects.end();
        if (rm->existed && rm->cause != change_cause::renamed && rm->cause != change_cause::heal)
            rm->fid = file_id_of(found->second, rm->bname, rm->key);
        if (rm->only_if && (!rm->existed || !rm->only_if(found->second)))
        {
            done(rm, st::ok, false);
            return;
        }
        // A conditional delete of a key that is not there removes nothing and is no error, as in S3.
        if (rm->cond.any() && (!rm->existed || check_delete_condition(rm->cond, found->second) != st::ok))
        {
            done(rm, rm->existed ? st::precondition_failed : st::ok, rm->existed);
            return;
        }
        if (rm->existed && lock_holds(found->second, static_cast<int64_t>(now_ms()), rm->bypass))
        {
            done(rm, st::locked, true);
            return;
        }
        // Another node's removal takes only a write older than it, and its delete marker waits for the versioning.
        int64_t when = static_cast<int64_t>(now_ms());
        if (rm->who.cluster)
        {
            cluster_stamp cs;
            if (!parse_cluster_stamp(rm->who.stamp, cs) || cs.tag.marker)
            {
                done(rm, st::unavailable, false);
                return;
            }
            when = cs.mtime_ms;
            if (rm->existed && found->second.mtime_ms > when)
            {
                done(rm, st::ok, false);
                return;
            }
        }
        const bool heal = rm->cause == change_cause::heal;
        if (m_mirror && !heal)
            note_removed(rm->bname, rm->key, {}, when);
        if (!heal && (rm->existed || (m_mirror && !rm->who.cluster && rm->cause != change_cause::lifecycle)))
        {
            change_note n;
            n.bucket = rm->bname;
            n.key    = rm->key;
            n.who    = rm->who;
            n.event  = rm->cause == change_cause::lifecycle ? ev_lc_delete : ev_delete;
            n.renamed_away = rm->cause == change_cause::renamed;
            n.mtime_ms = when;
            n.stamp    = cluster_stamp_text({{static_cast<uint64_t>(when) * 1000, "null", false}, when});
            n.absent   = !rm->existed;
            rm->ticket = stage_change(*bp, n);
            if (killed_after_event(rm->ticket, rm->key))
                return;
        }
        // A record is ended by its tombstone, durable before the journal says the key is gone.
        if (bp->seg_at.contains(rm->key))
        {
            // A renamed record's tombstone carries the end of its rename's mark, one write and one sync for both.
            std::string unmark;
            if (rm->cause == change_cause::renamed && bp->seg_unmark_with_end.erase(rm->key))
                unmark = seg_move_key(rm->key);
            seg_append(*bp, rm->key, nullptr, when, [this, rm, done, journal_it](const seg_loc& at)
            {
                if (!*rm->alive)
                    return;
                if (at.off < 0)
                {
                    done(rm, st::io_error, rm->existed);
                    return;
                }
                journal_it(rm);
            }, false, unmark);
            return;
        }
        std::string rel = object_rel_path(rm->key);
        rm->dir = rel.substr(0, 2);
        const bool q = m_io->unlinkat(bp->data_fd, std::move(rel), 0,
            [this, rm, done, journal_it](int64_t r)
            {
                if (!*rm->alive)
                    return;
                bucket* bq = find_bucket(rm->bname);
                if (!bq)
                {
                    done(rm, st::no_such_bucket, false);
                    return;
                }
                if (r < 0 && r != -ENOENT)
                {
                    done(rm, errno_status(r), rm->existed);
                    return;
                }
                if (r == -ENOENT && !rm->existed)
                {
                    done(rm, st::ok, false);
                    return;
                }
                if (r == -ENOENT)
                {
                    journal_it(rm);
                    return;
                }
                // The unlink made durable before the journal says it happened,
                // or a crash brings the file back and a rebuild adopts it. One its client's FLUSH makes durable
                // (until_flush) goes on at once: a crash before the group sync brings it back whole.
                if (rm->who.until_flush)
                {
                    names_unsynced_now();
                    journal_it(rm);
                    return;
                }
                const bool q2 = m_io->openat(bq->data_fd, rm->dir, O_RDONLY | O_DIRECTORY, 0,
                    [this, rm, done, journal_it](int64_t dfd)
                    {
                        if (!*rm->alive)
                            return;
                        if (dfd < 0)
                        {
                            done(rm, st::io_error, rm->existed);
                            return;
                        }
                        const int fd = static_cast<int>(dfd);
                        const bool q3 = m_io->sync(fd, false,
                            [this, rm, done, journal_it, fd](int64_t r3)
                            {
                                if (!*rm->alive)
                                    return;
                                ++m_totals.fsyncs;
                                m_loop->close_fd(fd);
                                if (r3 < 0)
                                {
                                    done(rm, st::io_error, rm->existed);
                                    return;
                                }
                                journal_it(rm);
                            });
                        if (!q3)
                        {
                            m_loop->close_fd(fd);
                            done(rm, st::io_error, rm->existed);
                        }
                    });
                if (!q2)
                    done(rm, st::io_error, rm->existed);
            });
        if (!q)
            done(rm, st::io_error, rm->existed);
    });
}

// ─── Tags, retention and legal hold ─────────────────────────────────────────

std::string times_change_value(const fs::time_set& t)
{
    std::string v;
    for (const int64_t ft : {t.created_ft, t.accessed_ft, t.changed_ft, t.written_ft})
        bytes::append64(v, static_cast<uint64_t>(ft));
    v.push_back(static_cast<char>(t.set));
    v.push_back(static_cast<char>(t.written_sub));
    return v;
}

bool decode_times_change(std::string_view v, fs::time_set& t)
{
    if (v.size() != 32 && v.size() != 34)
        return false;
    t = {};
    const uint8_t bits[4] = {fs::time_created, fs::time_accessed, fs::time_changed, fs::time_written};
    int64_t* const at[4] = {&t.created_ft, &t.accessed_ft, &t.changed_ft, &t.written_ft};
    for (int i = 0; i < 4; ++i)
    {
        const int64_t x = static_cast<int64_t>(bytes::load64(v.data() + 8 * i));
        // A node from before: ns since 1970, 0 for one left.
        if (v.size() == 32)
        {
            if (x)
                t.with(bits[i], fs::filetime_of_ns(x));
            if (x && bits[i] == fs::time_written)
                t.written_sub = static_cast<uint8_t>(x - (t.written_ft - fs::filetime_1970) * 100);
            continue;
        }
        *at[i] = x;
    }
    if (v.size() == 34)
    {
        t.set = static_cast<uint8_t>(v[32]) & (fs::time_created | fs::time_accessed | fs::time_changed | fs::time_written);
        t.written_sub = static_cast<uint8_t>(v[33]) % 100;
    }
    return true;
}

struct object_store::tag_change
{
    std::shared_ptr<bool>    alive;
    std::string              bname, key, rel;
    header_change            change;
    // The version asked for, empty for the latest, and the one changed, empty for an object with none.
    std::string              version_id;
    std::string              changed_id;
    // The file is a noncurrent version's, below the bucket directory rather than data/.
    bool                     noncurrent{false};
    // The index's metadata of the object with the new tags in it.
    object_meta              meta;
    int                      fd{-1};
    std::string              head;
    // The old header's slot fields a header written again carries (the fs part, fields this version does not know).
    std::string              carry;
    std::function<void(st, std::string)> cb;
};

namespace
{

// Makes `c` of the version `m` is at `now_ms`, or answers why its lock refuses it; the entries a lock slot holds
// end the metadata in the order the slot gives them, so the index and the file agree.
st apply_header_change(object_meta& m, const header_change& c, int64_t now_ms)
{
    switch (c.what)
    {
        case header_change::kind::times:
        {
            fs::time_set t;
            if (!decode_times_change(c.value, t))
                return st::io_error;
            // The index keeps the fs part without its streams, which the header's slot keeps whole.
            decoded_header::fs_fields fs;
            fs_fields_of(m, fs);
            apply_time_set(fs, t);
            set_fs_extra(m, fs);
            if (t.has(fs::time_written))
            {
                erase_if(m.extra, [](const auto& e) { return e.first == mtime_extra; });
                m.extra.emplace_back(std::string(mtime_extra), mtime_meta_value_of_filetime(t.written_ft, t.written_sub));
                if (user_meta_bytes(m) > max_user_meta_bytes)
                    return st::metadata_too_large;
            }
            break;
        }
        case header_change::kind::tags:
            set_tags_extra(m, c.value);
            break;
        case header_change::kind::retention:
        {
            retention want;
            if (!c.value.empty() && !retention_from_value(c.value, want))
                return st::io_error;
            if (!retention_change_allowed(retention_of(m), want, now_ms, c.bypass))
                return st::locked;
            set_retention_extra(m, want);
            break;
        }
        case header_change::kind::legal_hold:
            if (c.value != "ON" && c.value != "OFF")
                return st::io_error;
            set_legal_hold_extra(m, c.value);
            break;
        case header_change::kind::replication:
            // A version that failed to replicate keeps saying so, whatever another destination's copy came to.
            if (c.value != "COMPLETED" && c.value != "FAILED")
                return st::io_error;
            if (replication_status_of(m) != "FAILED")
                set_replication_status(m, c.value);
            break;
        case header_change::kind::acl:
        {
            acl_list check;
            if (!c.value.empty() && !decode_acl(c.value, check))
                return st::io_error;
            set_object_acl(m, c.value);
            break;
        }
        case header_change::kind::meta:
        {
            const size_t nul = c.value.find('\0');
            const std::string name = "x-amz-meta-" + c.value.substr(0, nul);
            if (nul == 0 || c.value.empty())
                return st::io_error;
            erase_if(m.extra, [&name](const auto& e) { return e.first == name; });
            if (nul != std::string::npos)
                m.extra.emplace_back(name, c.value.substr(nul + 1));
            // S3's bound, through every protocol: what the slot holds whole.
            if (user_meta_bytes(m) > max_user_meta_bytes)
                return st::metadata_too_large;
            break;
        }
        case header_change::kind::fs:
        {
            // The header's slot holds it all; the meta (the index, the journal, a listing) all but its streams.
            decoded_header::fs_fields fs;
            if (!decode_fs_part(c.value, fs))
                return st::io_error;
            set_fs_extra(m, fs);
            break;
        }
    }
    set_tags_extra(m, tags_of(m));
    set_retention_extra(m, retention_of(m));
    set_legal_hold_extra(m, legal_hold_of(m));
    set_replication_status(m, replication_status_of(m));
    return st::ok;
}

}   // namespace

void object_store::change_header(std::string_view bucket_name, std::string_view key, std::string version_id,
                                 header_change change, std::function<void(st, std::string)> cb)
{
    const uint32_t owner = owner_of(bucket_name, key);
    if (owner == m_opts.shard)
    {
        change_header_local(bucket_name, key, std::move(version_id), std::move(change), std::move(cb));
        return;
    }
    bucket* b = find_bucket(bucket_name);
    if (!m_peers || !b || b->closing)
    {
        cb(b && !b->closing ? st::io_error : st::no_such_bucket, {});
        return;
    }
    ++b->active_ops;
    ++m_inflight;
    auto alive = m_alive;
    const std::string bname(bucket_name);
    m_peers->change_header(owner, bname, std::string(key), std::move(version_id), std::move(change),
                           [this, alive, bname, cb](st s, std::string id)
    {
        if (!*alive)
            return;
        --m_inflight;
        if (bucket* bp = find_bucket(bname))
            --bp->active_ops;
        cb(s, std::move(id));
    });
}

void object_store::change_header_local(std::string_view bucket_name, std::string_view key, std::string version_id,
                                       header_change change, std::function<void(st, std::string)> cb)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
    {
        cb(st::no_such_bucket, {});
        return;
    }
    if (!owns(bucket_name, key))
    {
        LOG_WARN(("storage: a header change for a key that shard " + std::to_string(owner_of(bucket_name, key)) +
                  " owns reached shard " + std::to_string(m_opts.shard)).c_str());
        cb(st::io_error, {});
        return;
    }
    if (!versioning_settled(*b))
    {
        cb(st::unavailable, {});
        return;
    }
    ++b->active_ops;
    ++m_inflight;

    auto tc   = std::make_shared<tag_change>();
    tc->alive = m_alive;
    tc->bname = std::string(bucket_name);
    tc->key   = std::string(key);
    tc->version_id = std::move(version_id);
    tc->cb    = noted_header(*b, key, change, std::move(cb));
    tc->change = std::move(change);

    auto body = [this, tc]()
    {
        bucket* bp = find_bucket(tc->bname);
        if (!bp)
        {
            tags_written(tc, st::no_such_bucket, false);
            return;
        }
        const auto latest = bp->objects.find(tc->key);
        const object_meta* found = latest == bp->objects.end() ? nullptr : &latest->second;
        if (!tc->version_id.empty())
        {
            found = find_version(tc->bname, tc->key, tc->version_id);
            if (!found || is_delete_marker(*found))
            {
                tags_written(tc, found ? st::delete_marker : st::no_such_version, false);
                return;
            }
            tc->noncurrent = latest == bp->objects.end() || &latest->second != found;
        }
        if (!found)
        {
            tags_written(tc, st::no_such_key, false);
            return;
        }
        if (has_version(*found) || bp->vstate != versioning::off)
            tc->changed_id = version_of(*found).id;
        tc->meta = *found;
        if (const st s = apply_header_change(tc->meta, tc->change, static_cast<int64_t>(now_ms())); s != st::ok)
        {
            tags_written(tc, s, false);
            return;
        }
        if (tc->change.what != header_change::kind::fs && tc->change.what != header_change::kind::meta &&
            tc->change.what != header_change::kind::times && tags_of(tc->meta) == tags_of(*found) && retention_of(tc->meta) == retention_of(*found) &&
            legal_hold_of(tc->meta) == legal_hold_of(*found) &&
            replication_status_of(tc->meta) == replication_status_of(*found) &&
            object_acl_value(tc->meta) == object_acl_value(*found))
        {
            tags_written(tc, st::ok, false);
            return;
        }
        tc->rel = tc->noncurrent ? version_rel_path(tc->key, tc->changed_id) : object_rel_path(tc->key);
        const bool q = m_io->openat(tc->noncurrent ? bp->dir_fd : bp->data_fd, tc->rel, O_RDWR | O_CLOEXEC, 0,
                                    [this, tc](int64_t fd)
        {
            if (!*tc->alive)
                return;
            if (fd < 0)
            {
                tags_written(tc, errno_status(fd), false);
                return;
            }
            tc->fd = static_cast<int>(fd);
            // Every header fits in this, and the header's first 4 KiB are where its tag slots are.
            const bool q2 = m_io->pread(tc->fd, header_room(tc->head), header_read_bytes, 0,
                [this, tc](int64_t n)
                {
                    if (!*tc->alive)
                        return;
                    if (n < 0)
                    {
                        tags_written(tc, st::io_error, false);
                        return;
                    }
                    tc->head.resize(static_cast<size_t>(n));
                    const decoded_header d = decode_object_header(tc->head);
                    // A file being renamed away is the new key's to change, once the rename is over or undone.
                    if (d.status == header_status::ok && d.key != tc->key && d.moved_from == tc->key)
                    {
                        tags_written(tc, st::busy, false);
                        return;
                    }
                    // Under the key's lane the file is the version the index names, or the store is not what it thinks.
                    if (d.status != header_status::ok || d.key != tc->key || !same_version(d.meta, tc->meta))
                    {
                        LOG_WARN(("storage: the header of the object \"" + tc->key +
                                  "\" is not the version its index names; its header is left").c_str());
                        tags_written(tc, st::io_error, false);
                        return;
                    }
                    uint64_t at = 0;
                    // Times: the header's fs part (streams and all) with them, and the write time with the user
                    // metadata, in one slot; with no room the caller takes the two changes it stands for.
                    if (tc->change.what == header_change::kind::times)
                    {
                        fs::time_set t;
                        decode_times_change(tc->change.value, t);
                        decoded_header::fs_fields fs = d.fs;
                        apply_time_set(fs, t);
                        std::string slot = encode_fs_meta_slot(d, fs, tc->meta, t.has(fs::time_written), at);
                        if (slot.empty())
                            tags_written(tc, st::metadata_too_large, false);
                        else
                            tags_in_place(tc, std::move(slot), at);
                        return;
                    }
                    // The fs part goes into the slot or nowhere: a header written again has no room for it either,
                    // and its streams go to streams/ instead, which the caller decides on this refusal.
                    if (tc->change.what == header_change::kind::fs)
                    {
                        decoded_header::fs_fields fs;
                        decode_fs_part(tc->change.value, fs);
                        std::string slot = encode_fs_slot(d, fs, at);
                        if (slot.empty())
                            tags_written(tc, st::metadata_too_large, false);
                        else
                            tags_in_place(tc, std::move(slot), at);
                        return;
                    }
                    // User metadata goes into the slot (a drive's mtime that rclone sets after every upload, an
                    // extended attribute), so the change writes 512-byte sectors, never the body; only entries past
                    // the slot's room write the header again. An ACL has no slot of its own.
                    std::string slot = tc->change.what == header_change::kind::acl    ? std::string()
                                       : tc->change.what == header_change::kind::meta ? encode_meta_slot(d, tc->meta, at)
                                                                                      : encode_tag_slot(d, tc->meta, at);
                    if (slot.empty())
                    {
                        tc->carry = slot_fields_to_carry(d);
                        tags_rewrite(tc, d.header_len);
                    }
                    else
                        tags_in_place(tc, std::move(slot), at);
                });
            if (!q2)
                tags_written(tc, st::io_error, false);
        });
        if (!q)
            tags_written(tc, st::io_error, false);
    };
    // A header is changed where its object lies, so a record is written out to a file of its own first.
    lane_enter(*b, tc->key, [this, tc, body]()
    {
        as_file(tc->bname, tc->key, [tc, body, this](st s)
        {
            if (!*tc->alive)
                return;
            if (s != st::ok)
                tags_written(tc, s, false);
            else
                body();
        });
    });
}

void object_store::tags_in_place(std::shared_ptr<tag_change> tc, std::string slot, uint64_t at)
{
    auto buf = std::make_shared<std::string>(std::move(slot));
    const bool q = m_io->pwrite(tc->fd, buf->data(), static_cast<uint32_t>(buf->size()), at,
        [this, tc, buf](int64_t r)
        {
            if (!*tc->alive)
                return;
            // A short write leaves a slot whose checksum fails, which is the tags as they were.
            if (r != static_cast<int64_t>(buf->size()))
            {
                tags_written(tc, r < 0 ? errno_status(r) : st::io_error, false);
                return;
            }
            // An SMB client's EA, durable at its FLUSH (change_origin::until_flush): answered now, its sync the
            // group's. A crash before it leaves the slot's checksum to decide, the old header or the new one.
            if (tc->change.who.until_flush)
            {
                ++m_totals.tag_writes;
                names_unsynced_now();
                tags_written(tc, st::ok, true);
                return;
            }
            const bool q2 = m_io->sync(tc->fd, true, [this, tc](int64_t r2)
            {
                if (!*tc->alive)
                    return;
                ++m_totals.fsyncs;
                if (r2 >= 0)
                    ++m_totals.tag_writes;
                tags_written(tc, r2 < 0 ? st::io_error : st::ok, true);
            });
            if (!q2)
                tags_written(tc, st::io_error, true);
        });
    if (!q)
        tags_written(tc, st::io_error, false);
}

void object_store::tags_rewrite(std::shared_ptr<tag_change> tc, uint64_t data_off)
{
    bucket* b = find_bucket(tc->bname);
    if (!b)
    {
        tags_written(tc, st::no_such_bucket, false);
        return;
    }
    // A header with no room for a slot is written again with the tags in it, and the bytes copied behind it.
    constexpr uint64_t chunk = 1u << 20;
    const int  src      = tc->fd;
    const int  tmp_dir  = b->tmp_fd;
    const int  data_dir = tc->noncurrent ? b->dir_fd : b->data_fd;
    const std::string tmp = tmp_name();
    bool carried = true;
    auto header  = std::make_shared<std::string>(encode_object_header_carrying(tc->key, tc->meta, tc->carry, carried));
    if (!carried)
        LOG_WARN(("storage: the header of \"" + tc->key + "\" was written again without room for its file fields "
                  "(attributes, times, small streams); they are lost").c_str());
    auto buf     = std::shared_ptr<char[]>(new char[chunk]);
    auto dst     = std::make_shared<int>(-1);
    auto leaf    = std::make_shared<int>(-1);
    auto renamed = std::make_shared<bool>(false);
    auto ch      = std::make_shared<disk_chain>(m_alive);
    ch->then([this, tmp_dir, tmp, dst](file_io::done d)
    {
        return m_io->openat(tmp_dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600, [dst, d](int64_t r)
        {
            if (r >= 0)
                *dst = static_cast<int>(r);
            d(r);
        });
    });
    // The bytes are held by each completion, since a launched step lets go of its captures.
    ch->then([this, dst, header](file_io::done d)
    {
        return m_io->pwrite(*dst, header->data(), static_cast<uint32_t>(header->size()), 0,
                            [header, d](int64_t r) { d(r == static_cast<int64_t>(header->size()) ? 0 : r < 0 ? r : -EIO); });
    });
    const uint64_t body = stored_size(tc->meta);
    for (uint64_t off = 0; off < body; off += chunk)
    {
        const uint32_t n = static_cast<uint32_t>(std::min(chunk, body - off));
        ch->then([this, src, buf, n, at = data_off + off](file_io::done d)
        {
            return m_io->pread(src, buf.get(), n, at, [buf, n, d](int64_t r) { d(r == n ? 0 : r < 0 ? r : -EIO); });
        });
        ch->then([this, dst, buf, n, at = header->size() + off](file_io::done d)
        {
            return m_io->pwrite(*dst, buf.get(), n, at, [buf, n, d](int64_t r) { d(r == n ? 0 : r < 0 ? r : -EIO); });
        });
    }
    ch->then([this, dst](file_io::done d) { return m_io->sync(*dst, true, std::move(d)); });
    ch->then([this, tmp_dir, tmp, data_dir, rel = tc->rel, renamed](file_io::done d)
    {
        return m_io->renameat(tmp_dir, tmp, data_dir, rel, [renamed, d](int64_t r)
        {
            *renamed = r >= 0;
            d(r);
        });
    });
    ch->then([this, data_dir, dir = tc->rel.substr(0, tc->rel.rfind('/')), leaf](file_io::done d)
    {
        return m_io->openat(data_dir, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, [leaf, d](int64_t r)
        {
            if (r >= 0)
                *leaf = static_cast<int>(r);
            d(r);
        });
    });
    ch->then([this, leaf](file_io::done d) { return m_io->sync(*leaf, false, std::move(d)); });
    ch->run([this, tc, tmp, dst, leaf, renamed](int64_t r)
    {
        for (int* fd : {dst.get(), leaf.get()})
            if (*fd >= 0)
            {
                m_loop->close_fd(*fd);
                *fd = -1;
            }
        if (!*renamed)
            if (bucket* bp = find_bucket(tc->bname))
                if (!m_io->unlinkat(bp->tmp_fd, tmp, 0, [](int64_t) {})) {}
        if (r >= 0)
        {
            m_totals.fsyncs += 2;
            ++m_totals.tag_rewrites;
        }
        // Renamed into place, the file holds the new tags whether or not its directory's sync then failed.
        tags_written(tc, r < 0 ? errno_status(r) : st::ok, *renamed);
    });
}

void object_store::tags_written(std::shared_ptr<tag_change> tc, st s, bool changed)
{
    if (!*tc->alive)
        return;
    if (tc->fd >= 0)
    {
        m_loop->close_fd(tc->fd);
        tc->fd = -1;
    }
    auto finish = [this, tc, s]()
    {
        if (!*tc->alive)
            return;
        if (bucket* bp = find_bucket(tc->bname))
            --bp->active_ops;
        --m_inflight;
        lane_leave(tc->bname, tc->key);
        auto cb = std::move(tc->cb);
        cb(s, s == st::ok ? tc->changed_id : std::string{});
    };
    bucket* b = changed ? find_bucket(tc->bname) : nullptr;
    // A noncurrent version is read by its id alone, which no shard holds a copy for.
    if (b && tc->noncurrent)
    {
        if (find_version(tc->bname, tc->key, tc->changed_id))
            version_add(*b, tc->key, tc->meta);
        finish();
        return;
    }
    const auto it = b ? b->objects.find(tc->key) : decltype(b->objects.end()){};
    if (!b || it == b->objects.end())
    {
        finish();
        return;
    }
    // The file says it now, so the index follows behind it as a commit's does, and no shard keeps the old headers.
    std::string rec;
    encode_put_record(rec, tc->key, tc->meta);
    journal_append(*b, rec, nullptr);
    hot_drop(b->name, tc->key);
    it->second = tc->meta;
    invalidate_siblings(tc->bname, tc->key, std::move(finish));
}

// ─── A version's bytes stored another way ───────────────────────────────────

void object_store::open_tmp(std::string_view bucket_name, std::function<void(int, std::string)> cb)
{
    open_tmp_named(bucket_name, tmp_name(), std::move(cb));
}

void object_store::open_apply_journal(std::string_view bucket_name, std::string_view key,
                                      std::function<void(int, std::string)> cb)
{
    const std::string name = tmp_name();
    open_tmp_named(bucket_name,
                   std::to_string(owner_of(bucket_name, key)) + std::string(apply_infix) + name.substr(name.find('.') + 1),
                   std::move(cb));
}

void object_store::open_durable_journal(std::string_view bucket_name, std::string_view key,
                                        std::function<void(int, std::string)> cb)
{
    const std::string name = tmp_name();
    open_tmp_named(bucket_name,
                   std::to_string(owner_of(bucket_name, key)) + std::string(durable_infix) + name.substr(name.find('.') + 1),
                   std::move(cb));
}

// ─── Durable journals ───────────────────────────────────────────────────────

void object_store::durable_mark(std::string_view bucket, std::string_view key, std::string journal, durable_maker live)
{
    const std::string k = std::string(bucket) + '\0' + std::string(key);
    durable_entry& e = m_durable[k];
    e.journal = std::move(journal);
    e.live = std::move(live);
    // A descriptor kept for the next GET reads the version before.
    kept_drop(bucket, key);
    hot_drop(bucket, key);
}

void object_store::durable_unmark(std::string_view bucket, std::string_view key)
{
    const auto it = m_durable.find(std::string(bucket) + '\0' + std::string(key));
    if (it == m_durable.end())
        return;
    auto waiters = std::move(it->second.waiters);
    m_durable.erase(it);
    kept_drop(bucket, key);
    hot_drop(bucket, key);
    for (auto& w : waiters)
        w();
}

void object_store::durable_orphan(std::string_view bucket, std::string_view key)
{
    const auto it = m_durable.find(std::string(bucket) + '\0' + std::string(key));
    if (it == m_durable.end())
        return;
    it->second.live = nullptr;
    // Made now, not at the next read: whoever lists or reads the key meanwhile is held, not told the old size.
    if (!it->second.making)
        durable_hold(bucket, key, [] {});
}

void object_store::durable_settle()
{
    std::vector<std::string> keys;
    for (const auto& [k, e] : m_durable)
        if (!e.live && !e.making)
            keys.push_back(k);
    for (const std::string& k : keys)
    {
        const size_t z = k.find('\0');
        durable_hold(std::string_view(k).substr(0, z), std::string_view(k).substr(z + 1), [] {});
    }
}

bool object_store::durable_hold(std::string_view bucket, std::string_view key, std::function<void()> then)
{
    if (m_durable.empty())
        return false;
    const std::string k = std::string(bucket) + '\0' + std::string(key);
    const auto it = m_durable.find(k);
    if (it == m_durable.end())
        return false;
    durable_entry& e = it->second;
    ++m_durable_held;
    e.waiters.push_back(std::move(then));
    if (e.making)
        return true;
    e.making = true;
    if (e.live)
    {
        auto live = e.live;
        live([this, k]() { durable_made(k); });
    }
    else
        durable_rebuild(std::string(bucket), std::string(key), e.journal, [this, k]() { durable_made(k); });
    return true;
}

void object_store::durable_made(const std::string& k)
{
    // Unmarked once the version was committed, whoever waited already gone on; still here, it was not made (a failed
    // commit): they go on with the version there is, and the next read asks again.
    const auto it = m_durable.find(k);
    if (it == m_durable.end())
        return;
    it->second.making = false;
    auto waiters = std::move(it->second.waiters);
    it->second.waiters.clear();
    for (auto& w : waiters)
        w();
}

namespace
{

struct durable_work
{
    int data_fd{-1}, tmp_fd{-1}, fd{-1};
    std::string rel, journal, key;
    uint64_t now_ms{0};
    object_meta meta;
    std::string base_etag;
    bool stale{false};
    int64_t result{0};
};

// The version the journal says, built in `w.fd` (a file of the bucket's tmp/): the object's bytes it was written over,
// its records in their order, the parts digested, the header with the slot fields the file had; synced. `stale` where
// the journal is not sound or the file is no longer the version it was written over.
void durable_build(durable_work& w)
{
    const int jfd = ::openat(w.tmp_fd, w.journal.c_str(), O_RDONLY | O_CLOEXEC);
    durable_journal j;
    if (jfd < 0 || !read_durable_journal(jfd, j) || j.key != w.key)
    {
        if (jfd >= 0)
            ::close(jfd);
        w.stale = true;
        return;
    }
    const int ofd = ::openat(w.data_fd, w.rel.c_str(), O_RDONLY | O_CLOEXEC);
    struct stat st{};
    std::string head(64 * 1024, '\0');
    const ssize_t hn = ofd >= 0 ? ::pread(ofd, head.data(), head.size(), 0) : -1;
    decoded_header d;
    if (hn > 0)
    {
        head.resize(static_cast<size_t>(hn));
        d = decode_object_header(head);
    }
    if (ofd < 0 || ::fstat(ofd, &st) != 0 || static_cast<uint64_t>(st.st_ino) != j.ino ||
        static_cast<uint64_t>(st.st_dev) != j.dev || d.status != header_status::ok || d.key != w.key ||
        !same_version(d.meta, j.base) || d.header_len != j.data_off)
    {
        if (ofd >= 0)
            ::close(ofd);
        ::close(jfd);
        w.stale = true;
        return;
    }
    const uint64_t at = j.data_off;
    w.base_etag = j.base.etag();
    uint64_t size = j.base.size;
    for (const durable_record& r : j.records)
        size = std::max(size, r.kind == 'S' ? r.off : r.off + r.len);
    // The object's holes stay holes in the file its journal is replayed into.
    const auto copy = [](int from, uint64_t src, int to, uint64_t dst, uint64_t len)
    {
        return copy_keeping_holes(from, src, to, dst, len) == 0;
    };
    bool good = copy(ofd, at, w.fd, at, j.base.size);
    for (const durable_record& r : j.records)
        if (good && r.kind == 'W')
            good = copy(jfd, r.at, w.fd, at + r.off, r.len);
    good = good && ::ftruncate(w.fd, static_cast<off_t>(at + size)) == 0;
    ::close(ofd);
    ::close(jfd);
    if (!good)
    {
        w.result = -EIO;
        return;
    }
    // The drive's ETag of the bytes as they are now: each part's MD5 and CRC64NVME.
    const uint64_t part = drive_part_size(size);
    std::vector<part_digest> parts;
    std::string buf(1u << 20, '\0');
    for (uint64_t p = 0; p < drive_part_count(size, part); ++p)
    {
        md5_stream m;
        uint64_t c64 = 0;
        for (uint64_t off = p * part, end = std::min(size, (p + 1) * part); off < end;)
        {
            const size_t n = static_cast<size_t>(std::min<uint64_t>(buf.size(), end - off));
            if (::pread(w.fd, buf.data(), n, static_cast<off_t>(at + off)) != static_cast<ssize_t>(n))
            {
                w.result = -EIO;
                return;
            }
            m.update(buf.data(), n);
            c64 = crc::crc64nvme(buf.data(), n, c64);
            off += n;
        }
        parts.push_back({m.finish(), c64});
    }
    w.meta = j.base;
    set_drive_meta(w.meta, size, part, parts);
    w.meta.mtime_ms = static_cast<int64_t>(w.now_ms);
    erase_if(w.meta.extra, [](const auto& e) { return e.first == mtime_extra; });
    bool carried = true;
    const std::string header = encode_object_header_carrying(w.key, w.meta, slot_fields_to_carry(d), carried, at);
    if (header.size() != at)
    {
        w.result = -E2BIG;
        return;
    }
    w.result = ::pwrite(w.fd, header.data(), header.size(), 0) == static_cast<ssize_t>(header.size()) && ::fdatasync(w.fd) == 0
                   ? 0
                   : -errno;
}

}   // namespace

void object_store::durable_rebuild(const std::string& bucket_name, const std::string& key, const std::string& journal,
                                   std::function<void()> done)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->closing || !m_hash)
    {
        done();
        return;
    }
    open_tmp(bucket_name, [this, bucket_name, key, journal, done](int fd, std::string name)
    {
        bucket* bp = find_bucket(bucket_name);
        if (fd < 0 || !bp)
        {
            if (fd >= 0)
            {
                ::close(fd);
                drop_tmp(bucket_name, name);
            }
            done();
            return;
        }
        auto w = std::make_shared<durable_work>();
        w->data_fd = bp->data_fd;
        w->tmp_fd = bp->tmp_fd;
        w->fd = fd;
        w->rel = object_rel_path(key);
        w->journal = journal;
        w->key = key;
        w->now_ms = now_ms();
        const uint32_t lane = m_hash->next_lane();
        auto alive = m_alive;
        m_hash->submit(lane, [w]() { durable_build(*w); }, [this, alive, w, bucket_name, key, name, done]()
        {
            if (!*alive)
                return;
            ::close(w->fd);
            const int tmpdir = tmp_dir_fd(bucket_name);
            if (w->stale)
            {
                drop_tmp(bucket_name, name);
                if (tmpdir >= 0 && ::unlinkat(tmpdir, w->journal.c_str(), 0) != 0) {}
                LOG_INFO(("storage: the durable journal of " + bucket_name + "/" + key +
                          " is not of the version there; removed").c_str());
                durable_unmark(bucket_name, key);
                done();
                return;
            }
            if (w->result < 0)
            {
                drop_tmp(bucket_name, name);
                LOG_WARN(("storage: the version of " + bucket_name + "/" + key + " its durable journal says could not be made (" +
                          std::string(std::strerror(static_cast<int>(-w->result))) + "); it is tried again at its next read").c_str());
                done();
                return;
            }
            commit_request rq;
            rq.bucket   = bucket_name;
            rq.key      = key;
            rq.tmp_name = name;
            rq.meta     = w->meta;
            // Over the version the journal was written over alone: a PUT of the key since is not written over.
            rq.cond.if_match = w->base_etag;
            commit(std::move(rq), [this, bucket_name, key, w, done](put_result pr)
            {
                if (pr.status == st::ok || pr.status == st::precondition_failed || pr.status == st::no_such_key)
                {
                    if (const int td = tmp_dir_fd(bucket_name); td >= 0 && ::unlinkat(td, w->journal.c_str(), 0) != 0) {}
                    LOG_INFO(("storage: " + bucket_name + "/" + key + (pr.status == st::ok ? " made from its durable journal"
                              : ": its durable journal is of a version a later put replaced; removed")).c_str());
                    durable_unmark(bucket_name, key);
                }
                else
                    LOG_WARN(("storage: the version of " + bucket_name + "/" + key +
                              " its durable journal says was not committed; it is tried again at its next read").c_str());
                done();
            });
        });
    });
}

int object_store::bucket_dir_fd(std::string_view bucket_name) const
{
    const bucket* b = find_bucket(bucket_name);
    return !b || b->closing ? -1 : b->dir_fd;
}

int object_store::tmp_dir_fd(std::string_view bucket_name) const
{
    const bucket* b = find_bucket(bucket_name);
    return !b || b->closing ? -1 : b->tmp_fd;
}

void object_store::open_tmp_named(std::string_view bucket_name, std::string name,
                                  std::function<void(int, std::string)> cb)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
    {
        cb(-1, {});
        return;
    }
    ++b->active_ops;
    ++m_inflight;
    auto alive = m_alive;
    const bool q = m_io->openat(b->tmp_fd, name, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600,
        [this, alive, bname = std::string(bucket_name), name, cb](int64_t r)
        {
            if (!*alive)
                return;
            if (r < 0)
            {
                drop_tmp(bname, {});
                cb(-1, {});
                return;
            }
            cb(static_cast<int>(r), name);
        });
    if (!q)
    {
        drop_tmp(bucket_name, {});
        cb(-1, {});
    }
}

void object_store::drop_tmp(std::string_view bucket_name, const std::string& name)
{
    --m_inflight;
    bucket* b = find_bucket(bucket_name);
    if (!b)
        return;
    --b->active_ops;
    if (!name.empty() && !m_io->unlinkat(b->tmp_fd, name, 0, [](int64_t) {})) {}
}

void object_store::replace_body(std::string bucket_name, std::string key, std::string version_id, object_meta was,
                                object_meta now, std::string tmp, std::function<void(st)> cb)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->closing || !owns(bucket_name, key) || !versioning_settled(*b))
    {
        drop_tmp(bucket_name, tmp);
        cb(b ? st::unavailable : st::no_such_bucket);
        return;
    }
    auto tc        = std::make_shared<tag_change>();
    tc->alive      = m_alive;
    tc->bname      = bucket_name;
    tc->key        = std::move(key);
    tc->version_id = std::move(version_id);
    tc->meta       = std::move(now);
    tc->cb         = [cb](st s, std::string) { cb(s); };
    // The hold open_tmp took is the one tags_written lets go of.
    auto body = [this, tc, was = std::move(was), tmp]()
    {
        bucket* bp = find_bucket(tc->bname);
        if (!bp)
        {
            tags_written(tc, st::no_such_bucket, false);
            return;
        }
        const auto latest = bp->objects.find(tc->key);
        const object_meta* found = latest == bp->objects.end() ? nullptr : &latest->second;
        if (!tc->version_id.empty())
        {
            found = find_version(tc->bname, tc->key, tc->version_id);
            tc->noncurrent = found && (latest == bp->objects.end() || &latest->second != found);
        }
        // Under the key's lane the index is the file, so a version it still has as it was is the one rewritten.
        if (!found || !(*found == was))
        {
            if (!m_io->unlinkat(bp->tmp_fd, tmp, 0, [](int64_t) {})) {}
            tags_written(tc, st::precondition_failed, false);
            return;
        }
        if (has_version(*found) || bp->vstate != versioning::off)
            tc->changed_id = version_of(*found).id;
        tc->rel = tc->noncurrent ? version_rel_path(tc->key, tc->changed_id) : object_rel_path(tc->key);
        const int data_dir = tc->noncurrent ? bp->dir_fd : bp->data_fd;
        auto leaf    = std::make_shared<int>(-1);
        auto renamed = std::make_shared<bool>(false);
        auto ch      = std::make_shared<disk_chain>(m_alive);
        ch->then([this, tmp_dir = bp->tmp_fd, tmp, data_dir, rel = tc->rel, renamed](file_io::done d)
        {
            return m_io->renameat(tmp_dir, tmp, data_dir, rel, [renamed, d](int64_t r)
            {
                *renamed = r >= 0;
                d(r);
            });
        });
        ch->then([this, data_dir, dir = tc->rel.substr(0, tc->rel.rfind('/')), leaf](file_io::done d)
        {
            return m_io->openat(data_dir, dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, [leaf, d](int64_t r)
            {
                if (r >= 0)
                    *leaf = static_cast<int>(r);
                d(r);
            });
        });
        ch->then([this, leaf](file_io::done d) { return m_io->sync(*leaf, false, std::move(d)); });
        ch->run([this, tc, tmp, leaf, renamed](int64_t r)
        {
            if (*leaf >= 0)
                m_loop->close_fd(*leaf);
            if (!*renamed)
                if (bucket* bq = find_bucket(tc->bname))
                    if (!m_io->unlinkat(bq->tmp_fd, tmp, 0, [](int64_t) {})) {}
            if (r >= 0)
                ++m_totals.fsyncs;
            // Renamed into place, the file holds the new layout whether or not its directory's sync then failed.
            tags_written(tc, r < 0 ? errno_status(r) : st::ok, *renamed);
        });
    };
    // A body is replaced where its object lies, so a record is written out to a file of its own first.
    lane_enter(*b, tc->key, [this, tc, body, tmp = std::move(tmp)]()
    {
        as_file(tc->bname, tc->key, [this, tc, body, tmp](st s)
        {
            if (!*tc->alive)
                return;
            if (s == st::ok)
            {
                body();
                return;
            }
            if (bucket* bq = find_bucket(tc->bname))
                if (!m_io->unlinkat(bq->tmp_fd, tmp, 0, [](int64_t) {})) {}
            tags_written(tc, s, false);
        });
    });
}

// ─── Reading an object ──────────────────────────────────────────────────────

void object_store::open_object(std::string_view bucket_name, std::string_view key_sv,
                               size_t prefetch, std::function<void(open_result)> cb, bool keep)
{
    if (!m_durable.empty() &&
        durable_hold(bucket_name, key_sv,
                     [this, b = std::string(bucket_name), k = std::string(key_sv), prefetch, cb, keep]() mutable
        {
            open_object_now(b, k, prefetch, std::move(cb), keep);
        }))
        return;
    open_object_now(bucket_name, key_sv, prefetch, std::move(cb), keep);
}

void object_store::open_object_own(std::string_view bucket_name, std::string_view key_sv, size_t prefetch,
                                   std::function<void(open_result)> cb)
{
    open_object_now(bucket_name, key_sv, prefetch, std::move(cb));
}

void object_store::open_object_now(std::string_view bucket_name, std::string_view key_sv, size_t prefetch,
                                   std::function<void(open_result)> cb, bool keep)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
    {
        cb({st::no_such_bucket, -1, {}, 0, {}});
        return;
    }
    if (!b->seg_at.empty())
        if (const auto it = b->seg_at.find(key_sv); it != b->seg_at.end())
        {
            open_seg(*b, it->first, it->second, prefetch, std::move(cb));
            return;
        }
    // Another shard's key: where its record was read before, while its owner has not dropped it, else its file.
    if (m_peers && m_opts.nshards > 1 && !owns(bucket_name, key_sv))
    {
        const uint64_t epoch = keep ? m_drop_epoch : unkept_epoch;
        if (!m_foreign_at.empty())
            if (const auto it = m_foreign_at.find(hot_id(bucket_name, key_sv)); it != m_foreign_at.end())
            {
                std::shared_ptr<seg_file> f = it->second.file.lock();
                if (f && now_ms() - f->opened_ms < seg_file_ms)
                {
                    read_seg_file(std::move(f), std::string(key_sv), it->second.pos, it->second.len, prefetch,
                        [this, alive = m_alive, bn = std::string(bucket_name), k = std::string(key_sv), prefetch, epoch,
                         cb = std::move(cb)](bool ok, open_result o) mutable
                        {
                            if (!*alive)
                                return;
                            if (ok)
                            {
                                cb(std::move(o));
                                return;
                            }
                            // Only the place is wrong; the entry stays as the owner's hold, which only its drop ends.
                            if (const auto at = m_foreign_at.find(hot_id(bn, k)); at != m_foreign_at.end())
                                at->second.file.reset();
                            open_foreign(std::move(bn), std::move(k), prefetch, epoch, std::move(cb));
                        });
                    return;
                }
                // A file too old to read through is opened again, and the place found there is kept without a new hold.
            }
        open_foreign(std::string(bucket_name), std::string(key_sv), prefetch, epoch, std::move(cb));
        return;
    }
    open_file(b->data_fd, object_rel_path(key_sv), std::string(key_sv), prefetch, std::move(cb));
}

struct object_store::open_file_state
{
    std::string key;
    std::function<void(open_result)> cb;
    // Taken from the thread's kept buffers and given back, so a header read neither allocates nor zeroes 64 KiB.
    std::string buf;
    size_t prefetch{0};
    int fd{-1};
    ~open_file_state() { spare::give_back(std::move(buf)); }

    // `n` bytes of room whose old contents the read overwrites.
    void room(size_t n)
    {
        spare::take(buf, std::max(n, kept_read));
        buf.reserve(std::max(n, kept_read));
        socketley::string_room(buf, n);
    }
    // The size the thread's kept buffers come in, which covers the header and the largest object read whole.
    static constexpr size_t kept_read = 64u << 10;
};

void object_store::open_file(int dir_fd, std::string rel, std::string key, size_t prefetch,
                             std::function<void(open_result)> cb)
{
    auto s = std::make_shared<open_file_state>();
    s->key = std::move(key);
    s->cb = std::move(cb);
    s->prefetch = prefetch;
    auto alive = m_alive;
    const bool q = m_io->openat(dir_fd, std::move(rel), O_RDONLY, 0, [this, alive, s](int64_t r)
    {
        if (!*alive)
            return;
        if (r < 0)
        {
            s->cb({r == -ENOENT ? st::no_such_key : st::io_error, -1, {}, 0, {}});
            return;
        }
        s->fd = static_cast<int>(r);
        s->room(object_header_align + s->prefetch);
        open_file_read(s, s->buf.size());
    });
    if (!q)
        s->cb({st::io_error, -1, {}, 0, {}});
}

void object_store::open_file_read(const std::shared_ptr<open_file_state>& s, size_t want)
{
    auto alive = m_alive;
    const int fd = s->fd;
    const bool q = m_io->pread(fd, s->buf.data(), static_cast<uint32_t>(want), 0, [this, alive, s](int64_t n)
    {
        if (!*alive)
            return;
        const int fd = s->fd;
        if (n < 0)
        {
            m_loop->close_fd(fd);
            s->cb({st::io_error, -1, {}, 0, {}});
            return;
        }
        const std::string_view got(s->buf.data(), static_cast<size_t>(n));
        decoded_header d = decode_object_header(got);
        if (d.status == header_status::need_more && d.need > got.size() && d.need <= 64 * 1024)
        {
            s->room(d.need);
            open_file_read(s, d.need);
            return;
        }
        if (d.status != header_status::ok)
        {
            LOG_WARN(("storage: the header of the object \"" + s->key + "\" cannot be read").c_str());
            m_loop->close_fd(fd);
            s->cb({st::io_error, -1, {}, 0, {}});
            return;
        }
        // A file being renamed away is still the old key's until the rename removes that.
        if (d.key != s->key && d.moved_from != s->key)
        {
            // Two keys of one hash, which is the case the key in the header is there to tell apart.
            m_loop->close_fd(fd);
            s->cb({st::no_such_key, -1, {}, 0, {}});
            return;
        }
        if (is_delete_marker(d.meta))
        {
            m_loop->close_fd(fd);
            s->cb({st::no_such_key, -1, std::move(d.meta), 0, {}, true});
            return;
        }
        open_result out;
        out.status   = st::ok;
        out.fd       = fd;
        out.data_off = d.header_len;
        out.fs       = std::move(d.fs);
        if (got.size() > d.header_len && s->prefetch)
        {
            const size_t have = got.size() - d.header_len;
            out.prefetch = std::string(got.substr(d.header_len,
                std::min<uint64_t>({have, s->prefetch, stored_size(d.meta)})));
        }
        out.meta = std::move(d.meta);
        s->cb(std::move(out));
    });
    if (!q)
    {
        m_loop->close_fd(fd);
        s->cb({st::io_error, -1, {}, 0, {}});
    }
}

// ─── Starting a write ───────────────────────────────────────────────────────

std::shared_ptr<put_op> object_store::begin_put(std::string_view bucket_name, std::string_view key,
                                                object_meta meta, uint64_t expected,
                                                bool size_known, st& why, bool plain, const sse_seal_spec* seal,
                                                bool whole, bool wide)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
    {
        why = st::no_such_bucket;
        return nullptr;
    }
    if (const st bad = key_name_status(key); bad != st::ok)
    {
        why = bad;
        return nullptr;
    }
    // Tags have limits of their own, checked where they are parsed.
    size_t meta_bytes = meta.content_type.size() + checksum_meta_bytes(meta);
    for (const auto& [n, v] : meta.extra)
        if (n != tags_extra)
            meta_bytes += n.size() + v.size();
    if (meta_bytes > max_meta_bytes)
    {
        why = st::metadata_too_large;
        return nullptr;
    }
    const uint64_t limit = whole ? m_opts.max_object_bytes : m_opts.max_put_bytes;
    if (size_known && expected > limit)
    {
        why = st::too_large;
        return nullptr;
    }
    if (m_opts.max_bytes && size_known &&
        m_totals.bytes + m_reserved + expected > quota())
    {
        why = st::storage_full;
        return nullptr;
    }
    // A body a quota will refuse is refused before it is read, where this shard knows the key; the owner judges again.
    if (size_known && owns(bucket_name, key))
    {
        const auto old = b->objects.find(key);
        const bool keeps_old = versioned(*b, std::string(key));
        const uint64_t held = old == b->objects.end() || keeps_old ? 0 : old->second.size;
        if (const st q = quota_room(*b, expected, held, old == b->objects.end() || keeps_old); q != st::ok)
        {
            why = q;
            return nullptr;
        }
    }
    std::shared_ptr<put_op> op(new put_op);
    op->m_limit = limit;
    op->begin(this, std::string(bucket_name), std::string(key), std::move(meta), expected, size_known, plain, seal,
              wide && size_known && expected >= wide_slots_from_bytes);
    why = st::ok;
    return op;
}

// ─── Copying ────────────────────────────────────────────────────────────────

namespace
{

struct copy_state
{
    std::string dst_bucket;
    std::string dst_key;
    std::string tmp;
    object_meta meta;
    int         src_fd{-1};
    int         dst_fd{-1};
    size_t      src_off{0};
    size_t      hdr_len{0};
    uint64_t    copied{0};
    uint64_t    reserved{0};
    std::string buf;
    // The ETag, the checksum or both are taken from the bytes, and the header written again with them.
    bool        rehash{false};
    bool        new_md5{false};
    md5_stream  digest;
    checksum_algo algo{checksum_algo::none};
    std::unique_ptr<checksum_stream> ck;
    std::string header;
    change_origin who;
    bool        keep_parts{false};
    std::function<void(put_result)> cb;
};

}   // namespace

void object_store::copy(std::string_view src_bucket, std::string_view src_key, std::string src_version,
                        std::string_view dst_bucket, std::string_view dst_key, object_meta meta, checksum_algo algo,
                        std::function<void(put_result)> cb, change_origin who, copy_as as)
{
    const bool same_file = as == copy_as::same_file;
    bucket* sb = find_bucket(src_bucket);
    bucket* db = find_bucket(dst_bucket);
    if (!sb || sb->closing || !db || db->closing)
    {
        cb({st::no_such_bucket, meta});
        return;
    }
    if (const st bad = key_name_status(dst_key); bad != st::ok)
    {
        cb({bad, meta});
        return;
    }

    auto cs = std::make_shared<copy_state>();
    cs->dst_bucket = std::string(dst_bucket);
    cs->dst_key    = std::string(dst_key);
    cs->meta       = std::move(meta);
    cs->cb         = std::move(cb);
    cs->who        = std::move(who);
    cs->algo       = algo;
    cs->keep_parts = as != copy_as::object;
    // The copy is a new object, whose version only its owner gives, and a new file with an id of its own -- or the
    // file renamed, the id it had.
    clear_version_extra(cs->meta);
    if (!same_file)
        erase_if(cs->meta.extra, [](const auto& e) { return e.first == file_id_extra || e.first == file_gen_extra; });
    ++db->active_ops;
    ++m_inflight;

    auto alive = m_alive;
    // The one exit, which gives back everything the copy held.
    auto finish = std::make_shared<std::function<void(put_result)>>();
    *finish = [this, alive, cs](put_result r)
    {
        if (!*alive)
            return;
        if (cs->src_fd >= 0)
            m_loop->close_fd(cs->src_fd);
        if (cs->dst_fd >= 0)
            m_loop->close_fd(cs->dst_fd);
        m_reserved -= cs->reserved;
        if (bucket* bp = find_bucket(cs->dst_bucket))
        {
            --bp->active_ops;
            if (r.status != st::ok && !cs->tmp.empty())
                if (!m_io->unlinkat(bp->tmp_fd, cs->tmp, 0, [](int64_t) {})) {}
        }
        --m_inflight;
        auto cb2 = std::move(cs->cb);
        cb2(std::move(r));
    };

    auto opened = [this, alive, cs, finish](open_result o)
        {
            if (!*alive)
                return;
            if (o.status != st::ok)
            {
                (*finish)({o.status, cs->meta});
                return;
            }
            // The source's own header is the size, because a key another shard
            // owns is not in this shard's memory.
            cs->src_fd  = o.fd;
            cs->src_off = o.data_off;
            // Its bytes would be copied sealed or compressed under a header that no longer says how, which the caller
            // opens instead.
            if (is_encrypted(o.meta) || is_compressed(o.meta) || is_tiered(o.meta))
            {
                LOG_WARN(("storage: a byte copy of the encrypted or compressed object \"" + cs->dst_key + "\" was refused").c_str());
                (*finish)({st::io_error, cs->meta});
                return;
            }
            if (m_opts.max_bytes && m_totals.bytes + m_reserved + o.meta.size > quota())
            {
                (*finish)({st::storage_full, cs->meta});
                return;
            }
            cs->meta.size = o.meta.size;
            cs->reserved  = o.meta.size;
            m_reserved += o.meta.size;
            // A copy is one part, as in S3, so a multipart source's ETag is replaced by the MD5 of its bytes -- but a
            // drive's, which keeps the source's parts, their layout and checksums, when the checksum asked is none or the
            // source's own (a copy takes its source's algorithm by default).
            const bool keep = cs->keep_parts && o.meta.parts != 0 &&
                              (cs->algo == checksum_algo::none || cs->algo == o.meta.checksum.algo);
            cs->meta.md5    = o.meta.md5;
            cs->meta.parts  = keep ? o.meta.parts : 0;
            cs->new_md5     = !keep && o.meta.parts != 0;
            clear_part_layout(cs->meta);
            if (keep)
            {
                erase_if(cs->meta.extra, [](const auto& e) { return is_checksum_header(e.first); });
                for (const auto& e : o.meta.extra)
                    if (e.first == part_sizes_extra || e.first == part_numbers_extra ||
                        e.first == part_checksums_extra || e.first == part_layout_extra || is_checksum_header(e.first))
                        cs->meta.extra.push_back(e);
                cs->meta.checksum = o.meta.checksum;
            }
            // Its checksum is of its whole bytes too, which the source's header is the one to say it has.
            else if (copy_checksum(cs->meta, o.meta, cs->algo))
                cs->ck = std::make_unique<checksum_stream>(cs->algo);
            cs->rehash = cs->new_md5 || cs->ck;
            cs->meta.mtime_ms = static_cast<int64_t>(now_ms());

            bucket* bp = find_bucket(cs->dst_bucket);
            if (!bp)
            {
                (*finish)({st::no_such_bucket, cs->meta});
                return;
            }
            cs->tmp = tmp_name();
            const bool q = m_io->openat(bp->tmp_fd, cs->tmp, O_WRONLY | O_CREAT | O_EXCL, 0600,
                [this, alive, cs, finish](int64_t tfd)
                {
                    if (!*alive)
                        return;
                    if (tfd < 0)
                    {
                        cs->tmp.clear();
                        (*finish)({errno_status(tfd), cs->meta});
                        return;
                    }
                    cs->dst_fd = static_cast<int>(tfd);
                    // A large copy's header with wide slots (object_format.h); the one written after the body is
                    // as long.
                    auto header = std::make_shared<std::string>(encode_object_header(
                        cs->dst_key, cs->meta,
                        cs->meta.size >= wide_slots_from_bytes ? wide_header_len(cs->dst_key, cs->meta) : 0));
                    cs->hdr_len = header->size();

                    // Header first, then the body a megabyte at a time: the
                    // source is read into one buffer and written from it, so
                    // a copy of any size holds one megabyte.
                    auto pump = std::make_shared<std::function<void()>>();
                    std::weak_ptr<std::function<void()>> wpump = pump;
                    *pump = [this, alive, cs, finish, wpump]()
                    {
                        auto self = wpump.lock();
                        if (cs->copied >= cs->meta.size && cs->rehash)
                        {
                            cs->rehash = false;
                            if (cs->new_md5)
                                cs->meta.md5 = cs->digest.finish();
                            if (cs->ck)
                                set_checksum(cs->meta, cs->algo, cs->ck->peek_raw());
                            cs->header = encode_object_header(cs->dst_key, cs->meta, cs->hdr_len);
                            const bool qh = cs->header.size() == cs->hdr_len &&
                                m_io->pwrite(cs->dst_fd, cs->header.data(), static_cast<uint32_t>(cs->header.size()), 0,
                                    [alive, cs, finish, self](int64_t rh)
                                    {
                                        if (!*alive)
                                            return;
                                        if (rh < 0)
                                        {
                                            (*finish)({errno_status(rh), cs->meta});
                                            return;
                                        }
                                        (*self)();
                                    });
                            if (!qh)
                                (*finish)({st::io_error, cs->meta});
                            return;
                        }
                        if (cs->copied >= cs->meta.size)
                        {
                            const bool qs = m_io->sync(cs->dst_fd, true,
                                [this, alive, cs, finish](int64_t rs)
                                {
                                    if (!*alive)
                                        return;
                                    ++m_totals.fsyncs;
                                    if (rs < 0)
                                    {
                                        (*finish)({errno_status(rs), cs->meta});
                                        return;
                                    }
                                    commit_request cr;
                                    cr.bucket   = cs->dst_bucket;
                                    cr.key      = cs->dst_key;
                                    cr.tmp_name = cs->tmp;
                                    cr.meta     = cs->meta;
                                    cr.cause    = change_cause::copy;
                                    cr.who      = cs->who;
                                    commit(std::move(cr),
                                        [this, alive, cs, finish](put_result pr)
                                        {
                                            if (!*alive)
                                                return;
                                            // Committed, so the temporary name
                                            // is gone and must not be unlinked.
                                            if (pr.status == st::ok || pr.status == st::io_error)
                                                cs->tmp.clear();
                                            (*finish)(std::move(pr));
                                        });
                                });
                            if (!qs)
                                (*finish)({st::io_error, cs->meta});
                            return;
                        }
                        const uint64_t left = cs->meta.size - cs->copied;
                        const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(left, 1u << 20));
                        cs->buf.resize(n);
                        const bool qr = m_io->pread(cs->src_fd, cs->buf.data(), n,
                                                    cs->src_off + cs->copied,
                            [this, alive, cs, finish, self](int64_t rn)
                            {
                                if (!*alive)
                                    return;
                                if (rn <= 0)
                                {
                                    (*finish)({st::io_error, cs->meta});
                                    return;
                                }
                                const bool qw = m_io->pwrite(cs->dst_fd, cs->buf.data(),
                                                             static_cast<uint32_t>(rn),
                                                             cs->hdr_len + cs->copied,
                                    [this, alive, cs, finish, self, rn](int64_t rw)
                                    {
                                        if (!*alive)
                                            return;
                                        if (rw < 0)
                                        {
                                            (*finish)({errno_status(rw), cs->meta});
                                            return;
                                        }
                                        if (rw != rn)
                                        {
                                            (*finish)({st::io_error, cs->meta});
                                            return;
                                        }
                                        if (cs->new_md5)
                                            cs->digest.update(cs->buf.data(), static_cast<size_t>(rn));
                                        if (cs->ck)
                                            cs->ck->update(cs->buf.data(), static_cast<size_t>(rn));
                                        cs->copied += static_cast<uint64_t>(rn);
                                        if (self)
                                            (*self)();
                                    });
                                if (!qw)
                                    (*finish)({st::io_error, cs->meta});
                            });
                        if (!qr)
                            (*finish)({st::io_error, cs->meta});
                    };

                    // A body whose digests are the source's own goes through the file system where it can: cloned
                    // whole (both data offsets are whole blocks, header_len a multiple of object_header_align, and
                    // the range ends at the source's end), else copied in the kernel 64 MiB at a time, else, or from
                    // where either stopped, through the pump. A body that is hashed anew is read by the pump anyway.
                    const auto body = [this, alive, cs, finish, pump]()
                    {
                        hash_pool* pool = cs->rehash || !m_blocking ? nullptr : m_blocking();
                        if (!pool || cs->meta.size == 0)
                        {
                            if (cs->meta.size)
                                ++m_totals.copies_pumped;
                            (*pump)();
                            return;
                        }
                        struct by_kernel
                        {
                            bool     cloned{false};
                            uint64_t done{0};
                            int      err{0};
                        };
                        auto k = std::make_shared<by_kernel>();
                        const int src = cs->src_fd, dst = cs->dst_fd;
                        const uint64_t src_off = cs->src_off, dst_off = cs->hdr_len, n = cs->meta.size;
                        // Behind as many copies as the blocking thread has waiting already, a copy is pumped on the
                        // ring instead: it never waits a queue's length for the kernel to copy it (H6's cap).
                        const bool taken = pool->try_submit(0, blocking_copies_max, [k, src, dst, src_off, dst_off, n]()
                        {
                            struct file_clone_range r{};
                            r.src_fd      = src;
                            r.src_offset  = src_off;
                            r.src_length  = n;
                            r.dest_offset = dst_off;
                            if (::ioctl(dst, FICLONERANGE, &r) == 0)
                            {
                                k->cloned = true;
                                k->done   = n;
                                return;
                            }
                            // A sparse object's copy keeps its holes; one that failed is pumped from its start.
                            k->err = copy_keeping_holes(src, src_off, dst, dst_off, n);
                            if (k->err == 0)
                                k->done = n;
                        }, [this, alive, cs, finish, pump, k]()
                        {
                            if (!*alive)
                                return;
                            if (k->err == ENOSPC || k->err == EDQUOT)
                            {
                                (*finish)({st::storage_full, cs->meta});
                                return;
                            }
                            if (k->cloned)
                                ++m_totals.copies_cloned;
                            else if (k->done == cs->meta.size)
                                ++m_totals.copies_ranged;
                            else
                                ++m_totals.copies_pumped;
                            // What the kernel copied is on the file; the pump goes on from there, or straight to the
                            // sync and the commit when it was all.
                            cs->copied = k->done;
                            (*pump)();
                        });
                        if (!taken)
                        {
                            ++m_totals.copies_pumped;
                            (*pump)();
                        }
                    };
                    const bool qh = m_io->pwrite(cs->dst_fd, header->data(),
                                                 static_cast<uint32_t>(header->size()), 0,
                        [alive, cs, finish, header, body](int64_t rh)
                        {
                            if (!*alive)
                                return;
                            if (rh < 0)
                            {
                                (*finish)({errno_status(rh), cs->meta});
                                return;
                            }
                            body();
                        });
                    if (!qh)
                        (*finish)({st::io_error, cs->meta});
                });
            if (!q)
            {
                cs->tmp.clear();
                (*finish)({st::io_error, cs->meta});
            }
        };
    if (src_version.empty())
        open_object(src_bucket, src_key, 0, std::move(opened));
    else
        open_version(src_bucket, src_key, std::move(src_version), 0, std::move(opened));
}

// ─── Buckets ────────────────────────────────────────────────────────────────

namespace
{

struct create_state
{
    std::string name;
    int         stage{0};
    int         fd{-1};
    // The bucket's directory and its data/ directory, held from their opening to the bucket or to a failure.
    int         dir_fd{-1};
    int         data_fd{-1};
    int64_t     created_ms{0};
    std::string owner;
    // The next of the 256 object directories to make; 256 when they are all there.
    int         fan{256};
    // Taken up from shard 0 rather than made here.
    bool        adopt{false};
    std::string text;
    std::function<void(st)> cb;
};

}   // namespace

void object_store::create_bucket(std::string name, std::string owner, std::function<void(st)> cb, int64_t created_ms)
{
    create_bucket_impl(std::move(name), false, created_ms, std::move(owner), std::move(cb));
}

void object_store::adopt_bucket(std::string name, int64_t created_ms, std::string owner, std::function<void(st)> cb)
{
    create_bucket_impl(std::move(name), true, created_ms, std::move(owner), std::move(cb));
}

std::string_view object_store::bucket_owner(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b ? std::string_view(b->owner) : std::string_view{};
}

int64_t object_store::bucket_created_ms(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b ? b->created_ms : 0;
}

void object_store::create_bucket_impl(std::string name, bool adopt, int64_t created_ms, std::string owner,
                                      std::function<void(st)> cb)
{
    if (!adopt && !valid_bucket_name(name))
    {
        cb(st::invalid_bucket_name);
        return;
    }
    if (m_buckets.contains(name))
    {
        // A shard told of a bucket it already holds has nothing to do.
        cb(adopt ? st::ok : st::bucket_exists);
        return;
    }
    // A second create of a bucket being made is answered with the first's outcome, as one that was there already.
    if (const auto it = m_creating.find(name); it != m_creating.end())
    {
        it->second.push_back([adopt, cb = std::move(cb)](st s) { cb(s == st::ok && !adopt ? st::bucket_exists : s); });
        return;
    }
    m_creating.try_emplace(name);
    ++m_inflight;

    auto cs  = std::make_shared<create_state>();
    cs->name = std::move(name);
    cs->cb   = std::move(cb);
    cs->adopt = adopt;
    cs->created_ms = adopt || created_ms > 0 ? created_ms : static_cast<int64_t>(now_ms());
    cs->owner = std::move(owner);
    cs->text = std::to_string(cs->created_ms);
    if (!cs->owner.empty())
        cs->text += "\n" + cs->owner;
    // The directories and the creation stamp are shard 0's, so an adopting
    // shard begins at its own journal.
    cs->stage = adopt ? 6 : 0;
    cs->fan   = adopt ? 256 : 0;

    auto alive = m_alive;
    auto step  = std::make_shared<std::function<void(int64_t)>>();
    std::weak_ptr<std::function<void(int64_t)>> wstep = step;

    // A flat sequence of the steps a bucket is made of, each judged on what the
    // one before it reported.  Every step tolerates a leftover from an
    // attempt that stopped half way.
    *step = [this, alive, cs, wstep](int64_t res)
    {
        if (!*alive)
            return;
        auto self = wstep.lock();
        const std::string base = cs->name;
        auto fail = [this, cs](st why)
        {
            for (int* fd : {&cs->fd, &cs->dir_fd, &cs->data_fd})
                if (*fd >= 0)
                {
                    m_loop->close_fd(*fd);
                    *fd = -1;
                }
            auto waiting = m_creating.extract(cs->name);
            --m_inflight;
            cs->cb(why);
            for (auto& w : waiting.mapped())
                w(why);
        };
        auto next = [self](int64_t r) { if (self) (*self)(r); };
        const int stage = cs->stage++;
        bool queued = true;

        switch (stage)
        {
            case 0:
                queued = m_io->mkdirat(m_root_fd, base, 0700, next);
                break;
            case 1:
                if (res < 0 && res != -EEXIST) { fail(errno_status(res)); return; }
                queued = m_io->mkdirat(m_root_fd, base + "/data", 0700, next);
                break;
            case 2:
                if (res < 0 && res != -EEXIST) { fail(errno_status(res)); return; }
                queued = m_io->mkdirat(m_root_fd, base + "/tmp", 0700, next);
                break;
            case 3:
                if (res < 0 && res != -EEXIST) { fail(errno_status(res)); return; }
                queued = m_io->openat(m_root_fd, base + "/created",
                                      O_WRONLY | O_CREAT | O_TRUNC, 0600, next);
                break;
            case 4:
                if (res < 0) { fail(errno_status(res)); return; }
                cs->fd = static_cast<int>(res);
                queued = m_io->pwrite(cs->fd, cs->text.data(), static_cast<uint32_t>(cs->text.size()),
                                      0, next);
                break;
            case 5:
                if (res < 0) { fail(errno_status(res)); return; }
                queued = m_io->fsync(cs->fd, true, next);
                break;
            case 6:
                if (res < 0) { fail(errno_status(res)); return; }
                if (cs->fd >= 0)
                    m_loop->close_fd(cs->fd);
                cs->fd = -1;
                queued = m_io->openat(m_root_fd, base + "/index." + std::to_string(m_opts.shard),
                                      O_RDWR | O_CREAT | O_TRUNC, 0600, next);
                break;
            case 7:
                if (res < 0) { fail(errno_status(res)); return; }
                cs->fd = static_cast<int>(res);
                cs->text = encode_journal_header(m_opts.shard, m_opts.nshards);
                queued = m_io->pwrite(cs->fd, cs->text.data(), static_cast<uint32_t>(cs->text.size()),
                                      0, next);
                break;
            case 8:
                if (res < 0) { fail(errno_status(res)); return; }
                queued = m_io->fsync(cs->fd, true, next);
                break;
            case 9:
                // The journal descriptor is kept: appends go to it.
                if (res < 0) { fail(errno_status(res)); return; }
                queued = m_io->openat(m_root_fd, base, O_RDONLY | O_DIRECTORY, 0, next);
                break;
            case 10:
                if (res < 0) { fail(errno_status(res)); return; }
                cs->dir_fd = static_cast<int>(res);
                queued = m_io->fsync(cs->dir_fd, false, next);
                break;
            case 11:
                if (res < 0) { fail(errno_status(res)); return; }
                queued = m_io->fsync(m_root_fd, false, next);
                break;
            case 12:
                if (res < 0 && res != -EEXIST) { fail(errno_status(res)); return; }
                if (cs->fan < 256)
                {
                    // One object directory per turn of this step, then on to the next.
                    --cs->stage;
                    queued = m_io->mkdirat(m_root_fd, base + "/data/" + hex_byte(static_cast<uint8_t>(cs->fan++)),
                                           0700, next);
                    break;
                }
                queued = m_io->openat(m_root_fd, base + "/data", O_RDONLY | O_DIRECTORY, 0, next);
                break;
            case 13:
            {
                if (res < 0) { fail(errno_status(res)); return; }
                cs->data_fd = static_cast<int>(res);
                // The 256 names are durable once, here, and no put makes a directory.
                queued = m_io->fsync(cs->data_fd, false, next);
                break;
            }
            case 14:
                if (res < 0) { fail(errno_status(res)); return; }
                ++m_totals.fsyncs;
                queued = m_io->openat(m_root_fd, base + "/tmp", O_RDONLY | O_DIRECTORY, 0, next);
                break;
            default:
            {
                if (res < 0) { fail(errno_status(res)); return; }
                auto b = std::make_unique<bucket>();
                b->name       = cs->name;
                b->created_ms = cs->created_ms;
                b->owner      = cs->owner;
                b->dir_fd     = std::exchange(cs->dir_fd, -1);
                b->data_fd    = std::exchange(cs->data_fd, -1);
                b->tmp_fd     = static_cast<int>(res);
                b->j.fd       = cs->fd;
                b->j.off      = journal_header_len;
                cs->fd        = -1;
                // A bucket taken up late may already have documents, which are read before it serves anything.
                if (cs->adopt)
                    for (const bucket_doc kind : all_bucket_docs)
                        set_doubt(*b, kind, 0);
                m_buckets.emplace(cs->name, std::move(b));
                auto waiting = m_creating.extract(cs->name);
                --m_inflight;
                cs->cb(st::ok);
                for (auto& w : waiting.mapped())
                    w(st::ok);
                return;
            }
        }
        if (!queued)
            fail(st::io_error);
    };
    (*step)(0);
}

void object_store::delete_bucket(std::string name, std::function<void(st)> cb)
{
    after_settled(name, [this, name, cb]()
    {
        if (const st s = drop_check(name); s != st::ok)
        {
            cb(s);
            return;
        }
        drop_rename(name, cb);
    });
}

st object_store::drop_check(std::string_view name)
{
    bucket* b = find_bucket(name);
    if (!b || b->closing)
        return st::no_such_bucket;
    if (b->active_puts || b->active_ops || b->j.frozen || !b->lanes.empty())
        return b->objects.empty() && b->versions.empty() ? st::busy : st::bucket_not_empty;
    // A noncurrent version or a delete marker is something the bucket still holds, as in S3.
    if (!b->objects.empty() || !b->versions.empty())
        return st::bucket_not_empty;
    if (m_drop_guard && m_drop_guard(name))
        return st::bucket_not_empty;
    b->closing = true;
    return st::ok;
}

void object_store::remove_tmp(std::string_view bucket_name, std::string tmp_name)
{
    if (bucket* b = find_bucket(bucket_name))
        if (!m_io->unlinkat(b->tmp_fd, std::move(tmp_name), 0, [](int64_t) {})) {}
}

void object_store::drop_abort(std::string_view name)
{
    if (bucket* b = find_bucket(name))
        b->closing = false;
}

void object_store::forget_bucket(const std::string& name)
{
    auto it = m_buckets.find(name);
    if (it == m_buckets.end())
        return;
    bucket& bb = *it->second;
    pool_close(bb);
    // The log goes with the bucket's directory into .trash; the ring frees it once a chain still out has landed.
    if (bb.seg && m_seg_ring)
    {
        bb.seg->abandon();
        m_seg_ring->retire(std::move(bb.seg));
    }
    for (int* fd : {&bb.dir_fd, &bb.data_fd, &bb.tmp_fd, &bb.j.fd, &bb.dump_fd})
        if (*fd >= 0)
        {
            m_loop->close_fd(*fd);
            *fd = -1;
        }
    m_totals.journal_records -= std::min(m_totals.journal_records, bb.j.records);
    for (const bucket_doc kind : all_bucket_docs)
    {
        if (take_doc(bb, kind, {})) {}
        clear_doubt(bb, kind);
    }
    hot_drop_bucket(name);
    m_buckets.erase(it);
    if (m_forget_listener)
        m_forget_listener(name);
}

void object_store::drop_forget(std::string_view name)
{
    forget_bucket(std::string(name));
}

void object_store::drop_rename(std::string name, std::function<void(st)> cb)
{
    bucket* b = find_bucket(name);
    if (!b)
    {
        cb(st::no_such_bucket);
        return;
    }
    b->closing = true;
    // The records written behind the last answers are on their way to the
    // journal, and its descriptor is closed with the bucket, so they land first.
    if (b->j.writing || b->j.frozen || !b->j.pending.empty() || b->j.dirty)
    {
        b->j.idle_cbs.push_back([this, name, cb]() { drop_rename(name, cb); });
        journal_kick(*b);
        return;
    }
    ++m_inflight;
    auto alive = m_alive;
    // Renamed out of the way and removed by a helper thread, so deleting a
    // bucket with a great many empty directories does not walk them here.
    const std::string trash = ".trash/" + name + "." + tmp_name();
    const bool q = m_io->renameat(m_root_fd, name, m_root_fd, trash,
        [this, alive, name, cb, gone = m_opts.dir + "/" + trash](int64_t r)
        {
            if (!*alive)
                return;
            bucket* bp = find_bucket(name);
            if (!bp)
                return;
            if (r < 0)
            {
                bp->closing = false;
                --m_inflight;
                cb(errno_status(r));
                return;
            }
            const bool q2 = m_io->fsync(m_root_fd, false,
                [this, alive, name, cb, gone](int64_t r2)
                {
                    if (!*alive)
                        return;
                    ++m_totals.fsyncs;
                    // Only once the rename is durable, and off the loop: a bucket's segments hold its records now.
                    if (r2 >= 0 && m_hash && m_hash->enabled())
                        m_hash->submit(m_hash->next_lane(),
                                       [gone] { std::error_code ec; std::filesystem::remove_all(gone, ec); }, [] {});
                    forget_bucket(name);
                    --m_inflight;
                    cb(r2 < 0 ? st::io_error : st::ok);
                });
            if (!q2)
            {
                // The directory has moved already, so the bucket is gone from memory too; only its durability
                // is in doubt, which is what the error says.
                forget_bucket(name);
                --m_inflight;
                cb(st::io_error);
            }
        });
    if (!q)
    {
        b->closing = false;
        --m_inflight;
        cb(st::io_error);
    }
}

// ─── Bucket configuration documents ─────────────────────────────────────────

static_assert(cors_max_bytes <= doc_max_bytes && lifecycle_max_bytes <= doc_max_bytes &&
              policy_max_bytes <= doc_max_bytes && versioning_max_bytes <= doc_max_bytes &&
              encryption_max_bytes <= doc_max_bytes && bucket_tagging_max_bytes <= doc_max_bytes &&
              object_lock_max_bytes <= doc_max_bytes && notification_max_bytes <= doc_max_bytes &&
              replication_max_bytes <= doc_max_bytes);
static_assert(std::size(all_bucket_docs) <= 16, "doc_doubt has a bit per kind");

const char* object_store::doc_file(bucket_doc kind)
{
    switch (kind)
    {
        case bucket_doc::cors:       return "cors";
        case bucket_doc::lifecycle:  return "lifecycle";
        case bucket_doc::policy:     return "policy";
        case bucket_doc::versioning: return "versioning";
        case bucket_doc::encryption: return "encryption";
        case bucket_doc::tagging:    return "tagging";
        case bucket_doc::object_lock: return "object-lock";
        case bucket_doc::notification: return "notification";
        case bucket_doc::replication: return "replication";
        case bucket_doc::quota:      return "quota";
        case bucket_doc::website:    return "website";
        case bucket_doc::public_access: return "public-access-block";
        case bucket_doc::logging:    return "logging";
        case bucket_doc::ownership:  return "ownership-controls";
        case bucket_doc::acl:        return "acl";
    }
    return "?";
}

std::shared_ptr<const website_config> object_store::bucket_website(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b && !b->closing ? b->website : nullptr;
}

object_ownership object_store::bucket_ownership(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b && !b->closing ? b->ownership : object_ownership::unset;
}

std::shared_ptr<const acl_list> object_store::bucket_acl(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b && !b->closing ? b->acl : nullptr;
}

std::shared_ptr<const public_access_block> object_store::bucket_public_access(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b && !b->closing ? b->public_access : nullptr;
}

std::shared_ptr<const logging_config> object_store::bucket_logging(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b && !b->closing ? b->logging : nullptr;
}

std::shared_ptr<const bucket_quota> object_store::bucket_quota_of(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b && !b->closing ? b->quota : nullptr;
}

std::shared_ptr<const notify_config> object_store::bucket_notify(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b && !b->closing ? b->notify : nullptr;
}

std::shared_ptr<const replication_config> object_store::bucket_replication(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b && !b->closing ? b->replication : nullptr;
}

void object_store::each_version(std::string_view name,
                                const std::function<void(const std::string& key, const object_meta& m)>& fn) const
{
    const bucket* b = find_bucket(name);
    if (!b)
        return;
    for (const auto& [key, m] : b->objects)
        fn(key, m);
    for (const auto& [key, list] : b->versions)
        for (const object_meta& m : list)
            fn(key, m);
}

uint64_t object_store::stage_change(const bucket& b, const change_note& n)
{
    if (m_sink)
    {
        change_note seen = n;
        seen.existed = n.has_object && b.objects.contains(n.key);
        m_sink->touched(seen);
    }
    return (b.notify || b.replication || m_mirror) && m_sink ? m_sink->stage(n) : 0;
}

void object_store::after_staged(uint64_t ticket, std::function<void()> answer)
{
    if (ticket == 0 || !m_sink)
    {
        answer();
        return;
    }
    m_sink->staged(ticket, std::move(answer));
}

void object_store::lane_settle(const std::string& bucket_name, const std::string& key, uint64_t ticket, bool made)
{
    // The test aid leaves the change's end unwritten and its events held, as a crash right after its answer would.
    if (ticket == 0 || !m_sink || (!m_hold_confirm.empty() && key.starts_with(m_hold_confirm)))
    {
        lane_leave(bucket_name, key);
        return;
    }
    if (bucket* b = find_bucket(bucket_name))
        ++b->settling;
    auto alive = m_alive;
    m_sink->settle(ticket, made, [this, alive, bucket_name, key]()
    {
        if (!*alive)
            return;
        lane_leave(bucket_name, key);
        settle_end(bucket_name);
    });
}

void object_store::settle_end(const std::string& bucket_name)
{
    bucket* b = find_bucket(bucket_name);
    // A bucket made again under the name since the work began owes it nothing.
    if (!b || b->settling == 0 || --b->settling > 0)
        return;
    auto cbs = std::move(b->settled_cbs);
    b->settled_cbs.clear();
    for (auto& cb : cbs)
        cb();
}

void object_store::after_settled(std::string_view bucket_name, std::function<void()> then)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->settling == 0)
    {
        then();
        return;
    }
    b->settled_cbs.push_back(std::move(then));
}

bool object_store::killed_after_event(uint64_t ticket, std::string_view key)
{
    if (ticket == 0 || m_kill_after_event.empty() || !key.starts_with(m_kill_after_event))
        return false;
    m_sink->staged(ticket, []() { ::raise(SIGKILL); });
    return true;
}

std::function<void(st, std::string)> object_store::noted_header(const bucket& b, std::string_view key,
                                                                const header_change& c,
                                                                std::function<void(st, std::string)> cb)
{
    // A node of a cluster sends a version's lock, and the file layer's fields and a file's extended attributes, on to
    // the others too, which is no event.
    const bool lock = m_mirror && (c.what == header_change::kind::retention || c.what == header_change::kind::legal_hold ||
                                   c.what == header_change::kind::fs || c.what == header_change::kind::meta);
    if ((!b.notify && !b.replication && !m_mirror) || !m_sink || (c.what != header_change::kind::tags && !lock))
        return cb;
    const uint16_t bit = lock ? 0 : c.value.empty() ? ev_tagging_del : ev_tagging_put;
    const uint8_t lock_change = !lock                                         ? 0
                              : c.what == header_change::kind::retention  ? 1
                              : c.what == header_change::kind::legal_hold ? 2
                              : c.what == header_change::kind::fs         ? 3
                                                                          : 4;
    return [this, bucket = b.name, key = std::string(key), who = c.who, bit, lock_change, value = c.value,
            cb = std::move(cb)](st s, std::string id)
    {
        if (s != st::ok)
        {
            cb(s, std::move(id));
            return;
        }
        change_note n;
        n.bucket     = bucket;
        n.key        = key;
        n.who        = who;
        n.event      = bit;
        n.version_id = id;
        if (lock_change)
        {
            n.lock_change = lock_change;
            n.lock_value  = value;
        }
        else
            n.tags = value;
        m_sink->made(std::move(n), [cb, s, id = std::move(id)]() mutable { cb(s, std::move(id)); });
    };
}

std::shared_ptr<const lock_config> object_store::bucket_lock(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b && !b->closing ? b->lock : nullptr;
}

st object_store::doc_conflict(bucket_doc kind, std::string_view name, std::string_view xml) const
{
    const bucket* b = find_bucket(name);
    if (!b)
        return st::no_such_bucket;
    // Object lock keeps versions only while versioning is Enabled, so neither may leave the other behind.
    if (kind == bucket_doc::object_lock && (b->vstate != versioning::enabled || (xml.empty() && b->lock)))
        return st::invalid_bucket_state;
    // Replication keeps a bucket's versions too, so it neither comes without versioning nor lets it go.
    if (kind == bucket_doc::replication && !xml.empty() && b->vstate != versioning::enabled)
        return st::invalid_bucket_state;
    if (kind == bucket_doc::versioning && (b->lock || b->replication))
    {
        versioning v = versioning::off;
        s3_error   ignored;
        if (xml.empty() || !parse_versioning(xml, v, ignored) || v != versioning::enabled)
            return st::invalid_bucket_state;
    }
    return st::ok;
}

bool object_store::bucket_encrypts(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b && b->encrypts;
}

std::shared_ptr<const encryption_config> object_store::bucket_encryption(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b ? b->encryption : nullptr;
}

const bucket_policy* object_store::policy(std::string_view name) const
{
    // Kept while the bucket is being dropped, so its denials hold until it is gone.
    const bucket* b = find_bucket(name);
    return b ? b->policy.get() : nullptr;
}

std::shared_ptr<const std::string> object_store::bucket_tagging(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b && !b->closing ? b->tagging : nullptr;
}

const cors_config* object_store::bucket_cors(std::string_view name) const
{
    const bucket* b = find_bucket(name);
    return b && !b->closing ? b->cors.get() : nullptr;
}

std::shared_ptr<const lifecycle_config> object_store::lifecycle(std::string_view name) const
{
    // Rules this shard may hold an old copy of expire nothing until they are settled.
    const bucket* b = find_bucket(name);
    if (!b || b->closing || (b->doc_doubt & (1u << static_cast<unsigned>(bucket_doc::lifecycle))))
        return nullptr;
    return b->lifecycle;
}

bool object_store::take_doc(bucket& b, bucket_doc kind, std::string_view xml, std::string* why)
{
    s3_error err;
    if (kind == bucket_doc::logging)
    {
        std::shared_ptr<logging_config> l;
        if (!xml.empty())
        {
            l = std::make_shared<logging_config>();
            if (!parse_logging_config(xml, *l, err))
            {
                if (why)
                    *why = err.message;
                return false;
            }
            if (l->target_bucket.empty())
                l.reset();
        }
        m_logging_buckets += (l != nullptr) - (b.logging != nullptr);
        b.logging = std::move(l);
        return true;
    }
    if (kind == bucket_doc::ownership)
    {
        object_ownership o = object_ownership::unset;
        if (!xml.empty() && !parse_ownership_controls(xml, o, err))
        {
            if (why)
                *why = err.message;
            return false;
        }
        const auto takes = [](object_ownership x) { return x == object_ownership::preferred || x == object_ownership::writer; };
        m_acl_buckets += takes(o) - takes(b.ownership);
        b.ownership = o;
        return true;
    }
    if (kind == bucket_doc::acl)
    {
        std::shared_ptr<acl_list> a;
        if (!xml.empty())
        {
            a = std::make_shared<acl_list>();
            if (!decode_acl(xml, *a))
            {
                if (why)
                    *why = "the ACL does not decode";
                return false;
            }
        }
        b.acl = std::move(a);
        return true;
    }
    if (kind == bucket_doc::public_access)
    {
        std::shared_ptr<public_access_block> p;
        if (!xml.empty())
        {
            p = std::make_shared<public_access_block>();
            if (!parse_public_access_block(xml, *p, err))
            {
                if (why)
                    *why = err.message;
                return false;
            }
        }
        b.public_access = std::move(p);
        return true;
    }
    if (kind == bucket_doc::website)
    {
        std::shared_ptr<website_config> w;
        if (!xml.empty())
        {
            w = std::make_shared<website_config>();
            if (!parse_website_config(xml, *w, err))
            {
                if (why)
                    *why = err.message;
                return false;
            }
        }
        b.website = std::move(w);
        return true;
    }
    if (kind == bucket_doc::quota)
    {
        std::shared_ptr<bucket_quota> q;
        if (!xml.empty())
        {
            q = std::make_shared<bucket_quota>();
            if (!parse_bucket_quota(xml, *q, err))
            {
                if (why)
                    *why = err.message;
                return false;
            }
        }
        b.quota = q && q->any() ? std::move(q) : nullptr;
        return true;
    }
    if (kind == bucket_doc::cors)
    {
        std::shared_ptr<cors_config> c;
        if (!xml.empty())
        {
            c = std::make_shared<cors_config>();
            if (!parse_cors_xml(xml, *c, err))
            {
                if (why)
                    *why = err.message;
                return false;
            }
        }
        m_cors_buckets += (c != nullptr) - (b.cors != nullptr);
        b.cors = std::move(c);
        return true;
    }
    if (kind == bucket_doc::policy)
    {
        std::shared_ptr<bucket_policy> p;
        bool compiled = true;
        if (!xml.empty())
        {
            p = std::make_shared<bucket_policy>();
            if (!bucket_policy::compile(xml, b.name, *p, err))
            {
                // A policy that cannot be honoured refuses what it may have denied, rather than nothing.
                *p       = bucket_policy::refusing(xml, err.message);
                compiled = false;
                if (why)
                    *why = err.message;
            }
        }
        m_policy_buckets += (p != nullptr) - (b.policy != nullptr);
        b.policy = std::move(p);
        return compiled;
    }
    if (kind == bucket_doc::versioning)
    {
        versioning v = versioning::off;
        if (!xml.empty() && !parse_versioning(xml, v, err))
            return false;
        // A held copy's headers were rendered without the version id a versioned bucket names.
        if ((v == versioning::off) != (b.vstate == versioning::off))
            hot_drop_bucket(b.name);
        b.vstate = v;
        return true;
    }
    if (kind == bucket_doc::object_lock)
    {
        std::shared_ptr<lock_config> l;
        if (!xml.empty())
        {
            l = std::make_shared<lock_config>();
            // A document that does not parse still locks, since its bucket asked for object lock once.
            if (!parse_lock_config(xml, *l, err))
            {
                *l = lock_config{};
                b.lock = std::move(l);
                if (why)
                    *why = err.message;
                return false;
            }
        }
        b.lock = std::move(l);
        return true;
    }
    if (kind == bucket_doc::notification)
    {
        std::shared_ptr<notify_config> n;
        if (!xml.empty())
        {
            n = std::make_shared<notify_config>();
            if (!parse_notify_config(xml, *n, err))
            {
                if (why)
                    *why = err.message;
                return false;
            }
        }
        // A configuration of no rules asks for nothing, so its bucket's changes are not told of at all.
        b.notify = n && !n->rules.empty() ? std::move(n) : nullptr;
        return true;
    }
    if (kind == bucket_doc::replication)
    {
        std::shared_ptr<replication_config> r;
        if (!xml.empty())
        {
            r = std::make_shared<replication_config>();
            if (!parse_replication_config(xml, *r, err))
            {
                if (why)
                    *why = err.message;
                return false;
            }
        }
        b.replication = std::move(r);
        return true;
    }
    if (kind == bucket_doc::tagging)
    {
        tag_set tags;
        if (!xml.empty() && !parse_tagging_xml(xml, tags, err, max_bucket_tags))
        {
            if (why)
                *why = err.message;
            return false;
        }
        b.tagging = xml.empty() ? nullptr : std::make_shared<const std::string>(xml);
        return true;
    }
    if (kind == bucket_doc::encryption)
    {
        // A document that does not parse still encrypts, since its bucket asked for it once.
        b.encrypts = !xml.empty();
        b.encryption.reset();
        auto cfg = std::make_shared<encryption_config>();
        if (!xml.empty() && !parse_encryption(xml, *cfg, err))
        {
            if (why)
                *why = err.message;
            return false;
        }
        if (!xml.empty())
            b.encryption = std::move(cfg);
        return true;
    }
    std::shared_ptr<lifecycle_config> l;
    if (!xml.empty())
    {
        l = std::make_shared<lifecycle_config>();
        if (!parse_lifecycle(xml, *l, err))
        {
            if (why)
                *why = err.message;
            return false;
        }
    }
    m_lifecycle_buckets += (l != nullptr) - (b.lifecycle != nullptr);
    b.lifecycle = std::move(l);
    if (m_lifecycle_listener)
        m_lifecycle_listener();
    return true;
}

st object_store::adopt_doc(bucket_doc kind, std::string_view name, std::string_view xml)
{
    bucket* b = find_bucket(name);
    if (!b)
        return st::no_such_bucket;
    return take_doc(*b, kind, xml) ? st::ok : st::io_error;
}

void object_store::stage_doc(bucket_doc kind, std::string name, std::string xml, std::function<void(st)> cb)
{
    bucket* b = find_bucket(name);
    if (!b || b->closing)
    {
        cb(st::no_such_bucket);
        return;
    }
    // Counted as work in the bucket until the change is committed or abandoned, so a drop refuses while it is open.
    ++b->active_ops;
    const int dir_fd = b->dir_fd;
    const std::string file = std::string(doc_file(kind)) + ".new";
    auto text = std::make_shared<std::string>(std::move(xml));
    auto fd   = std::make_shared<int>(-1);
    auto ch   = std::make_shared<disk_chain>(m_alive);
    // The directories of noncurrent versions are there, and durable, before any version may need one.
    if (kind == bucket_doc::versioning && !text->empty())
    {
        ch->then([this, dir_fd](file_io::done d) { return m_io->mkdirat(dir_fd, "versions", 0700, std::move(d)); },
                 -EEXIST);
        for (int i = 0; i < 256; ++i)
            ch->then([this, dir_fd, i](file_io::done d)
                     {
                         return m_io->mkdirat(dir_fd, "versions/" + hex_byte(static_cast<uint8_t>(i)), 0700, std::move(d));
                     },
                     -EEXIST);
        ch->then([this, dir_fd, fd](file_io::done d)
        {
            return m_io->openat(dir_fd, "versions", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0,
                                [fd, d](int64_t r)
                                {
                                    if (r >= 0)
                                        *fd = static_cast<int>(r);
                                    d(r);
                                });
        });
        ch->then([this, fd](file_io::done d) { return m_io->fsync(*fd, false, std::move(d)); });
        ch->then([this, dir_fd, fd](file_io::done d)
        {
            m_loop->close_fd(*fd);
            *fd = -1;
            return m_io->fsync(dir_fd, false, std::move(d));
        });
    }
    ch->then([this, dir_fd, fd, file](file_io::done d)
    {
        return m_io->openat(dir_fd, file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600,
                            [fd, d](int64_t r)
                            {
                                if (r >= 0)
                                    *fd = static_cast<int>(r);
                                d(r);
                            });
    });
    // An empty file is a removal being decided, and the bytes are held by the completion, since a launched step lets go of its captures.
    if (!text->empty())
        ch->then([this, fd, text](file_io::done d)
        {
            return m_io->pwrite(*fd, text->data(), static_cast<uint32_t>(text->size()), 0,
                                [text, d](int64_t r) { d(r >= 0 && static_cast<size_t>(r) != text->size() ? -EIO : r); });
        });
    ch->then([this, fd](file_io::done d) { return m_io->fsync(*fd, true, std::move(d)); });
    ch->run([this, kind, name, fd, cb](int64_t r)
    {
        if (*fd >= 0)
            m_loop->close_fd(*fd);
        *fd = -1;
        if (r < 0)
        {
            abandon_doc(kind, name, [cb, r]() { cb(errno_status(r)); });
            return;
        }
        ++m_totals.fsyncs;
        cb(st::ok);
    });
}

void object_store::commit_doc(bucket_doc kind, std::string name, std::string xml,
                              std::function<void(bool, st)> cb)
{
    bucket* b = find_bucket(name);
    if (!b)
    {
        cb(false, st::no_such_bucket);
        return;
    }
    const int dir_fd = b->dir_fd;
    const std::string file = doc_file(kind);
    auto text    = std::make_shared<std::string>(std::move(xml));
    auto visible = std::make_shared<bool>(false);
    auto ch      = std::make_shared<disk_chain>(m_alive);
    // The rename, or for a removal the unlink, is the moment the change is made, and the marker goes after it.
    if (!text->empty())
        ch->then([this, dir_fd, file, visible](file_io::done d)
        {
            return m_io->renameat(dir_fd, file + ".new", dir_fd, file, [visible, d](int64_t r)
            {
                *visible = r >= 0;
                d(r);
            });
        });
    else
    {
        ch->then([this, dir_fd, file, visible](file_io::done d)
        {
            return m_io->unlinkat(dir_fd, file, 0, [visible, d](int64_t r)
            {
                *visible = r >= 0 || r == -ENOENT;
                d(r);
            });
        }, -ENOENT);
        ch->then([this, dir_fd, file](file_io::done d) { return m_io->unlinkat(dir_fd, file + ".new", 0, std::move(d)); },
                 -ENOENT);
    }
    ch->then([this, dir_fd](file_io::done d) { return m_io->fsync(dir_fd, false, std::move(d)); });
    ch->run([this, kind, name, text, visible, cb](int64_t r)
    {
        if (!*visible)
        {
            abandon_doc(kind, name, [cb, r]() { cb(false, errno_status(r)); });
            return;
        }
        bucket* bp = find_bucket(name);
        if (!bp)
        {
            cb(true, st::no_such_bucket);
            return;
        }
        --bp->active_ops;
        // What is in the file is what every other shard settles by, so it is taken up here whatever the sync said.
        const bool taken = take_doc(*bp, kind, *text);
        if (r >= 0)
            m_totals.fsyncs += 1;
        cb(true, r < 0 ? errno_status(r) : taken ? st::ok : st::io_error);
    });
}

void object_store::abandon_doc(bucket_doc kind, std::string name, std::function<void()> cb)
{
    bucket* b = find_bucket(name);
    if (!b)
    {
        cb();
        return;
    }
    const std::string file = std::string(doc_file(kind)) + ".new";
    auto alive = m_alive;
    // A marker that cannot be removed is removed by shard 0's next start, and until then the bucket waits for it.
    const bool q = m_io->unlinkat(b->dir_fd, file, 0, [this, alive, name, cb](int64_t)
    {
        if (!*alive)
            return;
        if (bucket* bp = find_bucket(name))
            --bp->active_ops;
        cb();
    });
    if (!q)
    {
        --b->active_ops;
        cb();
    }
}

void object_store::set_doubt(bucket& b, bucket_doc kind, uint64_t seq)
{
    if (b.doc_doubt == 0)
        ++m_doubt_buckets;
    b.doc_doubt |= static_cast<uint16_t>(1u << static_cast<unsigned>(kind));
    b.doc_doubt_seq[static_cast<size_t>(kind)] = seq;
}

void object_store::clear_doubt(bucket& b, bucket_doc kind)
{
    const uint16_t bit = static_cast<uint16_t>(1u << static_cast<unsigned>(kind));
    if (!(b.doc_doubt & bit))
        return;
    b.doc_doubt &= static_cast<uint16_t>(~bit);
    if (b.doc_doubt == 0)
        --m_doubt_buckets;
}

st object_store::doubt_doc(bucket_doc kind, std::string_view name, uint64_t seq)
{
    // A bucket this shard does not hold serves nothing, and is settled from the files when it is taken up.
    if (bucket* b = find_bucket(name))
        set_doubt(*b, kind, seq);
    return st::ok;
}

void object_store::decided_doc(bucket_doc kind, std::string_view name, uint64_t seq, const std::string* xml)
{
    bucket* b = find_bucket(name);
    const uint16_t bit = static_cast<uint16_t>(1u << static_cast<unsigned>(kind));
    // Word of an earlier change, overtaken by a later one this shard was told of, settles nothing.
    if (!b || !(b->doc_doubt & bit) || b->doc_doubt_seq[static_cast<size_t>(kind)] != seq)
        return;
    if (!xml)
    {
        if (settle_bucket(*b)) {}
        return;
    }
    std::string why;
    if (!take_doc(*b, kind, *xml, &why))
        LOG_ERROR(("storage: the " + std::string(doc_file(kind)) + " configuration of bucket " + b->name +
                   " does not parse here: " + why).c_str());
    clear_doubt(*b, kind);
}

bool object_store::read_decided_doc(int dir_fd, bucket_doc kind, std::string& xml)
{
    const std::string file = doc_file(kind);
    if (::faccessat(dir_fd, (file + ".new").c_str(), F_OK, 0) == 0 || errno != ENOENT)
        return false;
    xml.clear();
    const int fd = ::openat(dir_fd, file.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT;
    char buf[16384];
    bool ok = true;
    while (xml.size() < doc_max_bytes)
    {
        const ssize_t n = ::read(fd, buf, std::min(sizeof(buf), doc_max_bytes - xml.size()));
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            ok = false;
        if (n <= 0)
            break;
        xml.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    return ok;
}

bool object_store::settle_bucket(bucket& b)
{
    for (const bucket_doc kind : all_bucket_docs)
    {
        if (!(b.doc_doubt & (1u << static_cast<unsigned>(kind))))
            continue;
        std::string xml;
        if (!read_decided_doc(b.dir_fd, kind, xml))
            continue;
        std::string why;
        if (!take_doc(b, kind, xml, &why))
            LOG_ERROR(("storage: the " + std::string(doc_file(kind)) + " configuration of bucket " + b.name +
                       " does not parse: " + why).c_str());
        clear_doubt(b, kind);
    }
    return b.doc_doubt == 0;
}

bool object_store::versioning_settled(bucket& b)
{
    const uint16_t bit = static_cast<uint16_t>(1u << static_cast<unsigned>(bucket_doc::versioning));
    return !(b.doc_doubt & bit) || settle_bucket(b) || !(b.doc_doubt & bit);
}

bool object_store::docs_settled(std::string_view name)
{
    bucket* b = find_bucket(name);
    return !b || b->doc_doubt == 0 || settle_bucket(*b);
}

void object_store::settle_all_docs()
{
    for (auto& [name, b] : m_buckets)
        if (b->doc_doubt && settle_bucket(*b)) {}
}

}   // namespace socketley::storage
