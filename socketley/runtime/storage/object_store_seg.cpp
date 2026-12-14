// A body small enough to be a record of its bucket's segment log: a group of them is synced at once, where a file of
// its own costs each body a sync, a rename and a directory sync.
//
// A key's record lives only in the log of the shard that owns the key, so each log has one writer, compacts and
// recovers on its own. An answered write has one home: a record replacing a file removes the file before the answer,
// a file replacing a record writes the record's tombstone before it, and a start that finds both (a write a crash cut
// before its answer) keeps the record.
#include "object_store.h"
#include "../../shared/util/string_fill.h"

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <utility>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../shared/persist/segment_log_batch.h"
#include "disk_chain.h"
#include "../../shared/util/logging.h"

namespace socketley::storage
{

namespace fs = std::filesystem;

namespace
{

// The bytes a segment of a bucket's log takes before the store rolls it, so a compaction has sealed segments to clean.
constexpr uint64_t seg_roll_bytes = 64u << 20;
// A log smaller than this is not compacted however much of it is dead: the rewrite would cost more than it frees.
constexpr uint64_t seg_compact_floor = 1u << 20;

seglog::options seg_options(sync_mode mode, uint32_t interval_ms)
{
    seglog::options o;
    // The store rolls its segments itself (seg_append) and keeps every record until a compaction lets it go.
    o.segment_bytes   = 1ull << 62;
    o.segment_ms      = INT64_MAX / 2;
    o.retention_ms    = -1;
    o.retention_bytes = -1;
    o.sync            = mode == sync_mode::always ? seglog::sync_policy::always
                      : mode == sync_mode::interval ? seglog::sync_policy::interval
                                                    : seglog::sync_policy::never;
    o.flush_ms        = interval_ms ? interval_ms : 1000;
    // A bucket of a few small objects takes the disk its records do; rooms of zeros begin past a MiB, two at a time.
    o.room_after      = 1u << 20;
    o.room_bytes      = 2u << 20;
    // A record is read by one pread queued in the turn that found its descriptor, so a replaced one is closed soon.
    o.delete_delay_ms = 1000;
    return o;
}

bool fsync_dir(const std::string& path, uint64_t& syncs)
{
    const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return false;
    ++syncs;
    const bool ok = ::fsync(fd) == 0;
    ::close(fd);
    return ok;
}

// The newest record of each key in a log: its offset and the header of its image, or a tombstone.
struct seg_entry
{
    int64_t     offset{-1};
    bool        tombstone{false};
    bool        readable{false};
    uint64_t    bytes{0};
    object_meta meta;
    // A rename's mark: the new key.
    std::string to;
};

void replay_log(seglog::log& lg, std::unordered_map<std::string, seg_entry>& out, uint64_t& total)
{
    lg.replay([&](const char* batch, const seglog::batch_view& bv)
    {
        total += bv.size();
        const uint64_t each = bv.record_count > 0 ? bv.size() / static_cast<uint64_t>(bv.record_count) : bv.size();
        seglog::for_each_record(batch, bv, [&](const seglog::record_view& r)
        {
            if (r.key_null)
                return;
            seg_entry& e = out[std::string(r.key)];
            e.offset    = r.offset;
            e.tombstone = r.value_null;
            e.bytes     = each;
            e.readable  = false;
            if (r.value_null)
                return;
            if (r.key.starts_with('\xff'))
            {
                e.to = std::string(r.value);
                return;
            }
            decoded_header d = decode_object_header(r.value);
            if (d.status == header_status::ok && d.key == r.key)
            {
                e.meta     = std::move(d.meta);
                e.readable = true;
            }
        });
    });
}

// The image of the record at `offset`, read with a blocking read; false when the log does not hold one there.
bool read_image(seglog::log& lg, const std::string& key, int64_t offset, std::string& out)
{
    seglog::span sp;
    if (lg.read(offset, 1, sp) != seglog::read_status::ok || sp.len == 0)
        return false;
    std::string buf(sp.len, '\0');
    if (::pread(sp.fd, buf.data(), buf.size(), static_cast<off_t>(sp.pos)) != static_cast<ssize_t>(buf.size()))
        return false;
    seglog::batch_view bv;
    const char* why = nullptr;
    if (!seglog::batch_view::parse(buf.data(), buf.size(), bv, why))
        return false;
    bool found = false;
    seglog::for_each_record(buf.data(), bv, [&](const seglog::record_view& r)
    {
        if (r.offset == offset && r.key == key && !r.value_null)
        {
            out.assign(r.value);
            found = true;
        }
    });
    return found;
}

// `image` written as the key's own file under data/ and renamed into place, left to its caller to sync; blocking.
bool write_out(int bucket_fd, const std::string& tmp_name, const std::string& key, const std::string& image)
{
    const std::string tmp = "tmp/" + tmp_name;
    const int fd = ::openat(bucket_fd, tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    size_t done = 0;
    while (done < image.size())
    {
        const ssize_t n = ::pwrite(fd, image.data() + done, image.size() - done, static_cast<off_t>(done));
        if (n <= 0)
            break;
        done += static_cast<size_t>(n);
    }
    ::close(fd);
    const std::string rel = "data/" + object_rel_path(key);
    if (done != image.size() || ::renameat(bucket_fd, tmp.c_str(), bucket_fd, rel.c_str()) != 0)
    {
        if (::unlinkat(bucket_fd, tmp.c_str(), 0) != 0) {}
        return false;
    }
    return true;
}

}   // namespace

void object_store::seg_sync_dirs(bucket& b, std::vector<std::string> dirs, std::function<void(bool)> done)
{
    ++b.seg_dirs_pending;
    auto fd = std::make_shared<int>(-1);
    auto ch = std::make_shared<disk_chain>(m_alive);
    for (std::string& d : dirs)
    {
        ch->then([this, d = std::move(d), fd](file_io::done k)
        {
            // The directory synced before is closed here, where the chain runs only while the store does.
            if (*fd >= 0)
                m_loop->close_fd(*fd);
            *fd = -1;
            return m_io->openat(AT_FDCWD, d, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, [fd, k](int64_t r)
            {
                if (r >= 0)
                    *fd = static_cast<int>(r);
                k(r);
            });
        });
        ch->then([this, fd](file_io::done k)
        {
            ++m_seg_dir_syncs;
            return m_io->sync(*fd, false, std::move(k));
        });
    }
    ch->run([this, bname = b.name, fd, done = std::move(done)](int64_t r)
    {
        if (*fd >= 0)
            m_loop->close_fd(*fd);
        if (done)
            done(r >= 0);
        bucket* bp = find_bucket(bname);
        if (!bp)
            return;
        // A name that may not be durable takes no more records: the bucket's small bodies are files from here on.
        if (r < 0)
        {
            bp->seg_failed = true;
            bp->seg_dirs_failed = true;
            LOG_WARN(("storage: a directory of the segment log of bucket " + bname + " cannot be synced; its small "
                      "bodies are files from now on").c_str());
        }
        if (--bp->seg_dirs_pending > 0)
            return;
        const bool ok = !bp->seg_dirs_failed;
        bp->seg_dirs_failed = false;
        auto waiting = std::move(bp->seg_after_dirs);
        bp->seg_after_dirs.clear();
        for (auto& w : waiting)
            w(ok);
    });
}

uint64_t object_store::seg_syncs() const
{
    return m_seg_dir_syncs + (m_seg_ring ? m_seg_ring->fsyncs + m_seg_ring->syncfs_runs : 0);
}

void object_store::set_hash_pool(hash_pool* pool)
{
    m_hash = pool;
    if (!m_seg_ring)
        return;
    m_seg_ring->room_runner = nullptr;
    // Rooms of zeros are written on a lane of their own, so a body's digests are never queued behind one.
    if (pool && pool->enabled())
        m_seg_ring->room_runner = [pool, lane = pool->next_lane()](std::function<void()> work, std::function<void()> done)
        {
            pool->submit(lane, std::move(work), std::move(done));
        };
}

void object_store::on_loop_turn()
{
    if (!m_seg_ring)
        return;
    const auto now = static_cast<int64_t>(now_ms());
    m_seg_ring->end_of_turn(now);
    m_seg_ring->reap();
    if (now < m_seg_reap_ms)
        return;
    m_seg_reap_ms = INT64_MAX;
    for (auto& [name, bp] : m_buckets)
        if (bp->seg)
        {
            bp->seg->reap_doomed(now);
            m_seg_reap_ms = std::min(m_seg_reap_ms, bp->seg->doomed_due());
        }
}

std::string object_store::seg_dir(const bucket& b) const
{
    return m_opts.dir + "/" + b.name + "/seg/" + std::to_string(m_opts.nshards) + "." + std::to_string(m_opts.shard);
}

uint64_t object_store::seg_record_bytes(std::string_view key, const object_meta& m)
{
    // The batch header, the record's varints, the key, and the image: the object's header and its stored body.
    return seglog::batch_header + 24 + key.size() + object_header_len(key, m) + stored_size(m);
}

seglog::log* object_store::seg_log(bucket& b)
{
    if (b.seg_failed || !m_seg_ring)
        return nullptr;
    if (b.seg)
        return b.seg->offline() ? nullptr : b.seg.get();
    const std::string base = m_opts.dir + "/" + b.name;
    const std::string top  = base + "/seg";
    const std::string dir  = seg_dir(b);
    const bool made_top = ::mkdir(top.c_str(), 0700) == 0;
    const bool fresh    = ::access(dir.c_str(), F_OK) != 0;
    seglog::log::recovered rec;
    std::string why;
    b.seg = seglog::log::open(*m_seg_ring, dir, seg_options(m_opts.sync, m_opts.sync_interval_ms), rec, why);
    // The directories a first record goes into are durable before it is answered; seglog syncs only its files.
    if (b.seg && fresh)
    {
        std::vector<std::string> dirs{dir, top};
        if (made_top)
            dirs.push_back(base);
        seg_sync_dirs(b, std::move(dirs));
    }
    if (!b.seg)
    {
        LOG_WARN(("storage: the segment log of bucket " + b.name + " cannot be opened (" + why +
                  "); its small bodies are kept in files of their own").c_str());
        b.seg_failed = true;
        return nullptr;
    }
    b.seg_active = b.seg->bytes();
    return b.seg.get();
}

bool object_store::seg_seen(std::string_view bucket_name)
{
    bucket* b = find_bucket(bucket_name);
    if (!b)
        return false;
    struct stat st{};
    if (!b->seg_seen && ::fstatat(b->dir_fd, "seg", &st, 0) == 0)
        b->seg_seen = true;
    return b->seg_seen;
}

void object_store::seg_forget(bucket& b, std::string_view key)
{
    const auto it = b.seg_at.find(key);
    if (it == b.seg_at.end())
        return;
    // The record's own length where its place is known, so a compaction frees exactly what was counted.
    const auto o = b.objects.find(key);
    const uint64_t n = it->second.len ? it->second.len : o != b.objects.end() ? seg_record_bytes(key, o->second) : 0;
    b.seg_dead += n;
    b.seg_dead_added += n;
    m_totals.seg_dead += n;
    if (it->second.seg >= 0 && it->second.seg == b.seg_active_base)
        b.seg_dead_active += n;
    b.seg_at.erase(it);
    seg_maybe_compact(b);
}

void object_store::seg_maybe_compact(bucket& b)
{
    // Half the log dead at most: each byte a compaction rewrites frees at least one, so a write is copied twice at most.
    if (!b.seg || b.seg_compacting || !m_hash || !m_hash->enabled() || b.seg->offline())
        return;
    // What the last compaction could not free is left out of both sides, so it never calls for a compaction alone.
    const uint64_t total = b.seg->bytes();
    const uint64_t stuck = std::min({b.seg_dead_stuck, b.seg_dead, total});
    const uint64_t dead = b.seg_dead - stuck;
    if (total < seg_compact_floor || dead * 2 <= total - stuck)
        return;
    // The active segment is sealed when it holds most of the dead or of the log, so the compaction reaches it.
    if (b.seg_dead_active * 2 > dead || b.seg_active * 2 > total)
    {
        std::string why;
        if (!b.seg->roll(why))
            return;
        seg_sync_dirs(b, {seg_dir(b)});
        b.seg_active = 0;
        b.seg_dead_active = 0;
        b.seg_active_base = -1;
        b.seg_roll_end = b.seg->end();
    }
    // A plan leaves out a segment not yet wholly durable, so the compaction waits for the next dead record.
    if (b.seg->high_watermark() < b.seg_roll_end)
        return;
    const int64_t now = static_cast<int64_t>(now_ms());
    std::shared_ptr<seglog::compaction> c(b.seg->plan_compaction(now, now - b.seg_cleaned_ms).release());
    if (!c)
        return;
    c->drop_empty = true;
    b.seg_compacting = true;
    ++m_totals.seg_compaction_runs;
    auto alive = m_alive;
    const std::string bname = b.name;
    const uint64_t mark = b.seg_dead_added;
    m_hash->submit(m_hash->next_lane(), [c] { c->run(); }, [this, alive, bname, c, now, mark]
    {
        if (!*alive)
            return;
        bucket* bp = find_bucket(bname);
        if (!bp || !bp->seg)
            return;
        if (!c->ok)
        {
            bp->seg_compacting = false;
            LOG_WARN(("storage: a compaction of the segment log of bucket " + bname + " failed: " + c->why).c_str());
            return;
        }
        // The dead bytes counted before the plan that are still counted after it were seen and kept.
        const auto settle = [bp, mark]
        {
            const uint64_t since = bp->seg_dead_added - mark;
            bp->seg_dead_stuck = bp->seg_dead > since ? bp->seg_dead - since : 0;
        };
        const bool applied = bp->seg->apply_compaction(*c, now);
        m_seg_reap_ms = std::min(m_seg_reap_ms, bp->seg->doomed_due());
        if (!applied)
        {
            settle();
            bp->seg_compacting = false;
            return;
        }
        ++bp->seg_gen;
        const uint64_t freed = c->bytes_before > c->bytes_after ? c->bytes_before - c->bytes_after : 0;
        const uint64_t was = bp->seg_dead;
        bp->seg_dead -= std::min(bp->seg_dead, freed);
        m_totals.seg_dead -= std::min(m_totals.seg_dead, was - bp->seg_dead);
        settle();
        ++m_totals.seg_compactions;
        // The swapped files' names are durable before a later compaction drops a tombstone this one kept.
        seg_sync_dirs(*bp, {seg_dir(*bp)}, [this, bname, now](bool ok)
        {
            if (bucket* bq = find_bucket(bname))
            {
                bq->seg_compacting = false;
                if (ok)
                    bq->seg_cleaned_ms = now;
            }
        });
    });
}

void object_store::encode_latest(std::string& out, const bucket& b, const std::string& key, const object_meta& m) const
{
    if (const auto it = b.seg_at.find(key); it != b.seg_at.end())
        encode_seg_put_record(out, key, m, it->second.off);
    else
        encode_put_record(out, key, m);
}

void object_store::seg_append(bucket& b, const std::string& key, const std::string* image, int64_t mtime_ms,
                              std::function<void(const seg_loc& at)> then, bool dead, std::string_view also_end)
{
    seglog::log* lg = seg_log(b);
    if (!lg)
    {
        then(seg_loc(-1));
        return;
    }
    if (m_opts.sync != sync_mode::always)
        ++m_seg_skipped;
    seglog::batch_builder bb(mtime_ms);
    bb.add(mtime_ms, key, false, image ? std::string_view(*image) : std::string_view{}, image == nullptr);
    if (!also_end.empty())
        bb.add(mtime_ms, also_end, false, {}, true);
    std::string batch = bb.finish();
    const uint64_t n = batch.size();
    // A full segment is sealed here, and the new one's directory entry synced before anything in it is answered.
    if (b.seg_active > 0 && b.seg_active + n > seg_roll_bytes)
    {
        std::string why;
        if (!lg->roll(why))
        {
            then(seg_loc(-1));
            return;
        }
        seg_sync_dirs(b, {seg_dir(b)});
        b.seg_active = 0;
        b.seg_dead_active = 0;
    }
    const int64_t now = static_cast<int64_t>(now_ms());
    seglog::log::appended at;
    if (!lg->append_copy(std::move(batch), now, at))
    {
        then(seg_loc(-1));
        return;
    }
    seg_loc placed(at.base);
    placed.seg = at.seg;
    placed.pos = at.pos;
    placed.len = static_cast<uint32_t>(n);
    placed.gen = b.seg_gen;
    b.seg_active += n;
    b.seg_active_base = at.seg;
    // A tombstone is read by nobody: it waits for its compaction, which drops it with the record it ended.
    if (!image || dead)
    {
        b.seg_dead += n;
        b.seg_dead_added += n;
        b.seg_dead_active += n;
        m_totals.seg_dead += n;
        seg_maybe_compact(b);
    }
    lg->when_durable(at.last + 1, [this, alive = m_alive, bname = b.name, placed, then = std::move(then)](bool ok)
    {
        if (!*alive)
            return;
        // A record is answered once the names of the files it lies in are durable too.
        if (bucket* bp = find_bucket(bname); ok && bp && bp->seg_dirs_pending)
        {
            bp->seg_after_dirs.push_back([placed, then](bool dirs) { then(dirs ? placed : seg_loc(-1)); });
            return;
        }
        then(ok ? placed : seg_loc(-1));
    });
}

void object_store::seg_end_record(bucket& b, const std::string& key, int64_t mtime_ms, std::function<void(bool)> then)
{
    if (!b.seg_at.contains(key))
    {
        then(true);
        return;
    }
    seg_append(b, key, nullptr, mtime_ms, [then = std::move(then)](const seg_loc& at) { then(at.off >= 0); });
}

void object_store::seg_drop_file(bucket& b, const std::string& key, std::function<void(bool)> then)
{
    const std::string rel = object_rel_path(key);
    const int data_fd = b.data_fd;
    auto alive = m_alive;
    const bool q = m_io->unlinkat(data_fd, rel, 0, [this, alive, data_fd, rel, then](int64_t r)
    {
        if (!*alive)
            return;
        if (r == -ENOENT)
        {
            then(true);
            return;
        }
        if (r < 0)
        {
            then(false);
            return;
        }
        const bool q2 = m_io->openat(data_fd, rel.substr(0, rel.find('/')), O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0,
            [this, alive, then](int64_t dfd)
            {
                if (!*alive)
                {
                    if (dfd >= 0)
                        ::close(static_cast<int>(dfd));
                    return;
                }
                if (dfd < 0)
                {
                    then(false);
                    return;
                }
                const int fd = static_cast<int>(dfd);
                if (!m_io->sync(fd, false, [this, alive, fd, then](int64_t r2)
                    {
                        if (!*alive)
                            return;
                        ++m_totals.fsyncs;
                        m_loop->close_fd(fd);
                        then(r2 >= 0);
                    }))
                {
                    m_loop->close_fd(fd);
                    then(false);
                }
            });
        if (!q2)
            then(false);
    });
    if (!q)
        then(false);
}

void object_store::commit_seg(const commit_ptr& c)
{
    bucket* b = find_bucket(c->req.bucket);
    if (!b)
    {
        commit_done(c, st::no_such_bucket);
        return;
    }
    seg_append(*b, c->req.key, &c->req.image, c->req.meta.mtime_ms, [this, c](const seg_loc& at)
    {
        const int64_t off = at.off;
        if (!*c->alive)
            return;
        bucket* bs = find_bucket(c->req.bucket);
        if (!bs)
        {
            commit_done(c, st::no_such_bucket);
            return;
        }
        if (off < 0)
        {
            commit_done(c, st::io_error);
            return;
        }
        const auto cur = bs->objects.find(c->req.key);
        const bool had_file = cur != bs->objects.end() && !bs->seg_at.contains(c->req.key);
        // Indexed before the old file goes, so the owner names the record to whoever asks while it does.
        std::string rec;
        encode_seg_put_record(rec, c->req.key, c->req.meta, off);
        journal_append(*bs, rec, nullptr);
        apply_put(*bs, c->req.key, c->req.meta);
        bs->seg_at[c->req.key] = at;
        ++m_totals.seg_puts;
        std::string().swap(c->req.image);
        const auto answer = [this, c]()
        {
            invalidate_siblings(c->req.bucket, c->req.key, [this, c]() { commit_done(c, st::ok); });
        };
        if (!had_file)
        {
            answer();
            return;
        }
        // The version this one replaced had a file, which goes before the answer, so the write has one home.
        seg_drop_file(*bs, c->req.key, [this, c, answer](bool ok)
        {
            if (!*c->alive)
                return;
            if (!ok)
            {
                LOG_WARN(("storage: the old file of " + c->req.bucket + "/" + c->req.key +
                          " could not be removed after its record was written; the next start removes it").c_str());
                m_sync_lost = true;
            }
            answer();
        });
    });
}

void object_store::seg_to_tmp(const commit_ptr& c, bool restamp)
{
    bucket* b = find_bucket(c->req.bucket);
    if (!b)
    {
        commit_done(c, st::no_such_bucket);
        return;
    }
    std::string name = tmp_name();
    auto alive = c->alive;
    const bool q = m_io->openat(b->tmp_fd, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600,
        [this, c, alive, name, restamp](int64_t r)
        {
            if (!*alive)
            {
                if (r >= 0)
                    ::close(static_cast<int>(r));
                return;
            }
            if (r < 0)
            {
                commit_done(c, st::io_error);
                return;
            }
            const int fd = static_cast<int>(r);
            const auto give_up = [this, c, fd, name]()
            {
                m_loop->close_fd(fd);
                if (bucket* bb = find_bucket(c->req.bucket))
                    if (!m_io->unlinkat(bb->tmp_fd, name, 0, [](int64_t) {})) {}
                commit_done(c, st::io_error);
            };
            const uint32_t len = static_cast<uint32_t>(c->req.image.size());
            if (!m_io->pwrite(fd, c->req.image.data(), len, 0, [this, c, alive, fd, name, restamp, len, give_up](int64_t w)
                {
                    if (!*alive)
                        return;
                    if (w != static_cast<int64_t>(len))
                    {
                        give_up();
                        return;
                    }
                    if (!m_io->sync(fd, true, [this, c, alive, fd, name, restamp, give_up](int64_t s)
                        {
                            if (!*alive)
                                return;
                            ++m_totals.fsyncs;
                            if (s < 0)
                            {
                                give_up();
                                return;
                            }
                            m_loop->close_fd(fd);
                            c->req.tmp_name = name;
                            std::string().swap(c->req.image);
                            commit_staged(c, restamp);
                        }))
                        give_up();
                }))
                give_up();
        });
    if (!q)
        commit_done(c, st::io_error);
}

namespace
{

struct seg_read
{
    std::string key;
    std::function<void(open_result)> cb;
    std::string buf;
    size_t prefetch{0};
    // The descriptor read from: the log's own, or another shard's file that `held` keeps open.
    int fd{-1};
    uint64_t pos{0};
    std::shared_ptr<const int> held;
    // A copy of the log's descriptor taken when the read is queued, for a caller that wants no prefetch.
    int own{-1};
    // The log's compaction count when the read was queued, and whether it moved since: the descriptor may then be one
    // the log closed, so it is not copied and a read that fails is made again.
    uint32_t gen{0};
    bool replaced{false};
    seg_read() = default;
    seg_read(const seg_read&) = delete;
    seg_read& operator=(const seg_read&) = delete;
    ~seg_read()
    {
        if (own >= 0)
            ::close(own);
    }
};

// The key's record in the batch `s.buf` read from `s.pos` of `s.fd`, made the open_result a file's open gives; false
// when the batch is not one or holds no record of the key. A body the caller's prefetch holds whole comes with no
// descriptor; any other gets one of the caller's own, which a compaction or a roll after this read leaves open.
bool seg_result(seg_read& s, open_result& out)
{
    seglog::batch_view bv;
    const char* why = nullptr;
    if (!seglog::batch_view::parse(s.buf.data(), s.buf.size(), bv, why))
        return false;
    std::string_view value;
    bool found = false;
    if (!seglog::for_each_record(s.buf.data(), bv, [&](const seglog::record_view& r)
        {
            if (!r.value_null && r.key == s.key)
            {
                value = r.value;
                found = true;
            }
        }) || !found)
        return false;
    decoded_header d = decode_object_header(value);
    if (d.status != header_status::ok || d.key != s.key)
        return false;
    const size_t body_at = static_cast<size_t>(value.data() - s.buf.data()) + d.header_len;
    const uint64_t body = stored_size(d.meta);
    const size_t have = value.size() > d.header_len ? value.size() - d.header_len : 0;
    const size_t n = s.prefetch ? static_cast<size_t>(std::min<uint64_t>({have, s.prefetch, body})) : 0;
    out.status   = st::ok;
    out.data_off = s.pos + body_at;
    out.fs       = std::move(d.fs);
    out.meta     = std::move(d.meta);
    if (s.prefetch && n >= body)
    {
        // The read's own buffer becomes the body: no copy, no descriptor.
        out.fd = -1;
        s.buf.erase(0, body_at);
        s.buf.resize(n);
        out.prefetch = std::move(s.buf);
        return true;
    }
    if (s.own < 0 && s.replaced)
        return false;
    out.fd = s.own >= 0 ? std::exchange(s.own, -1) : ::fcntl(s.fd, F_DUPFD_CLOEXEC, 0);
    if (out.fd < 0)
    {
        out = open_result{st::io_error, -1, {}, 0, {}};
        return true;
    }
    if (n > 0)
        out.prefetch.assign(s.buf, body_at, n);
    return true;
}

}   // namespace

void object_store::open_seg(bucket& b, const std::string& key, seg_loc& at, size_t prefetch,
                            std::function<void(open_result)> cb)
{
    // A place known under this compaction count is read as it is; another is asked of the log once and kept.
    int fd = b.seg && at.seg >= 0 && at.gen == b.seg_gen ? b.seg->segment_fd(at.seg) : -1;
    if (fd < 0)
    {
        seglog::span sp;
        if (!b.seg || b.seg->read(at.off, 1, sp) != seglog::read_status::ok || sp.first != at.off || sp.len == 0)
        {
            cb({st::io_error, -1, {}, 0, {}});
            return;
        }
        fd = sp.fd;
        at.seg = sp.seg;
        at.pos = sp.pos;
        at.len = sp.len;
        at.gen = b.seg_gen;
    }
    auto s = std::make_shared<seg_read>();
    s->key = key;
    s->cb = std::move(cb);
    s->prefetch = prefetch;
    // A caller that wants the descriptor gets a copy taken now, as the log closes a replaced one soon after.
    if (prefetch == 0)
        s->own = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
    s->fd = s->own >= 0 ? s->own : fd;
    s->gen = b.seg_gen;
    s->pos = at.pos;
    socketley::string_room(s->buf, at.len);
    auto alive = m_alive;
    // The log keeps a descriptor a compaction replaced open for its delete delay, past any read queued in its turn; a
    // bucket gone meanwhile took its log's, so what was read then is no answer.
    const seglog::log* lg = b.seg.get();
    const bool q = m_io->pread(fd, s->buf.data(), at.len, at.pos, [this, alive, s, lg, bname = b.name](int64_t n)
    {
        if (!*alive)
            return;
        const bucket* bp = find_bucket(bname);
        if (!bp || bp->seg.get() != lg)
        {
            s->cb({st::no_such_bucket, -1, {}, 0, {}});
            return;
        }
        open_result out;
        s->replaced = bp->seg_gen != s->gen;
        if (n != static_cast<int64_t>(s->buf.size()) || !seg_result(*s, out))
        {
            // A read of a log a compaction replaced meanwhile is made again on the log as it is now.
            if (s->replaced)
            {
                open_object_now(bname, s->key, s->prefetch, std::move(s->cb));
                return;
            }
            LOG_WARN(("storage: the record of \"" + s->key + "\" is not where its index says").c_str());
            s->cb({st::io_error, -1, {}, 0, {}});
            return;
        }
        s->cb(std::move(out));
    });
    if (!q)
        s->cb({st::io_error, -1, {}, 0, {}});
}

void object_store::locate(std::string_view bucket_name, std::string_view key,
                          std::function<void(st, std::string path, uint64_t pos, uint32_t len, uint32_t gen)> cb)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
    {
        cb(st::no_such_bucket, {}, 0, 0, 0);
        return;
    }
    const auto it = b->seg_at.find(key);
    if (it == b->seg_at.end())
    {
        cb(b->objects.contains(key) ? st::ok : st::no_such_key, {}, 0, 0, 0);
        return;
    }
    seg_loc& at = it->second;
    if (!b->seg)
    {
        cb(st::io_error, {}, 0, 0, 0);
        return;
    }
    if (at.seg < 0 || at.gen != b->seg_gen || b->seg->segment_fd(at.seg) < 0)
    {
        seglog::span sp;
        if (b->seg->read(at.off, 1, sp) != seglog::read_status::ok || sp.first != at.off || sp.len == 0)
        {
            cb(st::io_error, {}, 0, 0, 0);
            return;
        }
        at.seg = sp.seg;
        at.pos = sp.pos;
        at.len = sp.len;
        at.gen = b->seg_gen;
    }
    const std::string path = b->seg->segment_path(at.seg);
    const std::string base = m_opts.dir + "/" + b->name + "/";
    if (!path.starts_with(base))
    {
        cb(st::io_error, {}, 0, 0, 0);
        return;
    }
    cb(st::ok, path.substr(base.size()), at.pos, at.len, b->seg_gen);
}

void object_store::open_foreign(std::string bucket_name, std::string key, size_t prefetch, uint64_t epoch,
                                std::function<void(open_result)> cb)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
    {
        cb({st::no_such_bucket, -1, {}, 0, {}});
        return;
    }
    const std::string rel = object_rel_path(key);
    open_file(b->data_fd, rel, key, prefetch,
        [this, bn = std::move(bucket_name), k = key, prefetch, epoch, cb = std::move(cb)](open_result o) mutable
        {
            if (o.status != st::no_such_key || o.delete_marker || !seg_seen(bn))
            {
                cb(std::move(o));
                return;
            }
            open_foreign_seg(std::move(bn), std::move(k), prefetch, 2, epoch, std::move(cb));
        });
}

void object_store::read_seg_file(std::shared_ptr<seg_file> f, std::string key, uint64_t pos, uint32_t len,
                                 size_t prefetch, std::function<void(bool, open_result)> done)
{
    auto r = std::make_shared<seg_read>();
    r->key = std::move(key);
    r->prefetch = prefetch;
    r->pos = pos;
    r->fd = *f->fd;
    r->held = f->fd;
    socketley::string_room(r->buf, len);
    auto alive = m_alive;
    const bool q = m_io->pread(r->fd, r->buf.data(), len, pos, [alive, r, done](int64_t n)
    {
        if (!*alive)
            return;
        open_result out;
        const bool ok = n == static_cast<int64_t>(r->buf.size()) && seg_result(*r, out);
        r->held.reset();
        done(ok, std::move(out));
    });
    if (!q)
        done(false, {});
}

void object_store::open_foreign_seg(std::string bucket_name, std::string key, size_t prefetch, int tries,
                                    uint64_t epoch, std::function<void(open_result)> cb)
{
    if (!m_peers)
    {
        cb({st::no_such_key, -1, {}, 0, {}});
        return;
    }
    auto alive = m_alive;
    const uint32_t owner = owner_of(bucket_name, key);
    // A read that keeps the place it is told has its owner hold it in the same answer, so it asks no hold after.
    m_peers->locate(owner, bucket_name, key, epoch != unkept_epoch,
        [this, alive, bucket_name, key, prefetch, tries, epoch, cb](st s, std::string path, uint64_t pos, uint32_t len,
                                                                      uint32_t gen, bool held) mutable
        {
            if (!*alive)
                return;
            bucket* b = find_bucket(bucket_name);
            if (s == st::ok && (!b || b->closing))
                s = st::no_such_bucket;
            if (s != st::ok)
            {
                cb({s, -1, {}, 0, {}});
                return;
            }
            // The owner holds a file, made since the read looked for one: read now.
            if (path.empty())
            {
                open_file(b->data_fd, object_rel_path(key), key, prefetch, std::move(cb));
                return;
            }
            // A read that finds no record of the key there lets the file go and asks again; one that finds it keeps
            // the place.
            const auto go = [this, alive, bucket_name, key, prefetch, tries, epoch, pos, len, held](
                                std::shared_ptr<seg_file> f, std::function<void(open_result)> then)
            {
                read_seg_file(f, key, pos, len, prefetch,
                    [this, alive, bucket_name, key, prefetch, tries, epoch, f, pos, len, held, then = std::move(then)](
                        bool ok, open_result o) mutable
                    {
                        if (!*alive)
                            return;
                        if (ok)
                        {
                            if (o.status == st::ok)
                                loc_put_foreign(bucket_name, key, epoch, o.meta, f, pos, len, held);
                            then(std::move(o));
                            return;
                        }
                        if (bucket* bq = find_bucket(bucket_name))
                            std::erase(bq->seg_files, f);
                        if (tries > 0)
                            open_foreign_seg(bucket_name, key, prefetch, tries - 1, epoch, std::move(then));
                        else
                            then({st::io_error, -1, {}, 0, {}});
                    });
            };
            const uint64_t now = now_ms();
            for (const auto& f : b->seg_files)
                if (f->path == path && f->gen == gen && now - f->opened_ms < seg_file_ms)
                {
                    go(f, std::move(cb));
                    return;
                }
            const bool q = m_io->openat(b->dir_fd, path, O_RDONLY | O_CLOEXEC, 0,
                [this, alive, bucket_name, key, prefetch, tries, epoch, path, gen, go, cb](int64_t fd) mutable
                {
                    if (!*alive)
                    {
                        if (fd >= 0)
                            ::close(static_cast<int>(fd));
                        return;
                    }
                    if (fd < 0)
                    {
                        // A segment a compaction or a deletion took since the owner answered is asked about again.
                        if (tries > 0)
                            open_foreign_seg(bucket_name, key, prefetch, tries - 1, epoch, std::move(cb));
                        else
                            cb({st::io_error, -1, {}, 0, {}});
                        return;
                    }
                    auto f = std::make_shared<seg_file>();
                    f->path = path;
                    f->gen = gen;
                    f->opened_ms = now_ms();
                    f->fd = std::shared_ptr<const int>(new int(static_cast<int>(fd)), [](const int* p)
                    {
                        ::close(*p);
                        delete p;
                    });
                    if (bucket* bq = find_bucket(bucket_name); bq && !bq->closing)
                    {
                        // The owner's newer count names other files than an older one did, which are let go, as are
                        // files read past their time.
                        const size_t cut = path.rfind('/');
                        const std::string_view dir(path.data(), cut == std::string::npos ? 0 : cut + 1);
                        std::erase_if(bq->seg_files, [&](const std::shared_ptr<seg_file>& x)
                        {
                            return x->path == path || f->opened_ms - x->opened_ms >= seg_file_ms ||
                                   (x->gen != gen && x->path.starts_with(dir) &&
                                    x->path.find('/', dir.size()) == std::string::npos);
                        });
                        bq->seg_files.push_back(f);
                    }
                    go(std::move(f), std::move(cb));
                });
            if (!q)
                cb({st::io_error, -1, {}, 0, {}});
        });
}

// ─── Renames ────────────────────────────────────────────────────────────────

void object_store::seg_unmark(std::string_view bucket_name, std::string_view from)
{
    if (bucket* b = find_bucket(bucket_name); b && !b->closing)
        seg_append(*b, seg_move_key(from), nullptr, static_cast<int64_t>(now_ms()), [](const seg_loc&) {});
}

void object_store::seg_settle_moves()
{
    for (auto& [name, bp] : m_buckets)
    {
        auto moves = std::move(bp->seg_moves);
        bp->seg_moves.clear();
        for (auto& [from, to] : moves)
        {
            const auto f = bp->objects.find(from);
            // A mark outlives its rename only when its old key is still the record it named.
            if (f == bp->objects.end() || !bp->seg_at.contains(from))
            {
                seg_unmark(name, from);
                continue;
            }
            ++m_unsettled_moves;
            bp->seg_renaming.insert(from);
            const object_meta was = f->second;
            open_object(name, to, 0, [this, alive = m_alive, bname = name, from, to, was](open_result o)
            {
                if (!*alive)
                    return;
                if (o.fd >= 0)
                    m_loop->close_fd(o.fd);
                const auto settled = [this, bname, from]()
                {
                    --m_unsettled_moves;
                    if (bucket* b = find_bucket(bname))
                        b->seg_renaming.erase(from);
                    seg_unmark(bname, from);
                };
                // The new key holds the version: the rename was made and its old key is the one left.
                if (o.status == st::ok && !o.delete_marker && same_version(o.meta, was))
                {
                    remove_local(bname, from, [this, alive, bname, from, to, settled](st s, bool)
                    {
                        if (!*alive)
                            return;
                        if (s != st::ok)
                        {
                            LOG_WARN(("storage: \"" + from + "\" in bucket " + bname + " was renamed to \"" + to +
                                      "\" and is left under its old name too until the next start").c_str());
                            return;
                        }
                        settled();
                    }, [was](const object_meta& m) { return same_version(m, was); }, change_cause::renamed);
                    return;
                }
                // The new key never held it: the rename never was, and the old key is as it was.
                if (o.status == st::ok || o.status == st::no_such_key)
                {
                    settled();
                    return;
                }
                LOG_WARN(("storage: the unfinished rename of \"" + from + "\" in bucket " + bname +
                          " could not be settled; the next start asks again").c_str());
            });
        }
    }
}

// ─── Out of the log ─────────────────────────────────────────────────────────

void object_store::as_file(std::string_view bucket_name, const std::string& key, std::function<void(st)> then)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || !b->seg_at.contains(key))
    {
        then(st::ok);
        return;
    }
    seg_out(*b, key, std::move(then));
}

void object_store::seg_out(bucket& b, const std::string& key, std::function<void(st)> then)
{
    const auto it = b.seg_at.find(key);
    seglog::span sp;
    if (it == b.seg_at.end() || !b.seg || b.seg->read(it->second.off, 1, sp) != seglog::read_status::ok || sp.len == 0)
    {
        then(it == b.seg_at.end() ? st::ok : st::io_error);
        return;
    }
    struct out_state
    {
        std::string bucket, key, buf, tmp, rel;
        std::string_view image;
        int fd{-1}, leaf{-1};
    };
    auto o = std::make_shared<out_state>();
    o->bucket = b.name;
    o->key = key;
    o->buf.resize(sp.len);
    o->tmp = tmp_name();
    o->rel = object_rel_path(key);
    const int tmp_fd = b.tmp_fd, data_fd = b.data_fd, seg_fd = sp.fd;
    const uint64_t pos = sp.pos;
    auto ch = std::make_shared<disk_chain>(m_alive);
    ch->then([this, o, seg_fd, pos](file_io::done d)
    {
        return m_io->pread(seg_fd, o->buf.data(), static_cast<uint32_t>(o->buf.size()), pos, std::move(d));
    });
    ch->then([this, o, tmp_fd](file_io::done d)
    {
        seglog::batch_view bv;
        const char* why = nullptr;
        bool found = false;
        if (seglog::batch_view::parse(o->buf.data(), o->buf.size(), bv, why))
            seglog::for_each_record(o->buf.data(), bv, [&](const seglog::record_view& r)
            {
                if (!r.value_null && r.key == o->key)
                {
                    o->image = r.value;
                    found = true;
                }
            });
        if (!found)
        {
            d(-EIO);
            return true;
        }
        return m_io->openat(tmp_fd, o->tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600, [o, d](int64_t r)
        {
            if (r >= 0)
                o->fd = static_cast<int>(r);
            d(r);
        });
    });
    ch->then([this, o](file_io::done d)
    {
        return m_io->pwrite(o->fd, o->image.data(), static_cast<uint32_t>(o->image.size()), 0,
                            [o, d](int64_t r) { d(r == static_cast<int64_t>(o->image.size()) ? 0 : (r < 0 ? r : -EIO)); });
    });
    ch->then([this, o](file_io::done d) { return m_io->sync(o->fd, true, std::move(d)); });
    ch->then([this, o, tmp_fd, data_fd](file_io::done d)
    {
        m_loop->close_fd(o->fd);
        o->fd = -1;
        return m_io->renameat(tmp_fd, o->tmp, data_fd, o->rel, std::move(d));
    });
    ch->then([this, o, data_fd](file_io::done d)
    {
        o->tmp.clear();
        return m_io->openat(data_fd, o->rel.substr(0, o->rel.find('/')), O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0,
                            [o, d](int64_t r)
                            {
                                if (r >= 0)
                                    o->leaf = static_cast<int>(r);
                                d(r);
                            });
    });
    ch->then([this, o](file_io::done d) { return m_io->sync(o->leaf, false, std::move(d)); });
    ch->run([this, o, then = std::move(then)](int64_t r) mutable
    {
        if (o->fd >= 0)
            m_loop->close_fd(o->fd);
        if (o->leaf >= 0)
            m_loop->close_fd(o->leaf);
        bucket* bb = find_bucket(o->bucket);
        if (!bb)
        {
            then(st::no_such_bucket);
            return;
        }
        if (r < 0)
        {
            if (!o->tmp.empty())
                if (!m_io->unlinkat(bb->tmp_fd, o->tmp, 0, [](int64_t) {})) {}
            then(errno_status(r));
            return;
        }
        // The file is durable; the record's tombstone makes it the key's one home, and the index says so.
        seg_end_record(*bb, o->key, static_cast<int64_t>(now_ms()), [this, o, then = std::move(then)](bool ok)
        {
            bucket* bc = find_bucket(o->bucket);
            if (!bc || !ok)
            {
                then(bc ? st::io_error : st::no_such_bucket);
                return;
            }
            seg_forget(*bc, o->key);
            if (const auto m = bc->objects.find(o->key); m != bc->objects.end())
            {
                std::string rec;
                encode_put_record(rec, o->key, m->second);
                journal_append(*bc, rec, nullptr);
            }
            ++m_totals.seg_moved_out;
            then(st::ok);
        });
    });
}

// ─── At open ────────────────────────────────────────────────────────────────

bool object_store::seg_convert(const std::string& base, recovery_report& rep, std::string& err)
{
    const std::string top = base + "/seg";
    std::error_code ec;
    if (!fs::is_directory(top, ec))
        return true;
    const std::string mine = std::to_string(m_opts.nshards) + ".";
    const auto foreign = [&]()
    {
        std::vector<std::string> out;
        for (const auto& e : fs::directory_iterator(top, ec))
        {
            const std::string n = e.path().filename().string();
            if (!n.empty() && n[0] != '.' && e.is_directory(ec) && !n.starts_with(mine))
                out.push_back(e.path().string());
        }
        return out;
    };
    if (foreign().empty())
        return true;
    // One shard of the new split writes them out while the others wait, each before it reads the bucket's files.
    const int lk = ::open((top + "/.convert").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    int locked = lk < 0 ? -1 : ::flock(lk, LOCK_EX);
    while (locked != 0 && lk >= 0 && errno == EINTR)
        locked = ::flock(lk, LOCK_EX);
    if (lk < 0 || locked != 0)
    {
        err = "cannot lock " + top + "/.convert: " + std::strerror(errno);
        if (lk >= 0)
            ::close(lk);
        return false;
    }
    const int bfd = ::open(base.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    bool ok = bfd >= 0;
    for (const std::string& dir : ok ? foreign() : std::vector<std::string>{})
    {
        seglog::log::recovered rec;
        std::string why;
        auto lg = seglog::log::open(*m_seg_ring, dir, seg_options(sync_mode::always, 1000), rec, why);
        if (!lg)
        {
            err = "cannot read the segment log " + dir + ": " + why;
            ok = false;
            break;
        }
        std::unordered_map<std::string, seg_entry> newest;
        uint64_t total = 0;
        replay_log(*lg, newest, total);
        // A record is newer than any file of its key (the order every write keeps), so it is written over it.
        std::string image;
        for (const auto& [key, e] : newest)
        {
            // A rename's mark is left behind: the record it names is written out under its old key, as it still is.
            if (e.tombstone || key.starts_with('\xff'))
                continue;
            if (!read_image(*lg, key, e.offset, image) || !write_out(bfd, tmp_name(), key, image))
            {
                err = "cannot write out the record of " + key + " from " + dir + ": " + std::strerror(errno);
                ok = false;
                break;
            }
            ++m_totals.seg_moved_out;
            ++rep.seg_records;
        }
        // Every file of the log is made durable at once, before the log that held them goes.
        if (ok && ::syncfs(bfd) != 0)
        {
            err = "cannot sync the files written out of " + dir + ": " + std::strerror(errno);
            ok = false;
        }
        if (!ok)
            break;
        lg->destroy();
        if (!fsync_dir(top, m_seg_dir_syncs))
        {
            err = "cannot sync " + top + ": " + std::strerror(errno);
            ok = false;
            break;
        }
    }
    if (bfd >= 0)
        ::close(bfd);
    ::close(lk);
    return ok;
}

bool object_store::recover_seg(bucket& b, bool replay, recovery_report& rep, std::string& err)
{
    const std::string dir = seg_dir(b);
    if (::access(dir.c_str(), F_OK) != 0)
    {
        // A journal that names records of a log that is not there names what no start can read.
        if (!b.seg_at.empty())
        {
            err = "bucket " + b.name + ": its journal names records of " + dir + ", which is missing";
            return false;
        }
        return true;
    }
    if (!seg_log(b))
    {
        err = "cannot open the segment log " + dir;
        return false;
    }
    if (!replay)
    {
        // What the journal indexes is read; the rest of the log is what no key reads.
        uint64_t live = 0;
        for (const auto& [key, off] : b.seg_at)
            if (const auto o = b.objects.find(key); o != b.objects.end())
                live += seg_record_bytes(key, o->second);
        b.seg_dead = b.seg->bytes() > live ? b.seg->bytes() - live : 0;
        m_totals.seg_dead += b.seg_dead;
        return true;
    }
    // The files were read and the journal's records left out (recover_bucket): the log says which keys are records.
    std::unordered_map<std::string, seg_entry> newest;
    uint64_t total = 0;
    replay_log(*b.seg, newest, total);
    uint64_t live = 0;
    for (auto& [key, e] : newest)
    {
        // A tombstone ends the record before it, and a file of the key that is there is newer than both.
        // A rename's mark names the new key of a record whose old key outlived it: settled once the siblings answer.
        if (key.starts_with('\xff'))
        {
            if (!e.tombstone && owner_of(b.name, std::string_view(key).substr(1)) == m_opts.shard)
                b.seg_moves.emplace_back(key.substr(1), std::move(e.to));
            continue;
        }
        if (e.tombstone || owner_of(b.name, key) != m_opts.shard)
            continue;
        if (!e.readable)
        {
            LOG_WARN(("storage: the record of \"" + key + "\" in " + dir + " has no readable header; it is left out").c_str());
            continue;
        }
        // Both a file and a live record of the key are a write a crash cut before its answer, and the record is the newer.
        if (b.objects.contains(key))
        {
            const std::string rel = object_rel_path(key);
            if (::unlinkat(b.data_fd, rel.c_str(), 0) == 0)
                ++rep.seg_files_dropped;
            if (!fsync_dir(m_opts.dir + "/" + b.name + "/data/" + rel.substr(0, rel.find('/')), m_seg_dir_syncs))
            {
                err = "cannot sync the directory of " + rel + " in bucket " + b.name;
                return false;
            }
        }
        b.objects[key] = std::move(e.meta);
        b.seg_at[key]  = e.offset;
        live += e.bytes;
        ++rep.seg_records;
    }
    b.seg_dead = total > live ? total - live : 0;
    m_totals.seg_dead += b.seg_dead;
    return true;
}

}   // namespace socketley::storage
