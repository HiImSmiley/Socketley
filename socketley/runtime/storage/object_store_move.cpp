// A rename of an object without copying its bytes.
//
// The owner of the old key writes the new key into a slot of the file's header and links the file into the
// bucket's tmp directory; the owner of the new key commits that link as its object, as it commits any body; the
// old key is then removed, which unlinks only its own name. Until the commit, the file is still the old key's
// (open_file takes a header whose rename is in flight from it), and a crash anywhere in between is settled by
// the next start: a file whose rename slot names a key whose path holds the same file is the old name of a
// rename that was made, and is unlinked; any other is rolled back to its old key.
//
// A record is renamed into a record of the new key's owner, with no file written: a mark in the old key's log names
// the new key until the old key is removed, and a start that finds the mark asks whether the new key holds the same
// version (seg_settle_moves), as a file's rename slot asks of the new key's path.
#include "object_store.h"

#include <csignal>

#include <fcntl.h>
#include <sys/stat.h>

#include "../../shared/persist/segment_log_batch.h"
#include "../../shared/util/logging.h"

namespace socketley::storage
{

struct object_store::move_state
{
    std::shared_ptr<bool> alive;
    std::string   bname, from, to;
    bool          replace{false};
    change_origin who;
    std::function<void(st)> cb;
    object_meta   meta;
    std::string   head;
    std::string   link;
    int           fd{-1};
    // The lane of `from` is held, which every step until the link lets go of.
    bool          laned{false};
    // A record's rename: its new record's image, and whether its mark is written (seg_renaming holds `from`).
    std::string   image;
    bool          record{false};
};

void object_store::kill_in_move(std::string_view step, std::string_view from) const
{
    if (m_kill_in_move.empty())
        return;
    const std::string_view want(m_kill_in_move);
    const size_t colon = want.find(':');
    if (colon == std::string_view::npos || want.substr(0, colon) != step || !from.starts_with(want.substr(colon + 1)))
        return;
    LOG_WARN(("storage: killed in a rename at \"" + std::string(step) + "\" (SOCKETLEY_STORAGE_KILL_IN_MOVE)").c_str());
    ::raise(SIGKILL);
}

void object_store::move(std::string_view bucket_name, std::string_view from, std::string_view to, bool replace,
                        change_origin who, std::function<void(st)> cb)
{
    const uint32_t owner = owner_of(bucket_name, from);
    if (owner == m_opts.shard)
    {
        move_local(bucket_name, from, to, replace, std::move(who), std::move(cb));
        return;
    }
    if (!m_peers)
    {
        cb(st::unavailable);
        return;
    }
    m_peers->move(owner, std::string(bucket_name), std::string(from), std::string(to), replace, std::move(who),
                  std::move(cb));
}

void object_store::move_local(std::string_view bucket_name, std::string_view from, std::string_view to, bool replace,
                              change_origin who, std::function<void(st)> cb)
{
    bucket* b = find_bucket(bucket_name);
    if (!b || b->closing)
    {
        cb(st::no_such_bucket);
        return;
    }
    if (!owns(bucket_name, from))
    {
        LOG_WARN(("storage: a rename of a key that shard " + std::to_string(owner_of(bucket_name, from)) +
                  " owns reached shard " + std::to_string(m_opts.shard)).c_str());
        cb(st::io_error);
        return;
    }
    if (const st bad = key_name_status(to); bad != st::ok)
    {
        cb(bad);
        return;
    }
    if (from == to)
    {
        cb(b->objects.contains(std::string(from)) ? st::ok : st::no_such_key);
        return;
    }
    // A versioned key's latest moves to versions/ when it is replaced or removed, which a file with two names
    // cannot do; such a bucket's rename is a copy, as it was.
    if (!versioning_settled(*b) || b->vstate != versioning::off)
    {
        cb(versioning_settled(*b) ? st::not_supported : st::unavailable);
        return;
    }
    ++b->active_ops;
    ++m_inflight;
    auto mv     = std::make_shared<move_state>();
    mv->alive   = m_alive;
    mv->bname   = std::string(bucket_name);
    mv->from    = std::string(from);
    mv->to      = std::string(to);
    mv->replace = replace;
    mv->who     = std::move(who);
    mv->cb      = std::move(cb);
    // A file takes a second name and a record has none, so a record is written out to a file of its own first.
    const auto body = [this, mv]()
    {
        mv->laned = true;
        bucket* bp = find_bucket(mv->bname);
        if (!bp)
        {
            move_end(mv, st::no_such_bucket);
            return;
        }
        const auto found = bp->objects.find(mv->from);
        if (found == bp->objects.end())
        {
            move_end(mv, st::no_such_key);
            return;
        }
        // A tiered object's bytes are named in the tier by its key.
        if (is_tiered(found->second))
        {
            move_end(mv, st::not_supported);
            return;
        }
        mv->meta = found->second;
        move_slot(mv);
    };
    lane_enter(*b, mv->from, [this, mv, body]()
    {
        auto by_file = [this, mv, body]()
        {
            as_file(mv->bname, mv->from, [this, mv, body](st s)
            {
                if (!*mv->alive)
                    return;
                if (s == st::ok)
                {
                    body();
                    return;
                }
                mv->laned = true;
                move_end(mv, s);
            });
        };
        if (bucket* bp = find_bucket(mv->bname); bp && bp->seg_at.contains(mv->from))
        {
            move_record(mv, std::move(by_file));
            return;
        }
        by_file();
    });
}

void object_store::move_record(std::shared_ptr<move_state> mv, std::function<void()> by_file)
{
    mv->laned = true;
    bucket* b = find_bucket(mv->bname);
    if (!b)
    {
        move_end(mv, st::no_such_bucket);
        return;
    }
    const auto found = b->objects.find(mv->from);
    const auto off = b->seg_at.find(mv->from);
    if (found == b->objects.end() || off == b->seg_at.end())
    {
        move_end(mv, st::no_such_key);
        return;
    }
    if (b->seg_renaming.contains(mv->from))
    {
        move_end(mv, st::busy);
        return;
    }
    mv->meta = found->second;
    seglog::span sp;
    if (!b->seg || b->seg->read(off->second.off, 1, sp) != seglog::read_status::ok || sp.len == 0)
    {
        move_end(mv, st::io_error);
        return;
    }
    auto buf = std::make_shared<std::string>(sp.len, '\0');
    const bool q = m_io->pread(sp.fd, buf->data(), sp.len, sp.pos, [this, mv, buf, by_file](int64_t n)
    {
        if (!*mv->alive)
            return;
        if (n != static_cast<int64_t>(buf->size()))
        {
            move_end(mv, n < 0 ? errno_status(n) : st::io_error);
            return;
        }
        std::string_view image;
        seglog::batch_view bv;
        const char* why = nullptr;
        if (seglog::batch_view::parse(buf->data(), buf->size(), bv, why))
            seglog::for_each_record(buf->data(), bv, [&](const seglog::record_view& r)
            {
                if (!r.value_null && r.key == mv->from)
                    image = r.value;
            });
        const decoded_header d = decode_object_header(image);
        if (image.empty() || d.status != header_status::ok || d.key != mv->from || !same_version(d.meta, mv->meta))
        {
            LOG_WARN(("storage: the record of \"" + mv->from + "\" is not the version its index names; it is not renamed").c_str());
            move_end(mv, st::io_error);
            return;
        }
        // The record keeps the id it had under its old key (8.2.1), as a renamed file does.
        const uint64_t fid = file_id_of(mv->meta, mv->bname, mv->from);
        set_file_id(mv->meta, fid);
        uint64_t at = 0;
        const std::string slot = encode_rename_slot(d, mv->to, {}, at, fid);
        if (slot.empty() || at + slot.size() > image.size())
        {
            by_file();
            return;
        }
        mv->image.assign(image);
        mv->image.replace(at, slot.size(), slot);
        bucket* bm = find_bucket(mv->bname);
        if (!bm)
        {
            move_end(mv, st::no_such_bucket);
            return;
        }
        bm->seg_renaming.insert(mv->from);
        mv->record = true;
        seg_append(*bm, seg_move_key(mv->from), &mv->to, static_cast<int64_t>(now_ms()), [this, mv](const seg_loc& marked)
        {
            if (!*mv->alive)
                return;
            if (marked.off < 0)
            {
                move_end(mv, st::io_error);
                return;
            }
            kill_in_move("slot", mv->from);
            kill_in_move("link", mv->from);
            // `from` is free for whatever comes next of it while the new key commits, as after a file's link.
            mv->laned = false;
            lane_leave(mv->bname, mv->from);
            commit_request rq;
            rq.bucket     = mv->bname;
            rq.key        = mv->to;
            rq.meta       = mv->meta;
            rq.image      = std::move(mv->image);
            rq.cause      = change_cause::copy;
            rq.who        = mv->who;
            rq.relaxed    = mv->who.until_flush;
            rq.moved      = true;
            rq.moved_from = mv->from;
            if (!mv->replace)
                rq.cond.if_none_match = "*";
            clear_cluster_extra(rq.meta);
            commit(std::move(rq), [this, mv](put_result p)
            {
                if (!*mv->alive)
                    return;
                if (p.status == st::ok)
                {
                    kill_in_move("committed", mv->from);
                    move_drop_old(mv);
                    return;
                }
                // Another shard's commit whose answer was lost may still land, so the mark is left for the next start.
                if (owner_of(mv->bname, mv->to) != m_opts.shard && (p.status == st::io_error || p.status == st::unavailable))
                {
                    ++m_unsettled_moves;
                    LOG_WARN(("storage: the rename of \"" + mv->from + "\" to \"" + mv->to +
                              "\" was not answered; the next start settles it").c_str());
                    // Its mark stays the newest of `from`, so a second rename of it is busy until then.
                    mv->record = false;
                    move_end(mv, p.status);
                    return;
                }
                seg_unmark(mv->bname, mv->from);
                move_end(mv, p.status);
            });
        }, true);
    });
    if (!q)
        move_end(mv, st::io_error);
}

void object_store::move_slot(std::shared_ptr<move_state> mv)
{
    bucket* b = find_bucket(mv->bname);
    if (!b)
    {
        move_end(mv, st::no_such_bucket);
        return;
    }
    const bool q = m_io->openat(b->data_fd, object_rel_path(mv->from), O_RDWR | O_CLOEXEC, 0, [this, mv](int64_t fd)
    {
        if (!*mv->alive)
            return;
        if (fd < 0)
        {
            move_end(mv, errno_status(fd));
            return;
        }
        mv->fd = static_cast<int>(fd);
        // The slots are in the first 4 KiB and every header fits in 64.
        const bool q2 = m_io->pread(mv->fd, header_room(mv->head), header_read_bytes, 0,
            [this, mv](int64_t n)
            {
                if (!*mv->alive)
                    return;
                if (n < 0)
                {
                    move_end(mv, errno_status(n));
                    return;
                }
                mv->head.resize(static_cast<size_t>(n));
                const decoded_header d = decode_object_header(mv->head);
                if (d.status == header_status::ok && d.key != mv->from && d.moved_from == mv->from)
                {
                    // Another rename of it has written its slot and not yet removed it.
                    move_end(mv, st::busy);
                    return;
                }
                if (d.status != header_status::ok || d.key != mv->from || !same_version(d.meta, mv->meta))
                {
                    LOG_WARN(("storage: the header of the object \"" + mv->from +
                              "\" is not the version its index names; it is not renamed").c_str());
                    move_end(mv, st::io_error);
                    return;
                }
                uint64_t at = 0;
                // The file keeps the id it had under its old key (8.2.1): in the slot for a start that reads the
                // header, and in the meta the new key's owner indexes it with.
                const uint64_t fid = file_id_of(mv->meta, mv->bname, mv->from);
                set_file_id(mv->meta, fid);
                auto slot = std::make_shared<std::string>(encode_rename_slot(d, mv->to, mv->from, at, fid));
                if (slot->empty())
                {
                    move_end(mv, st::not_supported);
                    return;
                }
                const bool q3 = m_io->pwrite(mv->fd, slot->data(), static_cast<uint32_t>(slot->size()), at,
                    [this, mv, slot](int64_t r)
                    {
                        if (!*mv->alive)
                            return;
                        // A short write is a slot whose checksum fails, which leaves the key as it was.
                        if (r != static_cast<int64_t>(slot->size()))
                        {
                            move_end(mv, r < 0 ? errno_status(r) : st::io_error);
                            return;
                        }
                        // A rename its client's FLUSH makes durable (until_flush): the slot, the commit and the removal
                        // each without their syncs, which the group sync makes.
                        if (mv->who.until_flush)
                        {
                            names_unsynced_now();
                            kill_in_move("slot", mv->from);
                            move_commit(mv);
                            return;
                        }
                        const bool q4 = m_io->sync(mv->fd, true, [this, mv](int64_t r2)
                        {
                            if (!*mv->alive)
                                return;
                            ++m_totals.fsyncs;
                            if (r2 < 0)
                            {
                                move_back(mv, st::io_error);
                                return;
                            }
                            kill_in_move("slot", mv->from);
                            move_commit(mv);
                        });
                        if (!q4)
                            move_back(mv, st::io_error);
                    });
                if (!q3)
                    move_end(mv, st::io_error);
            });
        if (!q2)
            move_end(mv, st::io_error);
    });
    if (!q)
        move_end(mv, st::io_error);
}

void object_store::move_commit(std::shared_ptr<move_state> mv)
{
    bucket* b = find_bucket(mv->bname);
    if (!b)
    {
        move_end(mv, st::no_such_bucket);
        return;
    }
    mv->link = tmp_name();
    const bool q = m_io->linkat(b->data_fd, object_rel_path(mv->from), b->tmp_fd, mv->link, [this, mv](int64_t r)
    {
        if (!*mv->alive)
            return;
        if (r < 0)
        {
            move_back(mv, errno_status(r));
            return;
        }
        // Versioning turned on since the rename began would version the new key with a file that has two names.
        bucket* bl = find_bucket(mv->bname);
        if (!bl || !versioning_settled(*bl) || bl->vstate != versioning::off)
        {
            if (::unlinkat(bl ? bl->tmp_fd : -1, mv->link.c_str(), 0) < 0) {}
            move_back(mv, bl ? st::not_supported : st::no_such_bucket);
            return;
        }
        kill_in_move("link", mv->from);
        // The link is the new key's to commit, and `from` is free for whatever comes next of it.
        m_loop->close_fd(mv->fd);
        mv->fd = -1;
        mv->laned = false;
        lane_leave(mv->bname, mv->from);
        commit_request rq;
        rq.bucket   = mv->bname;
        rq.key      = mv->to;
        rq.tmp_name = mv->link;
        rq.meta     = mv->meta;
        rq.cause    = change_cause::copy;
        rq.who      = mv->who;
        rq.relaxed  = mv->who.until_flush;
        rq.moved    = true;
        rq.moved_from = mv->from;
        if (!mv->replace)
            rq.cond.if_none_match = "*";
        // The stamp another node of a cluster wrote it with is the old key's, and the commit gives the new key its own.
        clear_cluster_extra(rq.meta);
        commit(std::move(rq), [this, mv](put_result p)
        {
            if (!*mv->alive)
                return;
            if (p.status == st::ok)
            {
                kill_in_move("committed", mv->from);
                move_drop_old(mv);
                return;
            }
            // Another shard's commit whose answer was lost may still land, so the slot is left for the next start.
            if (owner_of(mv->bname, mv->to) != m_opts.shard && (p.status == st::io_error || p.status == st::unavailable))
            {
                ++m_unsettled_moves;
                LOG_WARN(("storage: the rename of \"" + mv->from + "\" to \"" + mv->to +
                          "\" was not answered; the next start settles it").c_str());
                move_end(mv, p.status);
                return;
            }
            move_back(mv, p.status);
        });
    });
    if (!q)
        move_back(mv, st::io_error);
}

void object_store::move_drop_old(std::shared_ptr<move_state> mv)
{
    if (mv->fd >= 0)
    {
        m_loop->close_fd(mv->fd);
        mv->fd = -1;
    }
    if (mv->laned)
    {
        mv->laned = false;
        lane_leave(mv->bname, mv->from);
    }
    const object_meta moved = mv->meta;
    if (mv->record)
        if (bucket* b = find_bucket(mv->bname))
            b->seg_unmark_with_end.insert(mv->from);
    remove_local(mv->bname, mv->from, [this, mv](st s, bool)
    {
        if (!*mv->alive)
            return;
        // The mark is ended by the tombstone's batch, or here when the removal wrote none.
        bucket* b = find_bucket(mv->bname);
        const bool owed = mv->record && b && b->seg_unmark_with_end.erase(mv->from);
        if (s == st::ok)
        {
            kill_in_move("removed", mv->from);
            if (owed)
                seg_unmark(mv->bname, mv->from);
        }
        // The rename is made once `to` is committed; a removal that failed leaves `from` a second name of it,
        // which the next start unlinks.
        if (s != st::ok)
        {
            mv->record = false;
            ++m_unsettled_moves;
            LOG_WARN(("storage: \"" + mv->from + "\" was renamed to \"" + mv->to +
                      "\" and is left under its old name too until the next start").c_str());
        }
        move_end(mv, st::ok);
    }, [moved](const object_meta& m) { return same_version(m, moved); }, change_cause::renamed, mv->who);
}

void object_store::move_back(std::shared_ptr<move_state> mv, st why)
{
    // Under the lane still, the file is as the slot left it; after it, only while it still says so.
    const auto rewrite = [this, mv, why]()
    {
        bucket* b = find_bucket(mv->bname);
        if (!b)
        {
            move_end(mv, why);
            return;
        }
        const auto undo = [this, mv, why](int fd)
        {
            mv->fd = fd;
            const bool q = m_io->pread(fd, header_room(mv->head), header_read_bytes, 0,
                [this, mv, why](int64_t n)
                {
                    if (!*mv->alive)
                        return;
                    mv->head.resize(n < 0 ? 0 : static_cast<size_t>(n));
                    const decoded_header d = decode_object_header(mv->head);
                    // A commit that failed after its rename (a directory's sync) made the rename all the same.
                    bucket* bb = find_bucket(mv->bname);
                    struct stat here{}, there{};
                    if (bb && d.status == header_status::ok && d.key == mv->to && d.moved_from == mv->from &&
                        ::fstat(mv->fd, &here) == 0 &&
                        ::fstatat(bb->data_fd, object_rel_path(mv->to).c_str(), &there, 0) == 0 &&
                        here.st_ino == there.st_ino && here.st_dev == there.st_dev)
                    {
                        move_drop_old(mv);
                        return;
                    }
                    uint64_t at = 0;
                    auto slot = std::make_shared<std::string>();
                    if (d.status == header_status::ok && d.key == mv->to && d.moved_from == mv->from)
                        *slot = encode_rename_slot(d, mv->from, {}, at);
                    if (slot->empty())
                    {
                        move_end(mv, why);
                        return;
                    }
                    const bool q2 = m_io->pwrite(mv->fd, slot->data(), static_cast<uint32_t>(slot->size()), at,
                        [this, mv, why, slot](int64_t r)
                        {
                            if (!*mv->alive)
                                return;
                            if (r != static_cast<int64_t>(slot->size()) ||
                                !m_io->sync(mv->fd, true, [this, mv, why](int64_t)
                                {
                                    if (*mv->alive)
                                        move_end(mv, why);
                                }))
                            {
                                ++m_unsettled_moves;
                                LOG_WARN(("storage: the rename of \"" + mv->from +
                                          "\" could not be undone in its header; the next start does it").c_str());
                                move_end(mv, why);
                            }
                        });
                    if (!q2)
                        move_end(mv, why);
                });
            if (!q)
                move_end(mv, why);
        };
        if (mv->fd >= 0)
        {
            undo(mv->fd);
            return;
        }
        const bool q = m_io->openat(b->data_fd, object_rel_path(mv->from), O_RDWR | O_CLOEXEC, 0,
                                    [this, mv, why, undo](int64_t fd)
        {
            if (!*mv->alive)
                return;
            if (fd < 0)
            {
                move_end(mv, why);
                return;
            }
            undo(static_cast<int>(fd));
        });
        if (!q)
            move_end(mv, why);
    };
    if (mv->laned)
    {
        rewrite();
        return;
    }
    bucket* b = find_bucket(mv->bname);
    if (!b)
    {
        move_end(mv, why);
        return;
    }
    mv->laned = true;
    lane_enter(*b, mv->from, rewrite);
}

void object_store::move_end(std::shared_ptr<move_state> mv, st s)
{
    if (mv->fd >= 0)
    {
        m_loop->close_fd(mv->fd);
        mv->fd = -1;
    }
    if (mv->laned)
    {
        mv->laned = false;
        lane_leave(mv->bname, mv->from);
    }
    if (bucket* b = find_bucket(mv->bname))
    {
        if (mv->record)
            b->seg_renaming.erase(mv->from);
        --b->active_ops;
    }
    --m_inflight;
    if (s == st::ok)
        ++m_totals.moves;
    auto cb = std::move(mv->cb);
    cb(s);
}

}   // namespace socketley::storage
