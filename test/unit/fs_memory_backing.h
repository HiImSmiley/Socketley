#pragma once
#include <functional>
#include <utility>
#include <vector>
// fs::backing from memory, for the file layer's unit and fuzz targets: one bucket of keys and their bytes, a folder
// being its marker or what lies under it, every answer given before the call returns.
#include <array>
#include <map>
#include <set>
#include <memory>
#include <string>

#include "shared/storage/fs_backing.h"
#include "shared/storage/fs_handles.h"

namespace socketley::fs::test
{

class memory_backing : public backing
{
public:
    std::map<std::string, std::string> objects;
    std::vector<share> share_list{{"files", "b", "", false, false, "test files"}};
    std::map<std::string, std::string> hashes;
    uint64_t total{1u << 30}, free{1u << 29};
    // The largest file, as the storage's --max-object-bytes: what a protocol refuses before a write reaches it.
    uint64_t max_bytes{256u << 20};
    // Keys whose removal the store refuses, as a policy that lets a user open a file but not delete it.
    std::set<std::string> no_remove;
    // A file's named streams by key, each name as it was made.
    std::map<std::string, std::map<std::string, std::string>> streams;

    // The Kerberos tokens a test hands out: an AP-REQ's bytes and what accepting it gives (none: refused).
    std::map<std::string, kerberos_check> tickets;

    std::vector<share> shares(const who&) override { return share_list; }
    void accept_kerberos(const who&, std::string token, std::function<void(kerberos_check)> cb) override
    {
        const auto it = tickets.find(token);
        cb(it == tickets.end() ? kerberos_check{} : it->second);
    }
    uint64_t max_file_bytes() const override { return max_bytes; }
    std::string nt_hash(std::string_view user) override
    {
        const auto it = hashes.find(std::string(user));
        return it == hashes.end() ? std::string{} : it->second;
    }

    node node_of(const std::string& key) const
    {
        node n;
        if (key.empty())
        {
            n.err = fs_err::ok;
            n.directory = true;
            return n;
        }
        if (const auto it = objects.find(key); it != objects.end())
        {
            n.err = fs_err::ok;
            n.size = it->second.size();
            n.mtime_ms = 1'700'000'000'000;
            n.etag = std::to_string(std::hash<std::string>{}(it->second));
            n.file_id = std::hash<std::string>{}(key);
            if (const auto a = attrs.find(key); a != attrs.end())
            {
                n.has_attrs = true;
                n.attrs = a->second;
            }
            if (const auto wr = written.find(key); wr != written.end())
            {
                // Floored, as the store gives it: before 1970 as many ms before and the ns past them.
                n.mtime_ms = ms_of_filetime_floor(wr->second.first, &n.mtime_sub_ns);
                n.mtime_sub_ns += wr->second.second;
            }
            if (const auto p = posix.find(key); p != posix.end())
            {
                n.has_posix = true;
                n.mode = p->second[0];
                n.uid = p->second[1];
                n.gid = p->second[2];
            }
            return n;
        }
        const std::string folder = key + "/";
        const auto it = objects.lower_bound(folder);
        if (it != objects.end() && it->first.starts_with(folder))
        {
            n.err = fs_err::ok;
            n.directory = true;
            n.file_id = std::hash<std::string>{}(folder);
        }
        return n;
    }

    // Windows attributes as FileBasicInformation sets them (the times are not kept here).
    std::map<std::string, uint32_t> attrs;
    void set_basics(const who&, const share&, std::string key, const time_set&, bool set_attrs, uint32_t a,
                    std::function<void(fs_err)> cb) override
    {
        if (!objects.count(key))
        {
            cb(fs_err::not_found);
            return;
        }
        if (set_attrs)
            attrs[key] = a;
        cb(fs_err::ok);
    }

    // A last write time set (a FILETIME and the ns past its 100), until the key's bytes are committed again.
    std::map<std::string, std::pair<int64_t, uint8_t>> written;
    void set_written(const who&, const share&, std::string key, int64_t ft, uint8_t sub,
                     std::function<void(fs_err)> cb) override
    {
        if (!objects.count(key))
        {
            cb(fs_err::not_found);
            return;
        }
        written[key] = {ft, sub};
        cb(fs_err::ok);
    }

    // A file by the id node_of gives it: the key it is under now.
    void key_of_id(const who&, const share&, uint64_t fid, uint32_t, std::function<void(fs_err, std::string)> cb) override
    {
        for (const auto& [key, bytes] : objects)
            if (!key.empty() && key.back() != '/' && std::hash<std::string>{}(key) == fid)
            {
                cb(fs_err::ok, key);
                return;
            }
        cb(fs_err::not_found, {});
    }

    void stat(const who&, const share&, std::string key, std::function<void(node)> cb) override
    {
        if (!key.empty() && key.back() == '/')
            key.pop_back();
        cb(node_of(key));
    }

    void list(const who&, const share&, std::string folder, std::string after, size_t max,
              std::function<void(fs_err, std::vector<entry>, std::string)> cb) override
    {
        std::vector<entry> out;
        std::string last;
        bool more = false;
        for (auto it = objects.lower_bound(folder); it != objects.end() && it->first.starts_with(folder); ++it)
        {
            const std::string rest = it->first.substr(folder.size());
            if (rest.empty())
                continue;
            const size_t slash = rest.find('/');
            const std::string name = rest.substr(0, slash);
            if (name == last || name <= after)
                continue;
            if (out.size() == max)
            {
                more = true;
                break;
            }
            last = name;
            entry e;
            e.name = name;
            e.n = node_of(folder + name);
            out.push_back(std::move(e));
        }
        std::string next = more ? out.back().name : std::string{};
        cb(fs_err::ok, std::move(out), std::move(next));
    }

    void read(const who&, const share&, std::string key, uint64_t off, uint32_t len,
              std::function<void(fs_err, std::string)> cb) override
    {
        const auto it = objects.find(key);
        if (it == objects.end())
        {
            cb(fs_err::not_found, {});
            return;
        }
        cb(fs_err::ok, off >= it->second.size() ? std::string{} : it->second.substr(off, len));
    }

    // A name under a folder made, written, removed: the folder's directory leases broken but for `spared`, the
    // changer's own (its ParentLeaseKey), as the storage's change hook breaks them.
    void child_touched(std::string key, const std::string& spared)
    {
        if (!key.empty() && key.back() == '/')
            key.pop_back();
        const size_t slash = key.rfind('/');
        const std::string folder = slash == std::string::npos ? std::string() : key.substr(0, slash + 1);
        breaks_sent(handles->child_changed(folder, now_ms, spared));
    }

    struct mem_staging : staging
    {
        memory_backing* b;
        std::string key, bytes;
        // The directory lease of its writers' client (fs::who::parent_lease), none once two name different ones.
        std::string parent;
        void write(uint64_t off, std::string_view d, std::function<void(fs_err)> cb) override
        {
            // A disk that holds writes up: each one is on the file and answered only at release_writes().
            if (b->hold_writes)
            {
                b->held_writes.push_back([this, off, data = std::string(d), cb = std::move(cb)]() { write(off, data, cb); });
                return;
            }
            // Nothing past the largest file, as the storage's staging refuses it (write_kept's largest()).
            if (off > b->max_bytes || d.size() > b->max_bytes - off)
            {
                cb(fs_err::too_large);
                return;
            }
            if (bytes.size() < off + d.size())
                bytes.resize(off + d.size(), '\0');
            bytes.replace(off, d.size(), d);
            // Bytes written: a last write time set before them is past, as the storage's staging drops it.
            b->written.erase(key);
            cb(fs_err::ok);
        }
        void truncate(uint64_t n, std::function<void(fs_err)> cb) override
        {
            // Past the largest file, as the storage's staging refuses it (storage_fs largest()): never held here
            // either (fuzz_sftp: a SETSTAT of 12 GB asked this string for them).
            if (n > b->max_bytes)
            {
                cb(fs_err::too_large);
                return;
            }
            bytes.resize(n, '\0');
            b->written.erase(key);
            cb(fs_err::ok);
        }
        uint64_t size() const override { return bytes.size(); }
        void read(uint64_t off, uint32_t len, std::function<void(fs_err, std::string)> cb) override
        {
            cb(fs_err::ok, off >= bytes.size() ? std::string{} : bytes.substr(off, len));
        }
        void commit(std::function<void(fs_err)> cb) override
        {
            // Held until release_commits(), as a commit to disk takes its time.
            if (b->hold_commits)
            {
                b->held_commits.push_back([this, cb]() { commit(cb); });
                return;
            }
            b->objects[key] = bytes;
            ++b->commits;
            b->child_touched(key, parent);
            cb(fs_err::ok);
        }
    };
    size_t commits{0};
    bool hold_writes{false};
    bool hold_commits{false};
    std::vector<std::function<void()>> held_commits;
    void release_commits()
    {
        hold_commits = false;
        for (auto& c : std::exchange(held_commits, {}))
            c();
    }
    std::vector<std::function<void()>> held_writes;
    void release_writes()
    {
        hold_writes = false;
        for (auto& w : std::exchange(held_writes, {}))
            w();
    }

    // The staging every open of a key writes while any has it, as the storage keeps one a shard.
    std::map<std::string, std::weak_ptr<mem_staging>> live;
    void stage(const who& w, const share&, std::string key, bool keep,
               std::function<void(fs_err, std::shared_ptr<staging>)> cb) override
    {
        if (const auto it = live.find(key); it != live.end())
            if (const auto l = it->second.lock())
            {
                if (l->parent != w.parent_lease)
                    l->parent.clear();
                if (!keep)
                    l->bytes.clear();
                cb(fs_err::ok, l);
                return;
            }
        auto s = std::make_shared<mem_staging>();
        live[key] = s;
        s->b = this;
        s->key = key;
        s->parent = w.parent_lease;
        if (keep)
            if (const auto it = objects.find(key); it != objects.end())
                s->bytes = it->second;
        cb(fs_err::ok, s);
    }

    void make_folder(const who& w, const share&, std::string key, std::function<void(fs_err)> cb) override
    {
        objects[key] = {};
        child_touched(key, w.parent_lease);
        cb(fs_err::ok);
    }

    void read_stream(const who&, const share&, std::string key, std::string name,
                     std::function<void(fs_err, std::string)> cb) override
    {
        const auto f = streams.find(key);
        const auto it = f == streams.end() ? decltype(f->second.end()){} : f->second.find(name);
        if (f == streams.end() || it == f->second.end())
            cb(fs_err::not_found, {});
        else
            cb(fs_err::ok, it->second);
    }
    void write_stream(const who&, const share&, std::string key, std::string name, std::string data, bool remove,
                      std::function<void(fs_err)> cb) override
    {
        if (remove)
            streams[key].erase(name);
        else
            streams[key][name] = std::move(data);
        cb(fs_err::ok);
    }
    void stream_names(const who&, const share&, std::string key,
                      std::function<void(fs_err, std::vector<std::string>)> cb) override
    {
        std::vector<std::string> names;
        if (const auto f = streams.find(key); f != streams.end())
            for (const auto& [name, bytes] : f->second)
                names.push_back(name);
        cb(fs_err::ok, std::move(names));
    }
    void remove(const who&, const share&, std::string key, bool tree, std::function<void(fs_err)> cb) override
    {
        if (no_remove.contains(key))
        {
            cb(fs_err::access);
            return;
        }
        if (!key.empty() && key.back() != '/' && objects.erase(key))
        {
            cb(fs_err::ok);
            return;
        }
        const std::string folder = key.empty() || key.back() == '/' ? key : key + "/";
        auto it = objects.lower_bound(folder);
        size_t under = 0;
        for (auto j = it; j != objects.end() && j->first.starts_with(folder); ++j)
            under += j->first != folder;
        if (under && !tree)
        {
            cb(fs_err::not_empty);
            return;
        }
        while (it != objects.end() && it->first.starts_with(folder))
            it = objects.erase(it);
        cb(fs_err::ok);
    }

    void move(const who&, const share&, std::string from, std::string to, bool replace,
              std::function<void(fs_err)> cb) override
    {
        // A folder: every key under it, its marker too, onto a name nothing is under yet, while no file under it is
        // open.
        if (!from.empty() && from.back() == '/')
        {
            if (to.empty() || to.back() != '/')
                to += '/';
            if (const fs_err e = handles->rename_under(from); e != fs_err::ok)
            {
                cb(e);
                return;
            }
            const auto under = [this](const std::string& p)
            {
                const auto i = objects.lower_bound(p);
                return i != objects.end() && i->first.starts_with(p);
            };
            if (!under(from))
            {
                cb(fs_err::not_found);
                return;
            }
            if (under(to))
            {
                cb(fs_err::exists);
                return;
            }
            std::map<std::string, std::string> moved;
            for (auto i = objects.lower_bound(from); i != objects.end() && i->first.starts_with(from);)
            {
                moved[to + i->first.substr(from.size())] = std::move(i->second);
                i = objects.erase(i);
            }
            objects.merge(moved);
            cb(fs_err::ok);
            return;
        }
        const auto it = objects.find(from);
        if (it == objects.end())
        {
            cb(fs_err::not_found);
            return;
        }
        if (from == to)
        {
            cb(fs_err::ok);
            return;
        }
        if (!replace && objects.contains(to))
        {
            cb(fs_err::exists);
            return;
        }
        objects[to] = it->second;
        objects.erase(from);
        cb(fs_err::ok);
    }

    void space(const who&, const share&, std::function<void(uint64_t, uint64_t)> cb) override { cb(total, free); }
    // A file's POSIX mode, uid and gid as set_posix set them.
    std::map<std::string, std::array<uint32_t, 3>> posix;
    void set_posix(const who&, const share&, std::string key, bool set_mode, uint32_t mode, bool set_owner,
                   uint32_t uid, uint32_t gid, std::function<void(fs_err)> cb) override
    {
        if (!objects.contains(key))
        {
            cb(fs_err::not_found);
            return;
        }
        auto [it, fresh] = posix.try_emplace(key, std::array<uint32_t, 3>{0, 1000, 1000});
        if (set_mode)
            it->second[0] = mode & 07777;
        if (set_owner)
        {
            it->second[1] = uid;
            it->second[2] = gid;
        }
        cb(fs_err::ok);
    }

    // The key's bytes while it has any, and the bytes it was opened with once it is gone, as an object file's
    // descriptor keeps them.
    struct mem_handle : handle
    {
        std::shared_ptr<handle_table> table;
        const std::map<std::string, std::string>* objects{nullptr};
        // The backing, gone before its handles in a fuzz run's teardown, which `alive` tells.
        memory_backing* owner{nullptr};
        std::shared_ptr<bool> alive;
        uint64_t id{0};
        std::string key, bytes, lease;
        std::shared_ptr<std::function<void(const lease_break&)>> sink{
            std::make_shared<std::function<void(const lease_break&)>>()};
        ~mem_handle() override
        {
            if (!table->release(id).empty() && *alive)
                owner->locks_changed();
        }
        void on_break(std::function<void(const lease_break&)> fn) override { *sink = std::move(fn); }
        void ack(uint32_t state, std::function<void(fs_err)> cb) override
        {
            std::string k;
            std::vector<lease_break> br;
            const fs_err e = table->ack(id, lease, state, k, *alive ? owner->now_ms : 0, br);
            if (e == fs_err::ok && *alive)
            {
                owner->breaks_sent(std::move(br));
                owner->locks_changed();
            }
            cb(e);
        }
        // Where another open's ask to have this one's writes committed goes: kept, for a test to ask as the storage's
        // table does.
        std::function<void(std::function<void()>)> flush;
        void on_flush(std::function<void(std::function<void()>)> fn) override { flush = std::move(fn); }
        void renaming(std::function<void(fs_err)> cb) override { renaming_onto({}, std::move(cb)); }
        void renaming_onto(std::string to, std::function<void(fs_err)> cb) override
        {
            std::vector<lease_break> br;
            const fs_err e = *alive ? table->renaming(key, lease, owner->now_ms, br, to) : fs_err::ok;
            if (*alive)
                owner->breaks_sent(std::move(br));
            cb(e);
        }
        void written() override
        {
            if (*alive && breaks_on_write(table->leases_of(key), lease))
                owner->breaks_sent(table->written(key, lease, owner->now_ms));
        }
        void read(uint64_t off, uint32_t len, std::function<void(fs_err, std::string)> cb) override
        {
            if (const auto l = live_of())
            {
                l->read(off, len, std::move(cb));
                return;
            }
            if (const auto it = objects->find(key); it != objects->end())
                bytes = it->second;
            cb(fs_err::ok, off >= bytes.size() ? std::string{} : bytes.substr(off, len));
        }
        void renamed(std::string to) override
        {
            key = to;
            if (!table->rename(id, to).empty() && *alive)
                owner->locks_changed();
        }
        void relock(std::vector<range_req> give_up, std::vector<range_req> take, std::function<void(fs_err)> cb) override
        {
            std::string k;
            const fs_err e = table->relock(id, give_up, take, k);
            if (e == fs_err::ok && *alive)
                owner->locks_changed();
            cb(e);
        }
        void lock(std::vector<range_req> ranges, bool unlock, std::function<void(fs_err)> cb) override
        {
            std::string k;
            const fs_err e = unlock ? table->unlock(id, ranges, k) : table->lock(id, ranges, k);
            if ((e == fs_err::ok || unlock) && *alive)
                owner->locks_changed();
            cb(e);
        }
        std::shared_ptr<mem_staging> live_of() const
        {
            if (!*alive)
                return nullptr;
            const auto it = owner->live.find(key);
            return it == owner->live.end() ? nullptr : it->second.lock();
        }
        bool staged_size(uint64_t& size) const override
        {
            const auto l = live_of();
            if (l)
                size = l->bytes.size();
            return l != nullptr;
        }
        bool blocked(uint64_t off, uint64_t len, bool write) const override
        {
            return range_blocked(table->ranges_of(key), id, off, len, write);
        }
    };
    // Handle caching granted, so the SMB server's unit tests break it as a client would see it.
    std::shared_ptr<handle_table> handles{[] {
        auto t = std::make_shared<handle_table>();
        t->grant_handles(true);
        return t;
    }()};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    std::vector<std::weak_ptr<std::function<void()>>> watchers;
    size_t lock_changes{0};
    ~memory_backing() override { *m_alive = false; }
    void watch_locks(std::weak_ptr<std::function<void()>> fn) override { watchers.push_back(std::move(fn)); }
    // A change wakes the waiting locks at the next wake(), as the storage wakes them on its loop's next turn.
    void locks_changed() { ++lock_changes; }
    void wake()
    {
        if (lock_changes == woken)
            return;
        woken = lock_changes;
        auto told = std::move(pending_breaks);
        pending_breaks.clear();
        for (const lease_break& b : told)
            if (const auto it = sinks.find(b.open); it != sinks.end())
                if (const auto fn = it->second.lock(); fn && *fn)
                    (*fn)(b);
        auto now = watchers;
        for (const auto& w : now)
            if (const auto fn = w.lock())
                (*fn)();
    }
    size_t woken{0};
    uint64_t next_handle{1};
    // The breaks decided, told each to its open's sink at the next wake(), and the time the table decides at.
    std::vector<lease_break> pending_breaks;
    std::map<uint64_t, std::weak_ptr<std::function<void(const lease_break&)>>> sinks;
    int64_t now_ms{0};
    void breaks_sent(std::vector<lease_break> b)
    {
        if (b.empty())
            return;
        pending_breaks.insert(pending_breaks.end(), b.begin(), b.end());
        locks_changed();
    }
    void open(const who&, const share&, std::string key, open_ask ask,
              std::function<void(fs_err, std::shared_ptr<handle>, open_got)> cb) override
    {
        const uint64_t id = next_handle++;
        open_got got;
        std::vector<lease_break> breaks;
        // A named stream's open is an entry of its own (its bytes are the protocol's).
        const bool stream = !ask.stream.empty();
        key = table_key(std::move(key), ask);
        const auto before = handles->leases_of(key);
        const fs_err e = handles->admit(key, id, ask, now_ms, got, breaks);
        breaks_sent(std::move(breaks));
        if (handles->leases_of(key) != before)
            locks_changed();
        if (e != fs_err::ok)
        {
            cb(e, nullptr, {});
            return;
        }
        auto h = std::make_shared<mem_handle>();
        h->lease = got.lease_state || got.breaking ? ask.lease.key : std::string{};
        sinks[id] = h->sink;
        h->table = handles;
        h->objects = &objects;
        h->owner = this;
        h->alive = m_alive;
        h->id = id;
        h->key = key;
        if (const auto it = objects.find(key); !stream && it != objects.end())
            h->bytes = it->second;
        cb(fs_err::ok, h, got);
    }
};

}   // namespace socketley::fs::test
