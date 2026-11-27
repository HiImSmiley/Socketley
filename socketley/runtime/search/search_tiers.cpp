// Tiers of an index's files (plan 6.2, P3): with --archive, each partition's segment files and MANIFEST are copied to
// the bucket once it has been quiet ten minutes -- a snapshot of hard links, so a merge meanwhile takes nothing from
// under the copy, each segment file put once (they never change), the MANIFEST last.  With --keep beside it, a day
// index past its time is dropped here only once its copy is whole, and listed as frozen: a request that names it reads
// it back from the bucket and opens it, answered 503 with Retry-After until then, and --keep leaves it a day.
// --scrub reads every segment file back once in its period on the lane and checks its CRC32C; a damaged one that the
// bucket holds is put back from there.
#include "search_run.h"

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <charconv>

#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/logging.h"
#include "search_instance.h"
#include "search_json.h"

namespace socketley::search
{

namespace
{

constexpr int64_t quiet_ns = 600'000'000'000LL;
constexpr int64_t a_day_ns = 86'400'000'000'000LL;
constexpr size_t most_file = size_t{2} << 30;

std::vector<std::string> files_in(const std::string& dir)
{
    std::vector<std::string> out;
    if (DIR* d = ::opendir(dir.c_str()))
    {
        while (const dirent* e = ::readdir(d))
            if (e->d_name[0] != '.')
                out.emplace_back(e->d_name);
        ::closedir(d);
    }
    return out;
}

void drop_tree(const std::string& dir)
{
    for (const std::string& n : files_in(dir))
    {
        const std::string p = dir + "/" + n;
        struct stat st{};
        if (::lstat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode))
            drop_tree(p);
        else
            ::unlink(p.c_str());
    }
    ::rmdir(dir.c_str());
}

}   // namespace

void search_run::setup_archive()
{
    const std::string url(m_owner.get_archive());
    if (url.empty())
        return;
    m_bucket = std::make_unique<archive_bucket>(m_loop, m_io, m_lane, std::string(m_owner.get_name()));
    std::string why;
    if (!m_bucket->configure(url, std::string(m_owner.get_archive_credentials()), why))
    {
        LOG_WARN(("search " + std::string(m_owner.get_name()) + ": --archive " + why).c_str());
        m_bucket.reset();
        return;
    }
    load_archived();
}

void search_run::load_archived()
{
    std::string text;
    if (!read_whole_file(m_dir + "/archived", text))
        return;
    jvalue v;
    if (!json::json_reader(text, json::json_policy{16, true, false, false}).document(v))
        return;
    if (const jvalue* parts = value_at(v, "parts"))
        for (const auto& [key, p] : parts->members)
        {
            archived_part a;
            if (const jvalue* g = value_at(p, "generation"))
                std::from_chars(g->s.data(), g->s.data() + g->s.size(), a.generation);
            if (const jvalue* f = value_at(p, "files"))
                for (const jvalue& n : f->items)
                {
                    a.files.push_back(n.s);
                    m_in_bucket.insert(key + "/" + n.s);
                }
            m_archived[key] = std::move(a);
        }
    if (const jvalue* fz = value_at(v, "frozen"))
        for (const auto& [uid, f] : fz->members)
        {
            frozen_index z;
            if (const jvalue* p = value_at(f, "partitions"))
                std::from_chars(p->s.data(), p->s.data() + p->s.size(), z.partitions);
            if (const jvalue* c = value_at(f, "createdAt"))
                std::from_chars(c->s.data(), c->s.data() + c->s.size(), z.created_ns);
            m_frozen[uid] = z;
        }
}

void search_run::save_archived()
{
    std::string out = "{\"parts\":{";
    bool first = true;
    for (const auto& [key, a] : m_archived)
    {
        out += std::string(first ? "" : ",") + jstr(key) + ":{\"generation\":" + std::to_string(a.generation) +
               ",\"files\":[";
        for (size_t i = 0; i < a.files.size(); ++i)
            out += (i ? "," : "") + jstr(a.files[i]);
        out += "]}";
        first = false;
    }
    out += "},\"frozen\":{";
    first = true;
    for (const auto& [uid, z] : m_frozen)
    {
        out += std::string(first ? "" : ",") + jstr(uid) + ":{\"partitions\":" + std::to_string(z.partitions) +
               ",\"createdAt\":\"" + std::to_string(z.created_ns) + "\"}";
        first = false;
    }
    out += "}}";
    const std::string path = m_dir + "/archived";
    m_lane.submit(0, [path, out] { replace_file(path, out, durability::data_and_dir); }, [] {});
}

bool search_run::archived_whole(const api_index& ix) const
{
    for (uint32_t k = 0; k < ix.parts.size(); ++k)
    {
        if (!ix.parts[k])
            return false;
        const auto it = m_archived.find(ix.uid + "/" + std::to_string(k));
        if (it == m_archived.end() || it->second.generation != ix.parts[k]->stats().generation)
            return false;
    }
    return true;
}

void search_run::archive_tick()
{
    if (!m_bucket)
        return;
    m_bucket->tick();
    if (!m_archiving.empty() || !m_restoring.empty() || m_stopped)
        return;
    const int64_t now = now_ns();
    for (const auto& [uid, ix] : m_indexes)
        for (uint32_t k = 0; k < ix->parts.size(); ++k)
        {
            if (!ix->parts[k] || !ix->writes[k])
                continue;
            const auto f = ix->parts[k]->stats();
            const auto it = m_archived.find(uid + "/" + std::to_string(k));
            if ((it != m_archived.end() && it->second.generation == f.generation) || f.ram_segments > 0)
                continue;
            if (now - ix->last_write_ns < quiet_ns && !m_freeze_wanted.count(uid))
                continue;
            archive_part(uid, k);
            return;
        }
}

void search_run::archive_part(const std::string& uid, uint32_t k)
{
    api_index* ix = find_index(uid);
    if (!ix || !ix->parts[k])
        return;
    const std::string key = uid + "/" + std::to_string(k);
    const std::string stage = m_dir + "/archive-stage/" + uid + "-" + std::to_string(k);
    const uint64_t generation = ix->parts[k]->stats().generation;
    // The links are made here, a few calls on the directory; the bytes go from the files to the bucket by sendfile.
    drop_tree(stage);
    ::mkdir((m_dir + "/archive-stage").c_str(), 0700);
    std::string why;
    if (!ix->parts[k]->snapshot(stage, why))
    {
        LOG_WARN(("search " + std::string(m_owner.get_name()) + ": index " + uid + " cannot be staged for the archive: " +
                  why).c_str());
        drop_tree(stage);
        return;
    }
    std::vector<std::string> files = files_in(stage);
    std::erase(files, std::string("MANIFEST"));
    files.push_back("MANIFEST");
    m_archiving = key;
    auto left = std::make_shared<size_t>(files.size());
    auto failed = std::make_shared<bool>(false);
    std::weak_ptr<bool> alive = m_alive;
    for (const std::string& name : files)
    {
        const std::string object = key + "/" + name;
        const auto done = [this, alive, left, failed, key, stage, files, generation, object, uid](bool ok, std::string w) {
            const auto held = alive.lock();
            if (!held || !*held)
                return;
            if (ok)
            {
                m_in_bucket.insert(object);
                m_archive_said = false;
            }
            else if (!*failed)
            {
                *failed = true;
                if (!m_archive_said)
                    LOG_WARN(("search " + std::string(m_owner.get_name()) + ": the archive did not take " + object + ": " +
                          w + "; tried again at each tick").c_str());
                m_archive_said = true;
            }
            if (--*left)
                return;
            m_archiving.clear();
            m_lane.submit(0, [stage] { drop_tree(stage); }, [] {});
            if (*failed)
                return;
            m_archived[key] = archived_part{generation, files};
            save_archived();
        };
        // A segment file never changes, so one put already is not put again; the MANIFEST always is.
        if (name != "MANIFEST" && m_in_bucket.count(object))
            done(true, {});
        else
            m_bucket->put(object, stage + "/" + name, done);
    }
}

bool search_run::freeze(const std::string& uid)
{
    api_index* ix = find_index(uid);
    if (!ix)
        return false;
    // Not while its journal names tasks: read back from the archive later, their lines may be gone.
    if (!archived_whole(*ix) || !ix->journal_tasks.empty())
    {
        // Copied first, at the next tick, quiet or not.
        m_freeze_wanted.insert(uid);
        return false;
    }
    m_freeze_wanted.erase(uid);
    m_frozen[uid] = frozen_index{ix->partitions, ix->created_ns};
    ++m_frozen_count;
    save_archived();
    return true;
}

std::optional<search_run::response> search_run::frozen_answer(const request& r, bool typesense)
{
    if (m_frozen.empty())
        return std::nullopt;
    const auto& p = r.parts;
    std::string uid;
    if (p.size() >= 2 && (p[0] == "indexes" || (typesense && p[0] == "collections")))
        uid = p[1];
    else if (!p.empty() && !p[0].empty() && p[0][0] != '_' && api_of(r, typesense) == "elasticsearch")
        uid = p[0];
    if (uid.empty() || !m_frozen.count(uid) || find_index(uid))
        return std::nullopt;
    if (m_restoring.empty() && m_archiving.empty())
        restore(uid);
    response out;
    out.status = 503;
    out.extra = "Retry-After: 5\r\n";
    api_error e = api_fail("index_restoring", "Index `" + uid + "` is being read back from the archive; ask again.");
    e.status = 503;
    out.body = e.json();
    return out;
}

void search_run::restore(const std::string& uid)
{
    const auto fz = m_frozen.find(uid);
    if (fz == m_frozen.end() || !m_bucket)
        return;
    m_restoring = uid;
    const frozen_index z = fz->second;
    struct want
    {
        std::string object, path;
    };
    auto wants = std::make_shared<std::vector<want>>();
    std::vector<std::string> dirs = {m_dir + "/indexes", index_dir(uid)};
    for (uint32_t k = 0; k < z.partitions; ++k)
    {
        const std::string key = uid + "/" + std::to_string(k);
        const auto a = m_archived.find(key);
        if (a == m_archived.end())
            continue;
        const std::string dir = part_dir(uid, k, z.partitions);
        dirs.push_back(dir);
        for (const std::string& f : a->second.files)
            wants->push_back({key + "/" + f, dir + "/" + f});
    }
    auto left = std::make_shared<size_t>(wants->size());
    auto failed = std::make_shared<bool>(false);
    std::weak_ptr<bool> alive = m_alive;
    // Once every file is back: the index opened as a start opens it.
    const auto opened = [this, alive, uid, z, failed] {
        const auto held = alive.lock();
        if (!held || !*held)
            return;
        m_restoring.clear();
        if (*failed)
            return;
        auto a = std::make_unique<api_index>();
        a->uid = uid;
        a->created_ns = z.created_ns;
        a->updated_ns = now_ns();
        a->partitions = z.partitions;
        std::string err;
        if (!open_parts(*a, std::nullopt, false, err) || !a->current())
        {
            LOG_ERROR(("search " + std::string(m_owner.get_name()) + ": index " + uid + " read back from the archive does "
                       "not open: " + err).c_str());
            return;
        }
        take_settings(*a);
        if (!attach_journal(*a, err))
        {
            LOG_ERROR(("search " + std::string(m_owner.get_name()) + ": index " + uid + ": " + err).c_str());
            return;
        }
        m_indexes[uid] = std::move(a);
        m_frozen.erase(uid);
        m_restored[uid] = now_ns();
        ++m_restored_count;
        save_meta();
        save_archived();
    };
    m_lane.submit(0, [dirs] {
        for (const std::string& d : dirs)
            ::mkdir(d.c_str(), 0700);
    }, [this, alive, wants, left, failed, opened] {
        const auto held = alive.lock();
        if (!held || !*held)
            return;
        if (wants->empty())
        {
            *failed = true;
            opened();
            return;
        }
        for (const want& w : *wants)
            m_bucket->get(w.object, most_file, [this, alive, w, left, failed, opened](bool ok, std::string body, std::string why) {
                const auto held2 = alive.lock();
                if (!held2 || !*held2)
                    return;
                if (!ok && !*failed)
                {
                    *failed = true;
                    LOG_WARN(("search " + std::string(m_owner.get_name()) + ": " + w.object +
                              " cannot be read back from the archive: " + why).c_str());
                }
                const std::string path = w.path;
                m_lane.submit(0, [path, body = std::move(body), ok] {
                    if (ok)
                        replace_file(path, body, durability::data);
                }, [left, opened] {
                    if (--*left == 0)
                        opened();
                });
            });
    });
}

void search_run::scrub_tick()
{
    const int64_t period = m_owner.get_scrub_s();
    if (!period || m_scrubbing || m_stopped)
        return;
    const int64_t now = now_ns();
    if (m_scrub_left.empty())
    {
        if (now < m_scrub_next_ns)
            return;
        // A pass: every segment and vectors file of the partitions this shard writes.
        for (const auto& [uid, ix] : m_indexes)
            for (uint32_t k = 0; k < ix->parts.size(); ++k)
            {
                if (!ix->writes[k])
                    continue;
                const std::string dir = part_dir(uid, k, ix->partitions);
                for (const std::string& n : files_in(dir))
                    if (n.starts_with("seg-") && (n.find('.') == std::string::npos || n.ends_with(".v")))
                        m_scrub_left.push_back({dir + "/" + n, uid + "/" + std::to_string(k) + "/" + n});
            }
        m_scrub_next_ns = now + period * 1'000'000'000LL;
        if (m_scrub_left.empty())
            return;
    }
    // One file a tick, spread over the period.
    scrub_file f = std::move(m_scrub_left.front());
    m_scrub_left.pop_front();
    m_scrubbing = true;
    auto good = std::make_shared<int>(1);
    std::weak_ptr<bool> alive = m_alive;
    m_lane.submit(0, [path = f.path, good] {
        std::string bytes;
        if (!read_whole_file(path, bytes))
            *good = -1;   // merged away meanwhile
        else
            *good = segment::check_file(bytes) ? 1 : 0;
    }, [this, alive, f, good] {
        const auto held = alive.lock();
        if (!held || !*held)
            return;
        m_scrubbing = false;
        if (*good < 0)
            return;
        ++m_scrubbed;
        if (*good)
            return;
        ++m_scrub_errors;
        const bool there = m_bucket && m_in_bucket.count(f.archive_key);
        if (m_scrub_said.insert(f.path).second)
            LOG_ERROR(("search " + std::string(m_owner.get_name()) + ": " + f.path + " does not hold its checksum" +
                   (there ? "; put back from the archive" : "; restore the index from a snapshot or dump")).c_str());
        if (!there)
            return;
        m_bucket->get(f.archive_key, most_file, [this, alive, f](bool ok, std::string body, std::string) {
            const auto held2 = alive.lock();
            if (!held2 || !*held2 || !ok || !segment::check_file(body))
                return;
            m_lane.submit(0, [path = f.path, body = std::move(body)] { replace_file(path, body, durability::data_and_dir); },
                          [this, alive] {
                              if (const auto h = alive.lock(); h && *h)
                                  ++m_scrub_repaired;
                          });
        });
    });
}

}   // namespace socketley::search
