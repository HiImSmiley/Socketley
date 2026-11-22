#include "name_index.h"

#include <sys/stat.h>

#include <algorithm>
#include <chrono>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <iterator>
#include <set>

#include "shard_wire.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/settings.h"

namespace socketley::storage
{

namespace
{

// The thread's lanes: one writes the indexes in order, the other answers searches beside it.
constexpr uint32_t write_lane = 0;
constexpr uint32_t query_lane = 1;
// Keys the walk after a start reads a turn, and the names a batch holds before it is written.
constexpr size_t walk_page = 1000;
constexpr size_t batch_docs = 5000;
// A batch's segment is written without a sync: every start brings the index up to the keys again, so what a crash
// takes is written again then, and neither a stop nor a request waits on the disk for it.
constexpr bool sync_writes = false;
// Changes are gathered this long before they are written, so a burst of them is one segment and not one a turn.
constexpr int64_t gather_ms = 1000;

int64_t steady_ms()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

uint64_t name_hash(std::string_view key)
{
    uint64_t h = 1469598103934665603ull;
    for (const unsigned char c : key)
        h = (h ^ c) * 1099511628211ull;
    return h;
}

std::string hex_of(uint64_t h)
{
    char b[17];
    std::snprintf(b, sizeof b, "%016llx", static_cast<unsigned long long>(h));
    return b;
}

uint64_t stamp_of(std::string_view key, uint64_t size, int64_t mtime_ms, std::string_view type)
{
    uint64_t h = name_hash(key);
    for (const uint64_t x : {size, static_cast<uint64_t>(mtime_ms), name_hash(type)})
        h = (h ^ x) * 1099511628211ull;
    return h;
}

// The fields a name is kept with: its key (trigrams), its own name and its folder (words), and its extension,
// type, year and top folder (facets).  Roles are not written with the index, so every open adopts them again.
std::shared_ptr<const search::index_settings> kept_settings()
{
    static const auto s = [] {
        auto x = std::make_shared<search::index_settings>();
        x->roles.words = std::vector<std::string>{"name", "path"};
        x->roles.facets = std::vector<std::string>{"ext", "type", "year", "folder"};
        x->roles.grams = {"key"};
        return x;
    }();
    return s;
}

json::jvalue text(std::string s)
{
    json::jvalue v;
    v.k = json::jvalue::kind::string;
    v.s = std::move(s);
    return v;
}

json::jvalue number(uint64_t n)
{
    json::jvalue v;
    v.k = json::jvalue::kind::number;
    v.s = std::to_string(n);
    return v;
}

json::jvalue doc_of(const std::string& key, const object_meta& m)
{
    json::jvalue d;
    d.k = json::jvalue::kind::object;
    const size_t slash = key.rfind('/');
    const std::string name = slash == std::string::npos ? key : key.substr(slash + 1);
    d.members.emplace_back("id", text(hex_of(name_hash(key))));
    d.members.emplace_back("key", text(key));
    d.members.emplace_back("name", text(name));
    if (slash != std::string::npos)
    {
        d.members.emplace_back("path", text(key.substr(0, slash + 1)));
        d.members.emplace_back("folder", text(key.substr(0, key.find('/'))));
    }
    if (const size_t dot = name.rfind('.'); dot != std::string::npos && dot + 1 < name.size())
    {
        std::string ext = name.substr(dot + 1);
        for (char& c : ext)
            if (c >= 'A' && c <= 'Z')
                c = static_cast<char>(c - 'A' + 'a');
        d.members.emplace_back("ext", text(std::move(ext)));
    }
    d.members.emplace_back("type", text(std::string(m.content_type.str())));
    const time_t secs = static_cast<time_t>(m.mtime_ms / 1000);
    struct tm t{};
    if (gmtime_r(&secs, &t))
        d.members.emplace_back("year", number(static_cast<uint64_t>(t.tm_year) + 1900));
    d.members.emplace_back("size", number(m.size));
    d.members.emplace_back("mtime", number(static_cast<uint64_t>(std::max<int64_t>(m.mtime_ms, 0))));
    return d;
}

// The key a kept document names, with its size, time and type; false for one it cannot read.
bool read_doc(std::string_view doc, std::string& key, uint64_t* size = nullptr, int64_t* mtime = nullptr,
              std::string* type = nullptr)
{
    json::json_policy p;
    p.check_utf8 = false;
    json::jvalue v;
    if (!json::json_reader(doc, p).document(v))
        return false;
    bool have = false;
    for (auto& [name, x] : v.members)
        if (name == "key" && x.k == json::jvalue::kind::string)
        {
            key = std::move(x.s);
            have = true;
        }
        else if (name == "size" && size)
            *size = std::strtoull(x.s.c_str(), nullptr, 10);
        else if (name == "mtime" && mtime)
            *mtime = static_cast<int64_t>(std::strtoull(x.s.c_str(), nullptr, 10));
        else if (name == "type" && type)
            *type = std::move(x.s);
    return have;
}

}   // namespace

bool name_holds(std::string_view name, std::string_view folded)
{
    if (folded.size() > name.size())
        return false;
    const auto low = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
    for (size_t i = 0; i + folded.size() <= name.size(); ++i)
    {
        size_t j = 0;
        while (j < folded.size() && low(name[i + j]) == folded[j])
            ++j;
        if (j == folded.size())
            return true;
    }
    return false;
}

name_index::name_index(object_store& store, file_io& io) : m_store(store), m_io(io)
{
    m_pool.name("skl-names");
    m_on = settings::number<int>("SOCKETLEY_STORAGE_SEARCH_INDEX").value_or(1) != 0 && m_pool.enabled() &&
           m_pool.attach(io);
}

name_index::~name_index()
{
    *m_alive = false;
}

void name_index::quiesce()
{
    // Nothing new is begun, and a read of a whole index or a search under way gives up at its next name.
    m_stopping->store(true, std::memory_order_relaxed);
    m_on = false;
    m_started = false;
}

void name_index::stop(event_loop& loop)
{
    quiesce();
    *m_alive = false;
    m_pool.retire(loop);
    m_buckets.clear();
}

std::string name_index::dir_of(const std::string& bucket) const
{
    return m_store.options().dir + "/.search/" + bucket + "/" + std::to_string(m_store.shard());
}

bool name_index::live(const std::string& name, uint64_t gen) const
{
    const auto it = m_buckets.find(name);
    return it != m_buckets.end() && it->second.gen == gen;
}

void name_index::start()
{
    if (!m_on)
        return;
    m_started = true;
    // Every bucket has its state from here on, so one without is one made since, whose keys are none of this shard's yet.
    for (const bucket_info& bi : m_store.buckets())
    {
        state(bi.name);
        m_work.insert(bi.name);
    }
    // Shard 0 takes away the indexes of buckets gone and of shards a smaller split no longer has, before any opens.
    if (m_store.shard() == 0)
    {
        std::vector<std::string> names;
        for (const bucket_info& b : m_store.buckets())
            names.push_back(b.name);
        m_pool.submit(
            write_lane,
            [root = m_store.options().dir + "/.search", names = std::move(names), shards = m_store.shards()] {
                std::error_code ec;
                for (const auto& e : std::filesystem::directory_iterator(root, ec))
                {
                    const std::string n = e.path().filename().string();
                    if (!std::binary_search(names.begin(), names.end(), n))
                    {
                        std::filesystem::remove_all(e.path(), ec);
                        continue;
                    }
                    for (const auto& s : std::filesystem::directory_iterator(e.path(), ec))
                    {
                        const std::string k = s.path().filename().string();
                        if (k.empty() || k.size() > 9 || k.find_first_not_of("0123456789") != std::string::npos ||
                            std::stoul(k) >= shards)
                            std::filesystem::remove_all(s.path(), ec);
                    }
                }
            },
            [] {});
    }
    schedule();
}

void name_index::changed(const std::string& bucket, const std::string& key)
{
    if (!m_started)
        return;
    bucket_ix& b = state(bucket);
    if (b.broken)
        return;
    if (b.dirty.empty())
        b.first_dirty_ms = steady_ms();
    b.dirty.insert(key);
    m_work.insert(bucket);
    schedule();
}

void name_index::forget(const std::string& bucket)
{
    if (!m_started)
        return;
    m_buckets.erase(bucket);
    m_work.erase(bucket);
    m_pool.submit(write_lane, [dir = dir_of(bucket)] {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }, [] {});
}

name_index::bucket_ix& name_index::state(const std::string& bucket)
{
    bucket_ix& b = m_buckets[bucket];
    if (b.gen == 0)
        b.gen = ++m_gen;
    return b;
}

void name_index::schedule()
{
    if (m_scheduled || !m_on)
        return;
    m_scheduled = true;
    m_pool.post_done([this, alive = m_alive] {
        if (!*alive)
            return;
        m_scheduled = false;
        pump();
    });
}

void name_index::pump()
{
    if (!m_started)
        return;
    bool again = false;
    int64_t wait = -1;
    const int64_t now = steady_ms();
    const std::vector<std::string> work(m_work.begin(), m_work.end());
    for (const std::string& name : work)
    {
        const auto it = m_buckets.find(name);
        if (it == m_buckets.end())
        {
            m_work.erase(name);
            continue;
        }
        bucket_ix& b = it->second;
        // A bucket on its way out is left as it is: should the drop be abandoned, its index goes on from there.
        if (b.busy || b.broken || !m_store.has_bucket(name))
            continue;
        if (!b.ix)
        {
            open(name, b);
            continue;
        }
        if (b.walking)
            walk(name, b);
        // A change waits for those after it, up to a batch or a second, unless the walk writes it anyway.
        const int64_t left = b.first_dirty_ms + gather_ms - now;
        if (!b.walking && !b.dirty.empty() && b.dirty.size() < batch_docs && left > 0)
        {
            wait = wait < 0 ? left : std::min(wait, left);
            continue;
        }
        for (const std::string& key : b.dirty)
        {
            b.unseen.erase(name_hash(key));
            put(b, key, m_store.latest_here(name, key));
        }
        b.dirty.clear();
        if (!b.batch.empty() && (!b.walking || b.batch.size() >= batch_docs))
            commit(name, b);
        else if (b.walked && b.batch.empty())
            b.ready = true;
        if (b.walking && !b.busy)
            again = true;
        else if (!b.busy && !b.walking)
            m_work.erase(name);
    }
    if (again)
        schedule();
    else if (wait >= 0 && !m_timer)
        m_timer = m_io.after(std::chrono::milliseconds(wait), [this, alive = m_alive](int64_t) {
            if (!*alive)
                return;
            m_timer = false;
            schedule();
        });
}

void name_index::open(const std::string& name, bucket_ix& b)
{
    b.busy = true;
    struct result
    {
        std::unique_ptr<search::index> ix;
        std::unordered_map<uint64_t, uint64_t> held;
        std::string why;
    };
    auto r = std::make_shared<result>();
    m_pool.submit(
        write_lane,
        [r, dir = dir_of(name), stopping = m_stopping] {
            search::index::options o;
            o.dir = dir;
            o.sync = sync_writes;
            std::error_code ec;
            // Each folder on the way the runtime's alone, as every other under its --dir is.
            for (size_t at = dir.find("/.search/"); at != std::string::npos; at = dir.find('/', at + 1))
                if (::mkdir(dir.substr(0, at).c_str(), 0700) != 0 && errno != EEXIST) {}
            if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) {}
            struct stat st{};
            if (::stat((dir + "/MANIFEST").c_str(), &st) == 0)
                r->ix = search::index::open(o, r->why);
            // An index that cannot be read is made again from the keys, which are the truth.
            if (!r->ix)
            {
                for (const auto& e : std::filesystem::directory_iterator(dir, ec))
                    std::filesystem::remove_all(e.path(), ec);
                r->ix = search::index::create(o, std::string("id"), r->why);
            }
            if (!r->ix)
                return;
            r->ix->adopt_settings(kept_settings());
            const auto v = r->ix->current();
            for (size_t i = 0; i < v->segs.size(); ++i)
                for (size_t l = 0; l < v->segs[i]->size(); ++l)
                {
                    if (stopping->load(std::memory_order_relaxed))
                        return;
                    if (v->deleted[i]->contains(v->segs[i]->ordinals[l]))
                        continue;
                    std::string key, type;
                    uint64_t size = 0;
                    int64_t mtime = 0;
                    if (read_doc(v->segs[i]->docs[l], key, &size, &mtime, &type))
                        r->held[name_hash(key)] = stamp_of(key, size, mtime, type);
                }
        },
        [this, r, name, gen = b.gen, alive = m_alive] {
            if (!*alive || !live(name, gen))
                return;
            bucket_ix& b = m_buckets[name];
            b.busy = false;
            if (!r->ix)
            {
                // Its searches list the bucket, as with the index off.
                std::fprintf(stdout, "storage: the name index of %s could not be opened: %s\n", name.c_str(),
                             r->why.c_str());
                b.broken = true;
                b.dirty.clear();
                return;
            }
            b.ix = std::move(r->ix);
            b.now = b.ix->current();
            b.unseen = std::move(r->held);
            b.walking = true;
            b.from_start = true;
            schedule();
        });
}

void name_index::walk(const std::string& name, bucket_ix& b)
{
    std::string last;
    const bool more = m_store.walk_here(name, b.walk_after, b.from_start, walk_page,
                                        [&](const std::string& key, const object_meta& m) {
                                            last = key;
                                            const auto u = b.unseen.find(name_hash(key));
                                            const bool same = u != b.unseen.end() &&
                                                              u->second == stamp_of(key, m.size, m.mtime_ms,
                                                                                    m.content_type.str());
                                            if (u != b.unseen.end())
                                                b.unseen.erase(u);
                                            if (!same)
                                                put(b, key, &m);
                                        });
    if (!last.empty())
    {
        b.walk_after = std::move(last);
        b.from_start = false;
    }
    if (more)
        return;
    // What the index held that the bucket no longer does goes.
    for (const auto& [id, stamp] : b.unseen)
    {
        search::write_op op;
        op.k = search::write_op::kind::remove;
        op.key = hex_of(id);
        b.batch.push_back(std::move(op));
    }
    b.unseen.clear();
    b.walking = false;
    b.walked = true;
}

void name_index::put(bucket_ix& b, const std::string& key, const object_meta* m)
{
    search::write_op op;
    if (m)
    {
        op.k = search::write_op::kind::replace;
        op.doc = doc_of(key, *m);
    }
    else
    {
        op.k = search::write_op::kind::remove;
        op.key = hex_of(name_hash(key));
    }
    b.batch.push_back(std::move(op));
}

void name_index::commit(const std::string& name, bucket_ix& b)
{
    struct job
    {
        search::staged_batch staged;
        search::built_batch built;
        std::optional<search::built_batch> merged;
        std::unique_ptr<search::index> ix;
        std::vector<search::write_op> ops;
        bool ready{false};
    };
    auto j = std::make_shared<job>();
    // At most a batch at once, so the thread holds the index for a bounded while; the rest goes in the next.
    if (b.batch.size() > batch_docs)
    {
        j->ops.assign(std::make_move_iterator(b.batch.begin()),
                      std::make_move_iterator(b.batch.begin() + static_cast<ptrdiff_t>(batch_docs)));
        b.batch.erase(b.batch.begin(), b.batch.begin() + static_cast<ptrdiff_t>(batch_docs));
    }
    else
        j->ops = std::move(b.batch);
    b.batch.clear();
    j->ready = b.walked && b.batch.empty();
    j->ix = std::move(b.ix);
    b.busy = true;
    // Staged on the thread too, which has the index to itself meanwhile, so the loop only gathers the changes.
    m_pool.submit(
        write_lane,
        [j] {
            j->staged = j->ix->stage(j->ops, std::string("id"), kept_settings());
            j->built = j->ix->build(j->staged);
        },
        [this, j, name, gen = b.gen, alive = m_alive] {
            if (!*alive || !live(name, gen))
                return;
            bucket_ix& b = m_buckets[name];
            b.ix = std::move(j->ix);
            b.busy = false;
            if (!j->built.ok || !j->staged.error.empty())
            {
                // The names are made again from the keys at the next start; until then the bucket is listed.
                std::fprintf(stdout, "storage: the name index of %s was not written: %s%s\n", name.c_str(),
                             j->built.error.c_str(), j->staged.error.c_str());
                b.ready = false;
                b.broken = true;
                b.dirty.clear();
                return;
            }
            b.ix->publish(j->staged, j->built);
            ++m_batches;
            b.now = b.ix->current();
            b.ready = b.ready || j->ready;
            // A stop's drain runs this too, and gives the thread nothing more to wait out.
            if (m_stopping->load(std::memory_order_relaxed))
                return;
            // Segments merged as they pile up, the index lent to the thread meanwhile.
            j->ix = std::move(b.ix);
            b.busy = true;
            m_pool.submit(
                write_lane, [j] { j->merged = j->ix->plan_merge(); },
                [this, j, name, gen, alive] {
                    if (!*alive || !live(name, gen))
                        return;
                    bucket_ix& b = m_buckets[name];
                    b.ix = std::move(j->ix);
                    b.busy = false;
                    if (j->merged && j->merged->ok)
                    {
                        b.ix->publish_merge(*j->merged);
                        b.now = b.ix->current();
                    }
                    b.ix->collect();
                    schedule();
                });
        });
}

std::string name_index::encode_query(std::string_view folded, uint32_t limit, const std::vector<std::string>& buckets)
{
    bytes::writer w;
    w.bytes(folded);
    w.u32(limit);
    w.u32(static_cast<uint32_t>(buckets.size()));
    for (const std::string& b : buckets)
        w.bytes(b);
    return w.take();
}

void name_index::answer(std::string_view request, std::function<void(std::string)> reply)
{
    bytes::reader r(request);
    std::string q;
    uint32_t limit = 0, n = 0;
    if (!r.bytes(q, 1024) || q.empty() || !r.u32(limit) || !r.u32(n) || n > r.left() / 4)
    {
        reply({});
        return;
    }
    struct one
    {
        std::string bucket;
        bool ready{false};
        std::shared_ptr<const search::view> v;
        std::vector<std::string> hits;
        bool more{false};
    };
    auto w = std::make_shared<std::vector<one>>(n);
    bool any = false;
    for (one& o : *w)
    {
        if (!r.bytes(o.bucket, 1024))
        {
            reply({});
            return;
        }
        // A bucket this shard has no state for was made since the start and holds none of its keys.
        const auto it = m_buckets.find(o.bucket);
        o.ready = m_on && m_store.has_bucket(o.bucket) &&
                  (it == m_buckets.end() || (it->second.ready && it->second.now));
        if (o.ready && it != m_buckets.end())
        {
            o.v = it->second.now;
            any = true;
        }
    }
    const auto finish = [this, w, reply = std::move(reply)] {
        // The hits' latest versions are read here on the loop, and a key gone since the index last heard drops out.
        size_t with_hits = 0;
        for (const one& o : *w)
            with_hits += !o.hits.empty();
        const size_t budget = wire::max_page_bytes / std::max<size_t>(with_hits, 1);
        bytes::writer out;
        out.u32(static_cast<uint32_t>(w->size()));
        for (one& o : *w)
        {
            out.u8(o.ready ? 1 : 0);
            if (!o.ready)
                continue;
            list_page p;
            for (std::string& h : o.hits)
                if (h.ends_with('/'))
                    p.prefixes.push_back(std::move(h));
                else if (const object_meta* m = m_store.latest_here(o.bucket, h))
                    p.objects.push_back({std::move(h), *m});
            p.truncated = o.more;
            const std::string page = wire::encode_page(st::ok, p, budget);
            out.bytes(page);
        }
        reply(out.take());
    };
    if (!any || m_stopping->load(std::memory_order_relaxed))
    {
        finish();
        return;
    }
    m_pool.submit(
        query_lane,
        [w, q, limit, stopping = m_stopping] {
            // The buckets in order share the limit, as the merge counts them, and one past it says only that there is more.
            size_t left = limit;
            for (one& o : *w)
            {
                if (!o.v)
                    continue;
                if (left == 0)
                {
                    o.more = true;
                    continue;
                }
                std::set<std::string> best;
                const search::bitmap cand = q.size() >= 3 ? o.v->with_grams(q) : o.v->live;
                std::string key;
                cand.each([&](search::ordinal ord) {
                    if (stopping->load(std::memory_order_relaxed))
                        return false;
                    if (!read_doc(o.v->doc(ord), key))
                        return true;
                    const auto keep = [&](std::string s) {
                        if (best.size() == left && s >= *best.rbegin())
                        {
                            o.more = o.more || !best.count(s);
                            return;
                        }
                        best.insert(std::move(s));
                        if (best.size() > left)
                        {
                            best.erase(std::prev(best.end()));
                            o.more = true;
                        }
                    };
                    size_t from = 0;
                    for (size_t slash = key.find('/'); slash != std::string::npos; slash = key.find('/', from))
                    {
                        if (name_holds(std::string_view(key).substr(from, slash - from), q))
                            keep(key.substr(0, slash + 1));
                        from = slash + 1;
                    }
                    if (from < key.size() && name_holds(std::string_view(key).substr(from), q))
                        keep(key);
                    return true;
                });
                o.hits.assign(best.begin(), best.end());
                left -= o.hits.size();
            }
        },
        [finish = std::move(finish), alive = m_alive] {
            if (*alive)
                finish();
        });
}

bool name_index::decode_answer(std::string_view reply, size_t n, std::vector<name_hits>& out)
{
    bytes::reader r(reply);
    uint32_t count = 0;
    if (!r.u32(count) || count != n)
        return false;
    out.assign(n, {});
    for (name_hits& h : out)
    {
        bool ready = false;
        if (!r.flag(ready))
            return false;
        if (!ready)
            continue;
        std::string_view page;
        st s = st::ok;
        if (!r.view(page, wire::max_page_bytes * 2) || !wire::decode_page(page, s, h.page) || s != st::ok)
            return false;
        h.ready = true;
    }
    return r.left() == 0;
}

uint64_t name_index::indexed() const
{
    uint64_t n = 0;
    for (const auto& [name, b] : m_buckets)
        if (b.now)
            n += b.now->size();
    return n;
}

uint64_t name_index::unready() const
{
    uint64_t n = 0;
    for (const bucket_info& bi : m_store.buckets())
    {
        const auto it = m_buckets.find(bi.name);
        n += !m_on || (it != m_buckets.end() && !it->second.ready);
    }
    return n;
}

}   // namespace socketley::storage
