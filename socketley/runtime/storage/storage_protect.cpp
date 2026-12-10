// What protects a storage runtime's files (share_P76 6.9): the audit and where its lines go, clamd's scan of what was
// written (--clamav), and a share's `worm`.
#include "storage_run.h"

#include <sys/stat.h>

#include <algorithm>
#include <cerrno>
#include <map>
#include <ctime>

#include "lifecycle.h"
#include "sse.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/util/logging.h"

namespace socketley::storage
{

namespace
{

// The tag a scan leaves on a version: what clamd found, or that it could not say.
constexpr std::string_view av_tag = "socketley-av";
constexpr std::string_view av_unscanned = "unscanned";
// Scans under way at once on a shard, the files that wait beyond them, and how long clamd may take for one file.
constexpr uint32_t av_parallel = 2;
constexpr size_t   av_queue_max = 10000;
constexpr uint32_t av_timeout_ms = 300000;
constexpr size_t   av_clean_kept = 8192;

}   // namespace

// ─── The audit ──────────────────────────────────────────────────────────────

void storage_run::audit(const fs::who& told, fs::audit_record r)
{
    // One name for a person whatever the protocol: the user's id. SMB and NFS name a session by the access key it
    // signed in with, which is kept as the line's principal.
    // Copied only where the line names another user than the session does, into strings kept from line to line.
    fs::who& mapped = m_audit_who;
    const fs::who* wp = &told;
    if (m_auth && !told.guest && told.account.empty() && !told.user.empty())
        if (const auto u = m_auth->key_user(told.user))
        {
            mapped = told;
            if (mapped.principal.empty())
                mapped.principal = mapped.user;
            mapped.user = u->id;
            wp = &mapped;
        }
    const fs::who& w = *wp;
    r.ms = static_cast<int64_t>(m_store.now_ms());
    ++m_c.audit_lines;
    m_audit_queue += fs::audit_line(w, r);
    audit_soon();
    // Through the notifier's outbox, delivered at least once, to every target the share file names that is one.
    if (const share_set* f = current_shares(); f && !f->audit_targets.empty())
    {
        const std::string json = fs::audit_json(w, r);
        for (const std::string& t : f->audit_targets)
            if (m_notify.has_target(t))
                m_notify.add(t, json);
    }
    drive_access_log(w, r);
}

std::string storage_run::audit_ring_path() const
{
    return m_store.options().dir + "/.fs/audit." + std::to_string(m_store.shard());
}

void storage_run::audit_soon()
{
    if (m_audit_writing || m_audit_armed)
        return;
    m_audit_armed = true;
    std::weak_ptr<bool> alive = m_store.alive_token();
    if (!m_io.after(std::chrono::milliseconds(audit_gather_ms), [this, alive](int64_t)
        {
            if (alive.expired() || !*alive.lock())
                return;
            m_audit_armed = false;
            audit_flush();
        }))
    {
        m_audit_armed = false;
        audit_flush();
    }
}

void storage_run::audit_flush()
{
    if (m_audit_queue.empty() || m_audit_writing)
        return;
    auto lines = std::make_shared<std::string>(std::exchange(m_audit_queue, {}));
    const std::string dir = m_store.options().dir + "/.fs";
    const auto write = [lines, dir, path = audit_ring_path()]()
    {
        if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST)
            return;
        if (!fs::audit_append(path, *lines)) {}
    };
    if (hash_pool* p = blocking_pool())
    {
        m_audit_writing = true;
        p->submit(0, write, [this]()
        {
            m_audit_writing = false;
            if (!m_audit_queue.empty())
                audit_soon();
        });
    }
    else
        write();
}

// ─── clamd ──────────────────────────────────────────────────────────────────

std::string storage_run::av_found(const object_meta& m)
{
    const std::string_view tags = tags_of(m);
    for (size_t at = 0; at < tags.size();)
    {
        const size_t k_end = tags.find('\0', at);
        if (k_end == std::string_view::npos)
            break;
        const size_t v_end = tags.find('\0', k_end + 1);
        if (v_end == std::string_view::npos)
            break;
        if (tags.substr(at, k_end - at) == av_tag)
        {
            const std::string_view v = tags.substr(k_end + 1, v_end - k_end - 1);
            return v == av_unscanned ? std::string() : std::string(v);
        }
        at = v_end + 1;
    }
    return {};
}

std::string storage_run::av_tags(const object_meta& m, std::string_view value)
{
    std::string out;
    const std::string_view tags = tags_of(m);
    for (size_t at = 0; at < tags.size();)
    {
        const size_t k_end = tags.find('\0', at);
        const size_t v_end = k_end == std::string_view::npos ? k_end : tags.find('\0', k_end + 1);
        if (v_end == std::string_view::npos)
            break;
        if (tags.substr(at, k_end - at) != av_tag)
            out.append(tags.substr(at, v_end + 1 - at));
        at = v_end + 1;
    }
    if (!value.empty())
    {
        out += av_tag;
        out += '\0';
        out += value;
        out += '\0';
    }
    return out;
}

bool storage_run::av_admits(const conn& c)
{
    return (c.user && c.user->admin) || (c.share_grants & fs::grant_admin);
}

void storage_run::av_put(std::string_view bucket, std::string_view key, const object_meta& m)
{
    if (m_clamav.empty() || m_stopped || is_delete_marker(m) || key.empty() || key.back() == '/' || m.size == 0)
        return;
    // The same bytes again (a rename, a copy, a file saved unchanged): clamd said of them already.
    if (!av_found(m).empty() || (m_av_clean.contains(m.etag()) && tags_of(m).find(av_tag) == std::string_view::npos))
        return;
    // A share it lies in that says `av = off` keeps it from clamd, the share deepest in the bucket deciding.
    if (const share_set* f = current_shares())
    {
        const share_rule* deepest = nullptr;
        for (const share_rule& r : f->shares)
            if (r.bucket == bucket && key.starts_with(r.prefix) &&
                (!deepest || r.prefix.size() > deepest->prefix.size()))
                deepest = &r;
        if (deepest && !deepest->av)
            return;
    }
    if (m_av_queue.size() >= av_queue_max)
    {
        // Past the queue a file goes unscanned, which its tag says, and the log once until the queue is short again.
        ++m_c.av_unscanned;
        if (!m_av_full_said)
            LOG_WARN("storage: more files wait for clamd than it scans; the ones past the queue are tagged "
                     "socketley-av=unscanned");
        m_av_full_said = true;
        m_store.set_tags(bucket, key, has_version(m) ? version_of(m).id : std::string(),
                         av_tags(m, av_unscanned), [](st, std::string) {});
        return;
    }
    m_av_queue.push_back({std::string(bucket), std::string(key), has_version(m) ? version_of(m).id : std::string(),
                          m.etag()});
    av_next();
}

void storage_run::av_next()
{
    while (m_av_running < av_parallel && !m_av_queue.empty() && !m_stopped)
    {
        av_job j = std::move(m_av_queue.front());
        m_av_queue.pop_front();
        if (m_av_queue.size() < av_queue_max / 2)
            m_av_full_said = false;
        ++m_av_running;
        av_scan(std::move(j));
    }
}

void storage_run::av_scan(av_job j)
{
    if (!m_av_resolver)
        m_av_resolver = std::make_unique<socketley::async_resolver>();
    std::weak_ptr<bool> alive = m_store.alive_token();
    auto opened = [this, alive, j](open_result o)
    {
        if (alive.expired() || !*alive.lock())
            return;
        // A version gone, or the key written again since (its own scan is queued), is not scanned for this one.
        if (o.status != st::ok || is_delete_marker(o.meta) || o.meta.etag() != j.etag || m_clamav.empty())
        {
            if (o.fd >= 0)
                m_loop.close_fd(o.fd);
            --m_av_running;
            av_next();
            return;
        }
        // A body only its client's key opens cannot be read here: it is said to be unscanned.
        if (sse_mode_of(o.meta) == sse_mode::c)
        {
            if (o.fd >= 0)
                m_loop.close_fd(o.fd);
            virus_verdict v;
            v.why = "its client's key seals it";
            av_verdict(j, v);
            return;
        }
        struct reading
        {
            int fd{-1};
            uint64_t data_off{0};
            object_meta meta;
            uint64_t off{0};
        };
        auto rd = std::make_shared<reading>();
        rd->fd = o.fd;
        rd->data_off = o.data_off;
        rd->meta = std::move(o.meta);
        auto source = [this, alive, rd](char* dst, uint32_t len, std::function<void(int64_t)> got)
        {
            if (alive.expired() || !*alive.lock())
                return;
            read_object_bytes(rd->fd, rd->data_off, rd->meta, rd->off, len, dst, [rd, got](fs::fs_err e, uint32_t n)
            {
                if (e != fs::fs_err::ok)
                {
                    got(-EIO);
                    return;
                }
                rd->off += n;
                got(n);
            });
        };
        auto done = [this, alive, j, rd](virus_verdict v)
        {
            if (alive.expired() || !*alive.lock())
                return;
            if (rd->fd >= 0)
                m_loop.close_fd(rd->fd);
            rd->fd = -1;
            av_verdict(j, v);
        };
        if (!clamd_scan_async(m_io, *m_av_resolver, m_clamav, std::move(source), av_timeout_ms, done))
        {
            virus_verdict v;
            v.why = "its address is none";
            done(std::move(v));
        }
    };
    if (j.version_id.empty())
        m_store.open_object(j.bucket, j.key, 0, std::move(opened));
    else
        m_store.open_version(j.bucket, j.key, j.version_id, 0, std::move(opened));
}

void storage_run::av_verdict(const av_job& j, const virus_verdict& v)
{
    --m_av_running;
    av_next();
    const std::string value = !v.found.empty() ? v.found : !v.scanned ? std::string(av_unscanned) : std::string();
    ++(!v.found.empty() ? m_c.av_found : !v.scanned ? m_c.av_unscanned : m_c.av_clean);
    if (value.empty() && m_av_clean.insert(j.etag).second)
    {
        m_av_clean_order.push_back(j.etag);
        if (m_av_clean_order.size() > av_clean_kept)
        {
            m_av_clean.erase(m_av_clean_order.front());
            m_av_clean_order.pop_front();
        }
    }
    if (!v.found.empty())
        LOG_WARN(("storage: clamd found " + v.found + " in " + j.bucket + "/" + j.key + "; it is held from reading")
                     .c_str());
    else if (!v.scanned)
        LOG_WARN(("storage: clamd at " + m_clamav + " did not scan " + j.bucket + "/" + j.key + ": " + v.why).c_str());
    // The tag goes on the version scanned, once it is still the one the key or its version id names.
    std::weak_ptr<bool> alive = m_store.alive_token();
    const auto tag = [this, alive, j, value, v](st s, const object_meta& m)
    {
        if (alive.expired() || !*alive.lock() || s != st::ok || m.etag() != j.etag)
            return;
        // A clean file whose version carried a verdict from before (a commit in place keeps the header's tags) loses it.
        if (value.empty() && tags_of(m).find(av_tag) == std::string_view::npos)
            return;
        m_store.set_tags(j.bucket, j.key, j.version_id, av_tags(m, value), [](st, std::string) {});
        if (value.empty())
            return;
        fs::who w;
        w.protocol = "clamav";
        w.address = m_clamav;
        fs::audit_record ar;
        ar.action = v.found.empty() ? "unscanned" : "virus";
        ar.bucket = j.bucket;
        ar.key = j.key;
        ar.result = v.found.empty() ? "io" : "virus";
        ar.detail = v.found.empty() ? v.why : v.found;
        audit(w, std::move(ar));
    };
    if (j.version_id.empty())
        m_store.stat_object(j.bucket, j.key, tag);
    else
        m_store.stat_version(j.bucket, j.key, j.version_id, tag);
}

// ─── quota ──────────────────────────────────────────────────────────────────

void storage_run::share_usage(const fs::share& s, std::function<void(uint64_t)> cb)
{
    const std::string id = s.bucket + '\0' + s.prefix;
    share_used& u = m_share_used[id];
    const int64_t now = static_cast<int64_t>(m_store.now_ms());
    if (u.at_ms && now - u.at_ms < 30000)
    {
        cb(u.bytes);
        return;
    }
    u.waiting.push_back(std::move(cb));
    if (u.counting)
        return;
    u.counting = true;
    // Every shard's keys under the folder, a page at a time; at most two million, which the sum then stops at.
    struct walk
    {
        std::string bucket, prefix, id;
        uint64_t sum{0}, seen{0};
        std::function<void(std::string)> next;
    };
    auto w = std::make_shared<walk>();
    w->bucket = s.bucket;
    w->prefix = s.prefix;
    w->id = id;
    std::weak_ptr<bool> alive = m_store.alive_token();
    // The walk is held by the listing under way, and the step holds it weakly, so nothing is left behind it.
    w->next = [this, alive, weak = std::weak_ptr<walk>(w)](std::string resume)
    {
        const auto w = weak.lock();
        if (!w)
            return;
        list_query q;
        q.prefix = w->prefix;
        q.max_keys = 1000;
        if (!resume.empty())
        {
            q.resume_at = resume;
            q.has_resume = true;
        }
        m_node.list(w->bucket, q, [this, alive, w](st r, list_page p)
        {
            if (alive.expired() || !*alive.lock())
                return;
            for (const list_entry& e : p.objects)
                w->sum += e.meta.size;
            w->seen += p.objects.size();
            if (r == st::ok && p.truncated && w->seen < 2000000)
            {
                w->next(p.resume_at);
                return;
            }
            share_used& u2 = m_share_used[w->id];
            u2.bytes = w->sum;
            u2.at_ms = static_cast<int64_t>(m_store.now_ms());
            u2.counting = false;
            auto waiting = std::move(u2.waiting);
            u2.waiting.clear();
            for (auto& f : waiting)
                f(w->sum);
        });
    };
    w->next({});
}

void storage_run::share_used_add(const fs::share& s, int64_t delta)
{
    const auto it = m_share_used.find(s.bucket + '\0' + s.prefix);
    if (it == m_share_used.end() || !it->second.at_ms)
        return;
    uint64_t& b = it->second.bytes;
    b = delta < 0 ? b - std::min<uint64_t>(b, static_cast<uint64_t>(-delta)) : b + static_cast<uint64_t>(delta);
}

// ─── recycle ────────────────────────────────────────────────────────────────

void storage_run::recycle_apply(const share_set& shares)
{
    static constexpr std::string_view rule_prefix = "socketley-recycle-";
    // Every bucket a share names, and each that holds a rule of ours from before, is looked at.
    std::map<std::string, std::vector<const share_rule*>> by_bucket;
    for (const share_rule& r : shares.shares)
        by_bucket[r.bucket];
    for (const share_rule& r : shares.shares)
        if (r.recycle_days)
            by_bucket[r.bucket].push_back(&r);
    for (const bucket_info& b : m_store.buckets())
        if (const auto lc = m_store.lifecycle(b.name))
            for (const lifecycle_rule& x : lc->rules)
                if (x.id.starts_with(rule_prefix))
                    by_bucket[b.name];
    for (const auto& [bucket, wanted] : by_bucket)
    {
        if (!m_store.has_bucket(bucket))
            continue;
        if (!wanted.empty() && m_store.bucket_versioning(bucket) == versioning::off)
        {
            // Said once a bucket, and again for a file read anew, though it is looked at every few seconds.
            if (m_recycle_unkept.insert(bucket).second)
                LOG_WARN(("storage: --shares: recycle on a share of " + bucket +
                          ", a bucket that keeps no versions, keeps nothing; turn its versioning on").c_str());
            continue;
        }
        m_recycle_unkept.erase(bucket);
        lifecycle_config next;
        bool ours_before = false;
        if (const auto lc = m_store.lifecycle(bucket))
            for (const lifecycle_rule& x : lc->rules)
            {
                if (x.id.starts_with(rule_prefix))
                    ours_before = true;
                else
                    next.rules.push_back(x);
            }
        for (const share_rule* r : wanted)
        {
            lifecycle_rule x;
            x.id = std::string(rule_prefix) + r->name;
            x.enabled = true;
            x.prefix = r->prefix;
            x.filter_prefix = true;
            x.noncurrent_days = r->recycle_days;
            // The delete marker a removal left goes too, once nothing is behind it.
            x.delete_marker = 1;
            next.rules.push_back(std::move(x));
        }
        const std::string xml = next.rules.empty() ? std::string() : lifecycle_xml(next);
        const auto now = m_store.lifecycle(bucket);
        if ((!now && xml.empty()) || (now && lifecycle_xml(*now) == xml) || (!ours_before && wanted.empty()))
            continue;
        m_node.set_doc(bucket_doc::lifecycle, bucket, xml, [bucket](st s)
        {
            if (s != st::ok)
                LOG_WARN(("storage: --shares: the recycle rules of " + bucket + " could not be set").c_str());
        });
    }
}

void storage_run::recycle_tick()
{
    // A bucket made, or its versioning turned on, after the file was read gets its rules within seconds.
    if (m_store.shard() != 0 || !m_shares.configured())
        return;
    const uint64_t now = m_store.now_ms();
    if (now - m_recycle_looked < 5000)
        return;
    // A file read anew by this look was applied as it was read.
    const uint64_t before = m_recycle_looked;
    const share_set* shares = current_shares();
    if (!shares || m_recycle_looked != before)
        return;
    m_recycle_looked = now;
    recycle_apply(*shares);
}

// ─── worm ───────────────────────────────────────────────────────────────────

void storage_run::worm_hold(const fs::share& s, std::string key, const object_meta& m)
{
    if (s.worm_ms <= 0 || is_delete_marker(m))
        return;
    retention r;
    r.mode = lock_mode::compliance;
    r.until_ms = static_cast<int64_t>(m_store.now_ms()) + s.worm_ms;
    // Never shortened: a retention the version has that lasts longer stays.
    if (const retention cur = retention_of(m); cur.mode == lock_mode::compliance && cur.until_ms >= r.until_ms)
        return;
    header_change c;
    c.what = header_change::kind::retention;
    c.value = retention_value(r);
    const std::string bucket = s.bucket;
    m_store.change_header(bucket, key, has_version(m) ? version_of(m).id : std::string(), std::move(c),
                          [bucket, key](st st_, std::string)
                          {
                              if (st_ != st::ok)
                                  LOG_WARN(("storage: worm could not hold " + bucket + "/" + key).c_str());
                          });
}

bool storage_run::worm_refuses(const fs::who& w, const fs::share& s, std::string_view key, const object_meta& m,
                               std::string_view action)
{
    if (s.worm_ms <= 0 || is_delete_marker(m) || !lock_holds(m, static_cast<int64_t>(m_store.now_ms()), false))
        return false;
    ++m_c.worm_refused;
    fs::audit_record ar;
    ar.action = "worm_refused";
    ar.share = s.name;
    ar.bucket = s.bucket;
    ar.key = std::string(key);
    ar.result = "access";
    ar.detail = std::string(action);
    audit(w, std::move(ar));
    return true;
}

// ─── `socketley <storage> audit` ────────────────────────────────────────────

std::string storage_run::audit_join(const std::vector<std::string>& words, const std::vector<std::string>& parts)
{
    size_t count = 50;
    std::string user, action;
    bool as_json = false, tsv = false;
    for (size_t i = 1; i < words.size(); ++i)
    {
        const std::string& w = words[i];
        if (w == "--json")
            as_json = true;
        else if (w == "--tsv")
            tsv = true;
        else if ((w == "--user" || w == "--action") && i + 1 < words.size())
            (w == "--user" ? user : action) = words[++i];
        else if (!w.empty() && w.find_first_not_of("0123456789") == std::string::npos && w.size() <= 6)
            count = std::clamp<size_t>(std::stoul(w), 1, 100000);
        else
            return "error: audit [count] [--user <name>] [--action <action>] [--json|--tsv]\n";
    }
    struct row
    {
        int64_t ms{0};
        std::string line;
        json::jvalue v;
    };
    std::vector<row> rows;
    for (const std::string& p : parts)
        for (size_t at = 0; at < p.size();)
        {
            const size_t nl = std::min(p.find('\n', at), p.size());
            row r;
            r.line = p.substr(at, nl - at);
            at = nl + 1;
            json::json_reader rd(r.line);
            if (!rd.document(r.v) || r.v.k != json::jvalue::kind::object)
                continue;
            // By the user's id, or by the access key or principal a session of it signed in with.
            if ((!user.empty() && json::string_of(r.v, "user") != user && json::string_of(r.v, "principal") != user) ||
                (!action.empty() && json::string_of(r.v, "action") != action))
                continue;
            r.ms = json::int_of(r.v, "ms");
            rows.push_back(std::move(r));
        }
    std::stable_sort(rows.begin(), rows.end(), [](const row& a, const row& b) { return a.ms < b.ms; });
    if (rows.size() > count)
        rows.erase(rows.begin(), rows.end() - static_cast<std::ptrdiff_t>(count));
    std::string out;
    if (as_json)
    {
        for (const row& r : rows)
            out += r.line + '\n';
        return out;
    }
    if (rows.empty())
        return tsv ? std::string() : std::string("no audit lines\n");
    std::vector<std::vector<std::string>> table;
    if (!tsv)
        table.push_back({"TIME (UTC)", "ACTION", "RESULT", "USER", "PROTOCOL", "ADDRESS", "SHARE", "PATH", "DETAIL"});
    for (const row& r : rows)
    {
        char when[32] = "-";
        const time_t t = static_cast<time_t>(r.ms / 1000);
        tm g{};
        gmtime_r(&t, &g);
        std::strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S", &g);
        const auto f = [&r](std::string_view name)
        {
            const std::string_view v = json::string_of(r.v, name);
            return v.empty() ? std::string("-") : std::string(v);
        };
        std::string path = f("key");
        if (const std::string to = f("to"); to != "-")
            path += " -> " + to;
        std::string who = json::member(r.v, "guest") ? std::string("(guest)") : f("user");
        if (const std::string d = f("device"); d != "-")
            who += " (" + d + ")";
        table.push_back({when, f("action"), f("result"), who, f("protocol"), f("address"), f("share"), path, f("detail")});
    }
    // `--tsv`: the rows tab-separated without a head, for the dashboard.
    if (tsv)
    {
        for (const auto& r : table)
        {
            for (size_t c = 0; c < r.size(); ++c)
            {
                if (c)
                    out += '\t';
                for (const char ch : r[c])
                    out += ch == '\t' || ch == '\n' ? ' ' : ch;
            }
            out += '\n';
        }
        return out;
    }
    std::vector<size_t> width;
    for (const auto& r : table)
        for (size_t c = 0; c < r.size(); ++c)
        {
            if (width.size() <= c)
                width.push_back(0);
            width[c] = std::max(width[c], r[c].size());
        }
    for (const auto& r : table)
    {
        for (size_t c = 0; c < r.size(); ++c)
        {
            out += r[c];
            if (c + 1 < r.size())
                out.append(width[c] - r[c].size() + 2, ' ');
        }
        out += '\n';
    }
    return out;
}

}   // namespace socketley::storage

// ─── mesh identity (share_P76 5.4) ──────────────────────────────────────────

namespace socketley::storage
{

const socketley::net::mesh_whois* storage_run::mesh_whois_of(const std::string& node)
{
    auto& slot = m_mesh_whois[node];
    if (!slot)
        slot = std::make_unique<mesh_seen>(node);
    if (const uint64_t now = m_store.now_ms(); slot->looked == 0 || now - slot->looked >= 1000)
    {
        slot->looked = now;
        std::string why;
        if (!slot->file.refresh(why))
        {
            // Said once until it is read again; a table read before stays.
            if (!slot->said)
                LOG_WARN(("storage: the whois file of the mesh runtime " + node + ": " + why +
                          (slot->present ? "; the one read before stays" : ""))
                             .c_str());
            slot->said = true;
        }
        else
        {
            slot->said = false;
            slot->present = true;
        }
    }
    return slot->present ? &slot->file : nullptr;
}

std::string storage_run::mesh_refusal(const share_set& shares)
{
    for (const share_rule& r : shares.shares)
        for (const share_rule::mesh_from& m : r.from_mesh)
            if (!mesh_whois_of(m.node))
                return "the share " + r.name + " has from = mesh:" + m.node + ", and " +
                       socketley::net::whois_path(m.node) +
                       " is not there: a mesh runtime of that name (--mode node) runs on this daemon and writes it";
    return {};
}

}   // namespace socketley::storage
