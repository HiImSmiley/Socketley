#include "mail_spool_shared.h"

#include <fcntl.h>
#include <unistd.h>

#include "mail_instance.h"
#include "mail_mailbox.h"
#include "mail_run.h"
#include "../../shared/storage/storage_rpc.h"
#include "../../shared/util/logging.h"

namespace socketley::mail
{

namespace rpc = socketley::storage_rpc;

namespace
{
// A store that does not answer is asked again after this long.
constexpr int64_t retry_ms = 5000;
// The largest message adopted, what one object is read into memory to: larger ones stay where they are.
constexpr uint64_t adopt_most = 256ull << 20;
}   // namespace

struct shared_spool::putting
{
    entry_ptr e;
    std::string pending, stream;
    uint64_t read_off{0}, total{0};
    std::function<void(bool)> done;
};

shared_spool::~shared_spool()
{
    *m_alive = false;
    if (m_ids_fd >= 0)
        ::close(m_ids_fd);
}

bool shared_spool::configure(const std::string& state_dir, std::string& why)
{
    if (!m_run.owner().get_spool_shared())
        return true;
    const mailboxes* boxes = m_run.boxes();
    if (!boxes || !boxes->enabled())
    {
        why = "--spool-shared keeps the spool in the storage runtime --storage names, and none is named";
        return false;
    }
    m_storage = boxes->storage();
    m_bucket  = boxes->bucket() + "-spool";
    m_prefix  = std::string(m_run.owner().get_name()) + "/" + std::to_string(m_run.shard()) + "/";
    m_ids_path = state_dir + "/spool-shared";
    // The ids known, read back and written again without those that went.
    if (const int fd = ::open(m_ids_path.c_str(), O_RDONLY | O_CLOEXEC); fd >= 0)
    {
        std::string text;
        char buf[65536];
        for (ssize_t n; (n = ::read(fd, buf, sizeof buf)) > 0;)
            text.append(buf, static_cast<size_t>(n));
        ::close(fd);
        for (size_t at = 0; at < text.size();)
        {
            const size_t nl = text.find('\n', at);
            if (nl == std::string::npos)
                break;
            const std::string_view line(text.data() + at, nl - at);
            at = nl + 1;
            if (line.size() < 2 || !spool_id_valid(line.substr(1)))
                continue;
            if (line[0] == '+')
                m_known.emplace(line.substr(1));
            else if (line[0] == '-')
                m_known.erase(std::string(line.substr(1)));
        }
    }
    std::string kept;
    for (const std::string& id : m_known)
        kept += "+" + id + "\n";
    const std::string tmp = m_ids_path + ".new";
    const int out = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out < 0 || ::write(out, kept.data(), kept.size()) != static_cast<ssize_t>(kept.size()) || ::fsync(out) != 0
        || ::rename(tmp.c_str(), m_ids_path.c_str()) != 0)
    {
        if (out >= 0)
            ::close(out);
        why = m_ids_path + " could not be written";
        return false;
    }
    ::close(out);
    m_ids_fd = ::open(m_ids_path.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC);
    if (m_ids_fd < 0)
    {
        why = m_ids_path + " could not be opened";
        return false;
    }
    m_enabled = true;
    return true;
}

std::string shared_spool::key_of(const std::string& id) const
{
    return m_prefix + id;
}

void shared_spool::note(char sign, const std::string& id)
{
    if (sign == '+')
        m_known.insert(id);
    else
        m_known.erase(id);
    const std::string line = std::string(1, sign) + id + "\n";
    if (m_ids_fd >= 0 && ::write(m_ids_fd, line.data(), line.size()) < 0) {}
}

// ── A copy made ─────────────────────────────────────────────────────────────

void shared_spool::written(const entry_ptr& e, std::function<void(bool)> done)
{
    // One adopted is the store's own object: there is nothing to copy back.
    if (!m_enabled || m_adopting.erase(e->id))
    {
        done(true);
        return;
    }
    auto p = std::make_shared<putting>();
    p->e = e;
    p->pending = spool_envelope(*e);
    p->total = p->pending.size() + e->body_len;
    p->done = [this, id = e->id, done = std::move(done)](bool ok) {
        if (ok)
        {
            ++m_copies;
            m_fresh.insert(id);
            note('+', id);
        }
        else
        {
            // The store may hold it all the same, where only its answer was lost: an object left would be adopted.
            ++m_copy_failures;
            del(id);
        }
        done(ok);
    };
    const auto begin = [this, p, alive = m_alive] {
        if (p->total <= rpc::max_value)
        {
            put_next(p);
            return;
        }
        rpc::request rq;
        rq.kind = rpc::op::put_begin;
        rq.bucket = m_bucket;
        rq.key = key_of(p->e->id);
        rq.content_type = "application/octet-stream";
        rq.size = p->total;
        m_run.ask(m_storage, rpc::encode(rq), [this, p, alive](request_status st, std::string_view bytes) {
            if (!*alive)
                return;
            rpc::reply r;
            if (st != request_status::ok || !rpc::decode(bytes, rpc::op::put_begin, r) || !r.ok || r.next.empty())
            {
                p->done(false);
                return;
            }
            p->stream = r.next;
            put_next(p);
        });
    };
    if (m_bucket_made)
    {
        begin();
        return;
    }
    rpc::request rq;
    rq.kind = rpc::op::make_bucket;
    rq.bucket = m_bucket;
    m_run.ask(m_storage, rpc::encode(rq), [this, p, begin, alive = m_alive](request_status st, std::string_view bytes) {
        if (!*alive)
            return;
        rpc::reply r;
        if (st != request_status::ok || !rpc::decode(bytes, rpc::op::make_bucket, r) || !r.ok)
        {
            p->done(false);
            return;
        }
        m_bucket_made = true;
        begin();
    });
}

void shared_spool::put_next(const std::shared_ptr<putting>& p)
{
    // A piece of a mebibyte at a time, read from the spool as the store takes the last.
    if (p->pending.size() >= rpc::max_value || p->read_off >= p->e->body_len)
    {
        put_piece(p);
        return;
    }
    const uint32_t want = static_cast<uint32_t>(
        std::min<uint64_t>(rpc::max_value - p->pending.size(), p->e->body_len - p->read_off));
    m_run.queue().read(p->e, p->read_off, want, [this, p, alive = m_alive](bool ok, std::string_view b) {
        if (!*alive)
            return;
        if (!ok || b.empty())
        {
            p->done(false);
            return;
        }
        p->pending.append(b);
        p->read_off += b.size();
        put_next(p);
    });
}

void shared_spool::put_piece(const std::shared_ptr<putting>& p)
{
    rpc::request rq;
    const bool whole = p->stream.empty();
    rq.kind = whole ? rpc::op::put : rpc::op::put_more;
    if (whole)
    {
        rq.bucket = m_bucket;
        rq.key = key_of(p->e->id);
        rq.content_type = "application/octet-stream";
        rq.data = std::move(p->pending);
        p->pending.clear();
    }
    else
    {
        rq.stream = p->stream;
        const size_t n = std::min<size_t>(p->pending.size(), rpc::max_value);
        rq.data.assign(p->pending, 0, n);
        p->pending.erase(0, n);
        rq.last = p->pending.empty() && p->read_off >= p->e->body_len;
    }
    const bool last = whole || rq.last;
    m_run.ask(m_storage, rpc::encode(rq), [this, p, last, kind = rq.kind, alive = m_alive](request_status st, std::string_view bytes) {
        if (!*alive)
            return;
        rpc::reply r;
        if (st != request_status::ok || !rpc::decode(bytes, kind, r) || !r.ok)
        {
            // A stream begun and given up is ended at the store now, not when it next sweeps for stale ones.
            if (!p->stream.empty())
            {
                rpc::request ab;
                ab.kind = rpc::op::abort;
                ab.stream = p->stream;
                m_run.ask(m_storage, rpc::encode(ab), [](request_status, std::string_view) {});
            }
            p->done(false);
            return;
        }
        if (last)
            p->done(true);
        else
            put_next(p);
    });
}

// ── A copy gone ─────────────────────────────────────────────────────────────

void shared_spool::removed(const std::string& id)
{
    if (!m_enabled || !m_known.count(id))
        return;
    m_fresh.erase(id);
    note('-', id);
    del(id);
}

void shared_spool::del(const std::string& id)
{
    m_deletes.insert(id);
    rpc::request rq;
    rq.kind = rpc::op::del;
    rq.bucket = m_bucket;
    rq.key = key_of(id);
    m_run.ask(m_storage, rpc::encode(rq), [this, id, alive = m_alive](request_status st, std::string_view bytes) {
        if (!*alive)
            return;
        rpc::reply r;
        // A store that did not answer is asked again at the tick: an object left would be adopted as mail to deliver.
        if (st == request_status::ok && rpc::decode(bytes, rpc::op::del, r))
            m_deletes.erase(id);
    });
}

// ── What another node took ──────────────────────────────────────────────────

void shared_spool::tick(int64_t now_ms)
{
    if (!m_enabled || now_ms < m_next_try_ms)
        return;
    m_next_try_ms = now_ms + retry_ms;
    for (const std::string& id : std::set<std::string>(m_deletes))
        del(id);
    if (m_caught_up || m_running)
        return;
    m_running = true;
    m_listed.clear();
    m_to_fetch.clear();
    rpc::request rq;
    rq.kind = rpc::op::make_bucket;
    rq.bucket = m_bucket;
    m_run.ask(m_storage, rpc::encode(rq), [this, alive = m_alive](request_status st, std::string_view bytes) {
        if (!*alive)
            return;
        rpc::reply r;
        if (st != request_status::ok || !rpc::decode(bytes, rpc::op::make_bucket, r) || !r.ok)
            return failed("has no bucket for the shared spool and makes none");
        m_bucket_made = true;
        list_on({});
    });
}

void shared_spool::failed(const char* what)
{
    m_running = false;
    LOG_WARN(("mail " + std::string(m_run.owner().get_name()) + ": the storage runtime " + m_storage + " " + what +
              "; the shared spool is looked through again in " + std::to_string(retry_ms / 1000) + " s").c_str());
}

void shared_spool::list_on(std::string after)
{
    rpc::request rq;
    rq.kind = rpc::op::list;
    rq.bucket = m_bucket;
    rq.prefix = m_prefix;
    rq.start_after = std::move(after);
    m_run.ask(m_storage, rpc::encode(rq), [this, alive = m_alive](request_status st, std::string_view bytes) {
        if (!*alive)
            return;
        rpc::reply r;
        if (st != request_status::ok || !rpc::decode(bytes, rpc::op::list, r) || !r.ok)
            return failed("did not list the shared spool");
        std::string last;
        for (const rpc::object_info& o : r.objects)
        {
            last = o.key;
            if (!o.key.starts_with(m_prefix))
                continue;
            const std::string id = o.key.substr(m_prefix.size());
            if (!spool_id_valid(id))
                continue;
            m_listed.insert(id);
            // One being deleted is over; one this spool holds is its own copy.
            if (!m_deletes.count(id) && !m_run.queue().find(id))
                m_to_fetch.emplace_back(id, o.size);
        }
        if (r.truncated && !last.empty())
            list_on(std::move(last));
        else
            adopt_next();
    });
}

void shared_spool::adopt_next()
{
    if (m_to_fetch.empty())
        return settle();
    const auto [id, size] = m_to_fetch.back();
    m_to_fetch.pop_back();
    if (size > adopt_most)
    {
        LOG_WARN(("mail " + std::string(m_run.owner().get_name()) + ": the shared spool's " + id + " is " +
                  std::to_string(size) + " bytes, more than is adopted; it stays in the store").c_str());
        return adopt_next();
    }
    fetch(id, size);
}

void shared_spool::fetch(const std::string& id, uint64_t size)
{
    auto data = std::make_shared<std::string>();
    const auto read_from = [this, id, size, data, alive = m_alive](auto&& self) -> void {
        rpc::request rq;
        const bool ranged = size > rpc::max_value;
        rq.kind = ranged ? rpc::op::get_range : rpc::op::get;
        rq.bucket = m_bucket;
        rq.key = key_of(id);
        rq.size = data->size();
        rq.length = static_cast<uint32_t>(rpc::max_value);
        m_run.ask(m_storage, rpc::encode(rq), [this, id, self, data, ranged, alive, kind = rq.kind](request_status st, std::string_view bytes) {
            if (!*alive)
                return;
            rpc::reply r;
            if (st != request_status::ok || !rpc::decode(bytes, kind, r))
                return failed("did not give a message of the shared spool");
            // Deleted since it was listed: the node that held it delivered it.
            if (!r.ok)
                return adopt_next();
            data->append(r.data);
            if (ranged && !r.data.empty() && data->size() < r.info.size)
                return self(self);
            take(id, *data);
        });
    };
    read_from(read_from);
}

void shared_spool::take(const std::string& id, const std::string& object)
{
    auto e = std::make_shared<spool_entry>();
    size_t len = 0;
    // An object that is no message of this spool is left where it is, and said once a look.
    if (!spool_envelope_parse(object, *e, len) || e->id != id || e->rcpts.empty() || len > object.size())
    {
        LOG_WARN(("mail " + std::string(m_run.owner().get_name()) + ": the shared spool's " + id +
                  " does not read as a message; it stays in the store").c_str());
        return adopt_next();
    }
    m_adopting.insert(id);
    spool& q = m_run.queue();
    const uint64_t w = q.begin(e, {});
    q.append(w, std::string_view(object).substr(len));
    q.finish(w, [this, e, alive = m_alive](bool ok) {
        if (!*alive)
            return;
        m_adopting.erase(e->id);
        if (!ok)
            return failed("gave a message this spool could not write");
        ++m_adopted;
        note('+', e->id);
        LOG_INFO(("mail " + std::string(m_run.owner().get_name()) + ": " + e->id + " from " + e->from +
                  " adopted from the shared spool").c_str());
        m_run.adopted(e);
        adopt_next();
    });
}

void shared_spool::settle()
{
    // What this spool holds against what the store listed: known here and gone there was delivered by another node;
    // never known here was taken before the spool was shared, and gets its copy now.
    std::vector<std::string> gone;
    std::vector<entry_ptr> uncopied;
    for (const auto& [id, e] : m_run.queue().entries())
    {
        if (m_listed.count(id))
        {
            if (!m_known.count(id))
                note('+', id);
        }
        else if (m_fresh.count(id))
            continue;
        else if (m_known.count(id))
            gone.push_back(id);
        else
            uncopied.push_back(e);
    }
    for (const std::string& id : gone)
    {
        ++m_dropped;
        LOG_INFO(("mail " + std::string(m_run.owner().get_name()) + ": " + id +
                  " is gone from the shared spool, delivered by another node; dropped here").c_str());
        note('-', id);
        m_run.drop_queued(id);
    }
    for (const entry_ptr& e : uncopied)
        written(e, [](bool) {});
    m_running = false;
    m_caught_up = true;
}

}   // namespace socketley::mail
