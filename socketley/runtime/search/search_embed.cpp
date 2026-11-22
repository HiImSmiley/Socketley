#include "search_embed.h"

#include <algorithm>
#include <charconv>

#include "../../shared/net/peer_address.h"
#include "../../shared/util/logging.h"

namespace socketley::search
{

namespace
{

constexpr long tick_ns = 100'000'000;

bool refused_address(const http_endpoint& e)
{
    return is_metadata_address(reinterpret_cast<const sockaddr*>(&e.addr));
}

}   // namespace

embed_service::embed_service(event_loop& loop, file_io& io, io_handler* owner, std::string what)
    : m_loop(loop), m_io(io), m_owner(owner), m_what(std::move(what))
{
}

embed_service::~embed_service()
{
    *m_alive = false;
}

embed_service::client& embed_service::client_of(const embedder_config& c)
{
    const std::string key = c.service();
    auto it = m_clients.find(key);
    if (it != m_clients.end())
        return *it->second;
    auto cl = std::make_unique<client>();
    cl->c = c;
    std::string why;
    if (!parse_http_url(c.url, cl->target, why))
        cl->refusal = "the embedder's url cannot be sent to: " + why;
    else
    {
        http_endpoint e;
        if (literal_endpoint(cl->target.host, cl->target.port, e) && refused_address(e))
            cl->refusal = "the embedder's url names a cloud's metadata address, which nothing is sent to";
        else if (!literal_endpoint(cl->target.host, cl->target.port, e) && !m_resolver_attached)
            m_resolver_attached = m_resolver.attach(m_io);
    }
    // A client per service, its key in the map but never in the log: the log names the embedder and the host.
    return *m_clients.emplace(key, std::move(cl)).first->second;
}

const std::vector<float>* embed_service::cached(const embedder_config& c, std::string_view text)
{
    const auto it = m_cache.find(embed_tag(c.fingerprint(), text));
    if (it == m_cache.end())
        return nullptr;
    m_lru.splice(m_lru.begin(), m_lru, it->second);
    return &it->second->second;
}

void embed_service::remember(const embedder_config& c, const std::string& text, const std::vector<float>& v)
{
    std::string key = embed_tag(c.fingerprint(), text);
    if (m_cache.count(key))
        return;
    m_lru.emplace_front(std::move(key), v);
    m_cache[m_lru.front().first] = m_lru.begin();
    m_cache_bytes += v.size() * sizeof(float) + 64;
    while (m_cache_bytes > cache_bytes && !m_lru.empty())
    {
        m_cache_bytes -= std::min(m_cache_bytes, m_lru.back().second.size() * sizeof(float) + 64);
        m_cache.erase(m_lru.back().first);
        m_lru.pop_back();
    }
}

void embed_service::embed(const embedder_config& c, std::vector<std::string> texts, bool query,
                          std::chrono::steady_clock::time_point deadline, done_fn done)
{
    if (m_stopped)
    {
        done(false, {}, "the runtime is stopping");
        return;
    }
    // Whatever the cache holds is not asked for again; a batch it holds whole is answered at once.
    std::vector<std::vector<float>> have(texts.size());
    std::vector<std::string> missing;
    std::vector<size_t> where;
    for (size_t i = 0; i < texts.size(); ++i)
        if (const auto* v = cached(c, texts[i]))
        {
            have[i] = *v;
            ++m_fig.cache_hits;
        }
        else
        {
            ++m_fig.cache_misses;
            missing.push_back(texts[i]);
            where.push_back(i);
        }
    if (missing.empty())
    {
        done(true, std::move(have), {});
        return;
    }
    client& cl = client_of(c);
    if (!cl.refusal.empty())
    {
        ++m_fig.refused;
        done(false, {}, cl.refusal);
        return;
    }
    auto j = std::make_shared<job>();
    j->texts = std::move(missing);
    j->query = query;
    j->deadline = deadline;
    j->done = [have = std::move(have), where = std::move(where), done = std::move(done)](
                  bool ok, std::vector<std::vector<float>> got, std::string why) mutable {
        if (!ok)
        {
            done(false, {}, std::move(why));
            return;
        }
        for (size_t i = 0; i < where.size() && i < got.size(); ++i)
            have[where[i]] = std::move(got[i]);
        done(true, std::move(have), {});
    };
    if (query)
        cl.queue.push_front(std::move(j));
    else
        cl.queue.push_back(std::move(j));
    dispatch(cl);
    arm_timer();
}

void embed_service::give(job& j, bool ok, std::vector<std::vector<float>> v, std::string why)
{
    if (*j.answered)
        return;
    *j.answered = true;
    if (!ok)
        ++m_fig.failures;
    auto done = std::move(j.done);
    done(ok, std::move(v), std::move(why));
}

void embed_service::dispatch(client& cl)
{
    const auto now = std::chrono::steady_clock::now();
    // Queries past their deadline are given up before anything is sent for them.
    for (auto it = cl.queue.begin(); it != cl.queue.end();)
        if ((*it)->query && now >= (*it)->deadline)
        {
            ++m_fig.queries_late;
            give(**it, false, {}, "the embedder did not answer before the search's deadline");
            it = cl.queue.erase(it);
        }
        else
            ++it;
    while (!cl.queue.empty() && (now >= cl.backoff_until || cl.queue.front()->query))
    {
        http_peer* free = nullptr;
        for (auto& p : cl.peers)
            if (!p->busy())
            {
                free = p.get();
                break;
            }
        if (!free && cl.peers.size() < max_peers)
        {
            cl.peers.push_back(std::make_unique<http_peer>(m_loop, m_io, m_resolver, cl.target, std::string(),
                                                           m_what + " embedder " + cl.c.name));
            cl.peers.back()->refuse_addresses(refused_address);
            free = cl.peers.back().get();
        }
        if (!free)
            break;
        auto j = std::move(cl.queue.front());
        cl.queue.pop_front();
        send(cl, *free, std::move(j));
    }
}

void embed_service::send(client& cl, http_peer& peer, std::shared_ptr<job> j)
{
    const std::string body = embed_request_body(cl.c, j->texts);
    const http_target& t = peer.target();
    http_request rq;
    rq.head = "POST " + (t.path.empty() ? std::string("/") : t.path) + " HTTP/1.1\r\nHost: " + t.authority() +
              "\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) +
              "\r\nConnection: keep-alive\r\nUser-Agent: socketley\r\n";
    if (!cl.c.api_key.empty())
        rq.head += "Authorization: Bearer " + cl.c.api_key + "\r\n";
    for (const auto& [k, v] : cl.c.headers)
        rq.head += k + ": " + v + "\r\n";
    rq.head += "\r\n";
    rq.body = body;
    // A query waits no longer than its deadline (whole seconds, the exchange's own measure); a batch of documents as
    // long as a slow model on a CPU may take.
    if (j->query)
    {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(j->deadline - std::chrono::steady_clock::now());
        rq.answer_secs = static_cast<int>(std::max<int64_t>(1, (left.count() + 999) / 1000));
    }
    else
        rq.answer_secs = 120;
    rq.max_answer = 64u << 20;
    ++m_fig.requests;
    m_fig.texts += j->texts.size();
    cl.flying.push_back(j);
    auto alive = m_alive;
    client* cp = &cl;
    peer.exchange(std::move(rq), [this, alive, cp, j](http_answer a) mutable {
        if (!*alive || m_stopped)
            return;
        std::erase(cp->flying, j);
        answered(*cp, std::move(j), std::move(a));
        dispatch(*cp);
        arm_timer();
    });
}

void embed_service::answered(client& cl, std::shared_ptr<job> j, http_answer a)
{
    std::string why;
    if (a.status >= 200 && a.status < 300)
    {
        std::vector<std::vector<float>> v;
        if (embed_answer_vectors(cl.c, a.body, j->texts.size(), v, why))
        {
            const size_t dims = v.empty() ? 0 : v.front().size();
            bool same = true;
            for (const auto& x : v)
                same = same && x.size() == dims;
            if (!same || (cl.c.dimensions && dims != cl.c.dimensions))
                why = "the service gave vectors of " + std::to_string(dims) + " dimensions, the embedder states " +
                      std::to_string(cl.c.dimensions);
            else
            {
                cl.failures_in_row = 0;
                for (size_t i = 0; i < v.size(); ++i)
                    remember(cl.c, j->texts[i], v[i]);
                give(*j, true, std::move(v), {});
                return;
            }
        }
        // An answer that holds no vectors is the service's fault and not one a retry mends.
        LOG_WARN((m_what + ": embedder " + cl.c.name + " at " + cl.target.host + ": " + why).c_str());
        give(*j, false, {}, why);
        return;
    }
    const bool again = a.status == 0 || a.status == 408 || a.status == 429 || a.status >= 500;
    why = a.status == 0 ? "the service did not answer: " + a.failure
                        : "the service answered " + std::to_string(a.status) + ": " +
                              a.body.substr(0, std::min<size_t>(a.body.size(), 200));
    if (!again || j->query || ++j->tries >= max_tries)
    {
        LOG_WARN((m_what + ": embedder " + cl.c.name + " at " + cl.target.host + ": " + why).c_str());
        give(*j, false, {}, why);
        return;
    }
    // Backing off: as long as a 429's Retry-After says (at most two minutes), else doubling from half a second.
    ++m_fig.retries;
    ++cl.failures_in_row;
    int64_t wait_ms = std::min<int64_t>(60'000, 500LL << std::min(cl.failures_in_row - 1, 7));
    if (const std::string_view ra = a.header("retry-after"); !ra.empty())
    {
        int64_t secs = 0;
        if (std::from_chars(ra.data(), ra.data() + ra.size(), secs).ec == std::errc{} && secs >= 0)
            wait_ms = std::min<int64_t>(120'000, secs * 1000);
    }
    cl.backoff_until = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);
    cl.queue.push_front(std::move(j));
}

void embed_service::arm_timer()
{
    if (m_timer_armed || m_stopped)
        return;
    bool waiting = false;
    for (const auto& [k, cl] : m_clients)
        waiting = waiting || !cl->queue.empty() || !cl->flying.empty();
    if (!waiting)
        return;
    m_timer_ts = {0, tick_ns};
    m_timer_req = io_request{};
    m_timer_req.owner = m_owner;
    m_timer_req.type = op_timeout;
    m_timer_armed = m_loop.submit_timeout(&m_timer_ts, &m_timer_req);
}

void embed_service::on_timer()
{
    m_timer_armed = false;
    if (m_stopped)
        return;
    const auto now = std::chrono::steady_clock::now();
    for (auto& [k, cl] : m_clients)
    {
        for (auto& p : cl->peers)
            p->tick(now);
        // A query in flight past its deadline is answered without its vector; the service's late answer still fills
        // the cache.
        for (auto& j : cl->flying)
            if (j->query && now >= j->deadline && !*j->answered)
            {
                ++m_fig.queries_late;
                give(*j, false, {}, "the embedder did not answer before the search's deadline");
            }
        dispatch(*cl);
    }
    arm_timer();
}

void embed_service::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    for (auto& [k, cl] : m_clients)
        for (auto& p : cl->peers)
            p->stop();
    if (m_timer_armed)
        m_loop.submit_timeout_remove(&m_timer_req);
    if (m_resolver_attached)
        m_resolver.retire(m_loop);
}

}   // namespace socketley::search
