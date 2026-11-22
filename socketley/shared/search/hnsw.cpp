#include "hnsw.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <queue>

namespace socketley::search
{

hnsw::hnsw(size_t dim, vec_metric m, size_t M, size_t ef_construction, uint64_t seed)
    : m_dim(dim), m_metric(m), m_M(M), m_M0(2 * M), m_efc(ef_construction), m_ml(1.0 / std::log(static_cast<double>(std::max<size_t>(M, 2)))),
      m_rng(seed)
{
}

float hnsw::sim(std::span<const float> q, uint32_t node) const
{
    return similarity(m_metric, q, vector_at(node));
}

std::vector<hnsw::scored> hnsw::layer(std::span<const float> q, uint32_t entry, size_t ef, int level,
                                      const std::function<bool(uint32_t)>* allow) const
{
    // Candidates nearest first; the result kept as a heap whose top is the farthest kept.
    auto near_first = [](const scored& a, const scored& b) { return a.first < b.first; };
    auto far_first = [](const scored& a, const scored& b) { return a.first > b.first; };
    std::priority_queue<scored, std::vector<scored>, decltype(near_first)> cand(near_first);
    std::priority_queue<scored, std::vector<scored>, decltype(far_first)> kept(far_first);
    // Visited marks by an epoch a thread keeps, so a walk allocates nothing once it has run on that thread.
    thread_local std::vector<uint32_t> marks;
    thread_local uint32_t epoch = 0;
    if (marks.size() < m_ids.size())
        marks.resize(m_ids.size(), 0);
    if (++epoch == 0)
    {
        std::fill(marks.begin(), marks.end(), 0);
        epoch = 1;
    }
    const auto first_visit = [&](uint32_t node) {
        if (marks[node] == epoch)
            return false;
        marks[node] = epoch;
        return true;
    };
    first_visit(entry);
    const float s0 = sim(q, entry);
    cand.push({s0, entry});
    const auto takes = [&](uint32_t node) { return !allow || !*allow || (*allow)(m_ids[node]); };
    if (takes(entry))
        kept.push({s0, entry});
    while (!cand.empty())
    {
        const scored c = cand.top();
        if (kept.size() >= ef && c.first < kept.top().first)
            break;
        cand.pop();
        if (static_cast<size_t>(level) >= m_links[c.second].size())
            continue;
        for (const uint32_t nb : m_links[c.second][static_cast<size_t>(level)])
        {
            if (!first_visit(nb))
                continue;
            const float s = sim(q, nb);
            if (kept.size() < ef || s > kept.top().first)
            {
                cand.push({s, nb});
                if (takes(nb))
                {
                    kept.push({s, nb});
                    if (kept.size() > ef)
                        kept.pop();
                }
            }
        }
    }
    std::vector<scored> out;
    while (!kept.empty())
    {
        out.push_back(kept.top());
        kept.pop();
    }
    std::reverse(out.begin(), out.end());
    return out;
}

std::vector<uint32_t> hnsw::select(const std::vector<scored>& near, size_t m) const
{
    // Malkov's heuristic: a candidate is kept unless one kept already is nearer to it than the base is, which
    // spreads the links; the closest fill what that leaves.
    std::vector<uint32_t> out;
    for (const scored& c : near)
    {
        if (out.size() >= m)
            break;
        bool keep = true;
        for (const uint32_t k : out)
            if (similarity(m_metric, vector_at(c.second), vector_at(k)) > c.first)
            {
                keep = false;
                break;
            }
        if (keep)
            out.push_back(c.second);
    }
    for (const scored& c : near)
    {
        if (out.size() >= m)
            break;
        if (std::find(out.begin(), out.end(), c.second) == out.end())
            out.push_back(c.second);
    }
    return out;
}

void hnsw::add(uint32_t id, std::span<const float> v)
{
    const uint32_t node = static_cast<uint32_t>(m_ids.size());
    m_ids.push_back(id);
    const size_t at = m_vecs.size();
    m_vecs.resize(at + m_dim, 0.0f);
    std::copy_n(v.begin(), std::min(v.size(), m_dim), m_vecs.begin() + static_cast<ptrdiff_t>(at));
    if (m_metric == vec_metric::cosine)
        normalize({m_vecs.data() + at, m_dim});
    std::uniform_real_distribution<double> uni(0.0, 1.0);
    const int level = static_cast<int>(-std::log(std::max(uni(m_rng), 1e-12)) * m_ml);
    m_links.emplace_back(static_cast<size_t>(level) + 1);
    if (m_entry < 0)
    {
        m_entry = node;
        m_top = level;
        return;
    }
    const std::span<const float> q = vector_at(node);
    uint32_t cur = static_cast<uint32_t>(m_entry);
    // Down to this node's top level by the nearest alone, then the ef nearest on each level it is on.
    for (int l = m_top; l > level; --l)
    {
        const auto best = layer(q, cur, 1, l, nullptr);
        if (!best.empty())
            cur = best.front().second;
    }
    for (int l = std::min(level, m_top); l >= 0; --l)
    {
        const auto near = layer(q, cur, m_efc, l, nullptr);
        const size_t cap = l == 0 ? m_M0 : m_M;
        const auto chosen = select(near, m_M);
        m_links[node][static_cast<size_t>(l)] = chosen;
        for (const uint32_t nb : chosen)
        {
            auto& back = m_links[nb][static_cast<size_t>(l)];
            back.push_back(node);
            if (back.size() > cap)
            {
                // The neighbour's list cut back to its nearest by the same heuristic.
                std::vector<scored> its;
                for (const uint32_t x : back)
                    its.push_back({similarity(m_metric, vector_at(nb), vector_at(x)), x});
                std::sort(its.begin(), its.end(), [](const scored& a, const scored& b) { return a.first > b.first; });
                back = select(its, cap);
            }
        }
        if (!near.empty())
            cur = near.front().second;
    }
    if (level > m_top)
    {
        m_top = level;
        m_entry = node;
    }
}

std::vector<std::pair<uint32_t, float>> hnsw::search(std::span<const float> query, size_t k, size_t ef,
                                                     const std::function<bool(uint32_t)>& allow) const
{
    std::vector<std::pair<uint32_t, float>> out;
    if (m_entry < 0 || k == 0)
        return out;
    std::vector<float> qn(query.begin(), query.end());
    qn.resize(m_dim, 0.0f);
    if (m_metric == vec_metric::cosine)
        normalize(qn);
    uint32_t cur = static_cast<uint32_t>(m_entry);
    for (int l = m_top; l > 0; --l)
    {
        const auto best = layer(qn, cur, 1, l, nullptr);
        if (!best.empty())
            cur = best.front().second;
    }
    const auto near = layer(qn, cur, std::max(ef, k), 0, &allow);
    for (size_t i = 0; i < near.size() && out.size() < k; ++i)
        out.push_back({m_ids[near[i].second], near[i].first});
    return out;
}

std::vector<std::pair<uint32_t, float>> hnsw::search_exact(std::span<const float> query, size_t k,
                                                           const std::function<bool(uint32_t)>& allow) const
{
    std::vector<float> qn(query.begin(), query.end());
    qn.resize(m_dim, 0.0f);
    if (m_metric == vec_metric::cosine)
        normalize(qn);
    std::vector<std::pair<uint32_t, float>> all;
    for (size_t n = 0; n < m_ids.size(); ++n)
        if (!allow || allow(m_ids[n]))
            all.push_back({m_ids[n], sim(qn, static_cast<uint32_t>(n))});
    const size_t keep = std::min(k, all.size());
    std::partial_sort(all.begin(), all.begin() + static_cast<ptrdiff_t>(keep), all.end(),
                      [](const auto& a, const auto& b) { return a.second > b.second; });
    all.resize(keep);
    return all;
}

namespace
{

void put32(std::string& o, uint32_t v)
{
    o.append(reinterpret_cast<const char*>(&v), 4);
}

bool get32(std::string_view in, size_t& at, uint32_t& v)
{
    if (at + 4 > in.size())
        return false;
    std::memcpy(&v, in.data() + at, 4);
    at += 4;
    return true;
}

}   // namespace

void hnsw::write(std::string& out) const
{
    put32(out, static_cast<uint32_t>(m_dim));
    put32(out, static_cast<uint32_t>(m_metric));
    put32(out, static_cast<uint32_t>(m_M));
    put32(out, static_cast<uint32_t>(m_ids.size()));
    put32(out, static_cast<uint32_t>(m_entry < 0 ? UINT32_MAX : m_entry));
    put32(out, static_cast<uint32_t>(m_top + 1));
    for (const uint32_t id : m_ids)
        put32(out, id);
    out.append(reinterpret_cast<const char*>(m_vecs.data()), m_vecs.size() * sizeof(float));
    for (const auto& levels : m_links)
    {
        put32(out, static_cast<uint32_t>(levels.size()));
        for (const auto& nbs : levels)
        {
            put32(out, static_cast<uint32_t>(nbs.size()));
            for (const uint32_t nb : nbs)
                put32(out, nb);
        }
    }
}

bool hnsw::read(std::string_view in)
{
    size_t at = 0;
    uint32_t dim = 0, metric = 0, M = 0, n = 0, entry = 0, top = 0;
    if (!get32(in, at, dim) || !get32(in, at, metric) || !get32(in, at, M) || !get32(in, at, n) ||
        !get32(in, at, entry) || !get32(in, at, top) || metric > 2 || dim > 65536 || M == 0 || M > 1024)
        return false;
    *this = hnsw(dim, static_cast<vec_metric>(metric), M);
    if (n > (in.size() - at) / 4)
        return false;
    m_ids.resize(n);
    for (auto& id : m_ids)
        if (!get32(in, at, id))
            return false;
    const size_t bytes = static_cast<size_t>(n) * dim * sizeof(float);
    if (at + bytes > in.size())
        return false;
    m_vecs.resize(static_cast<size_t>(n) * dim);
    std::memcpy(m_vecs.data(), in.data() + at, bytes);
    at += bytes;
    m_links.resize(n);
    for (auto& levels : m_links)
    {
        uint32_t nl = 0;
        if (!get32(in, at, nl) || nl > 64)
            return false;
        levels.resize(nl);
        for (auto& nbs : levels)
        {
            uint32_t c = 0;
            if (!get32(in, at, c) || c > 4 * M || c > n)
                return false;
            nbs.resize(c);
            for (auto& nb : nbs)
                if (!get32(in, at, nb) || nb >= n)
                    return false;
        }
    }
    m_entry = entry == UINT32_MAX || entry >= n ? -1 : static_cast<int64_t>(entry);
    m_top = static_cast<int>(top) - 1;
    return at == in.size();
}

}   // namespace socketley::search
