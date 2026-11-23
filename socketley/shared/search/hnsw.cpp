#include "hnsw.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstring>
#include <limits>
#include <queue>

#include "block_cache.h"
#include "paged_array.h"
#include "../util/crc.h"

namespace socketley::search
{

hnsw::hnsw(size_t dim, vec_metric m, size_t M, size_t ef_construction, uint64_t seed)
    : m_dim(dim), m_metric(m), m_M(M), m_M0(2 * M), m_efc(ef_construction), m_ml(1.0 / std::log(static_cast<double>(std::max<size_t>(M, 2)))),
      m_rng(seed)
{
}

hnsw::prepared hnsw::prepare(std::span<const float> qn, bool coded) const
{
    prepared p;
    p.q = qn;
    p.coded = coded && m_coded && m_quant != vec_quant::none;
    if (!p.coded)
        return p;
    for (const float x : qn)
        p.qq += x * x;
    if (m_quant == vec_quant::int8)
        p.q8 = m_q8.prepare(qn);
    else
        for (const float x : qn)
            p.sum += x;
    return p;
}

float hnsw::sim(const prepared& p, uint32_t node) const
{
    if (!p.coded)
        return similarity(m_metric, p.q, held_at(node));
    if (m_quant == vec_quant::binary)
    {
        // The query as it is against the node's signs (each dimension +1 or -1), finer than the bits' Hamming
        // distance: q.s = 2 * (the query's values where a bit is set) - (all of them).
        const uint64_t* w = m_bits.data() + node * m_words;
        float set = 0;
        for (size_t i = 0; i < m_words; ++i)
            for (uint64_t b = w[i]; b; b &= b - 1)
                set += p.q[i * 64 + static_cast<size_t>(std::countr_zero(b))];
        const float d = 2 * set - p.sum;
        return m_metric == vec_metric::l2 ? -(p.qq - 2 * d + static_cast<float>(m_dim)) : d;
    }
    const float d = m_q8.dot_with(p.q8, node);
    return m_metric == vec_metric::l2 ? -(p.qq - 2 * d + m_sq[node]) : d;
}

float hnsw::exact(std::span<const float> qn, uint32_t node) const
{
    const vec_view v = vector_at(node);
    if (v.size() != m_dim)
        return -std::numeric_limits<float>::infinity();
    return similarity(m_metric, qn, v);
}

std::vector<std::pair<uint32_t, float>> hnsw::rescore(std::span<const float> qn, std::vector<scored> near,
                                                      size_t window, size_t k) const
{
    if (near.size() > window)
        near.resize(window);
    for (scored& s : near)
        s.first = exact(qn, s.second);
    std::sort(near.begin(), near.end(), [](const scored& a, const scored& b) { return a.first > b.first; });
    std::vector<std::pair<uint32_t, float>> out;
    for (size_t i = 0; i < near.size() && out.size() < k; ++i)
        if (std::isfinite(near[i].first))
            out.push_back({m_ids[near[i].second], near[i].first});
    return out;
}

void hnsw::quantize()
{
    m_coded = false;
    m_q8 = int8_codes{};
    m_sq.clear();
    m_bits.clear();
    m_words = (m_dim + 63) / 64;
    if (m_quant == vec_quant::none || m_ids.empty() || m_vecs.size() != m_ids.size() * m_dim)
        return;
    if (m_quant == vec_quant::int8)
    {
        m_q8.calibrate(m_vecs, m_dim);
        m_q8.codes.reserve(m_ids.size() * m_dim);
        for (size_t n = 0; n < m_ids.size(); ++n)
            m_q8.add(held_at(n));
        if (m_metric == vec_metric::l2)
        {
            m_sq.resize(m_ids.size());
            for (size_t n = 0; n < m_ids.size(); ++n)
            {
                float s = 0;
                for (size_t d = 0; d < m_dim; ++d)
                {
                    const float x = m_q8.decode(n, d);
                    s += x * x;
                }
                m_sq[n] = s;
            }
        }
    }
    else
    {
        m_bits.reserve(m_ids.size() * m_words);
        for (size_t n = 0; n < m_ids.size(); ++n)
        {
            const auto b = binary_code(held_at(n));
            m_bits.insert(m_bits.end(), b.begin(), b.end());
        }
    }
    m_coded = true;
}

size_t hnsw::rows_per_page() const
{
    const size_t row = std::max<size_t>(m_dim * (m_half ? 2 : 4), 1);
    return std::max<size_t>(16384 / row, 1);
}

namespace
{

// A page of vectors read from its file, checked, widened to f32 and kept in the cache under `key`.
std::shared_ptr<const std::vector<float>> read_vec_page(const seg_file& f, const std::string& key, uint64_t at,
                                                        size_t values_n, bool half, uint32_t crc)
{
    std::string bytes;
    if (!read_at(f.fd, at, values_n * (half ? 2 : 4), bytes) || crc::crc32c(bytes) != crc)
        return nullptr;
    auto values = std::make_shared<std::vector<float>>(values_n);
    if (half)
        for (size_t i = 0; i < values->size(); ++i)
        {
            uint16_t h = 0;
            std::memcpy(&h, bytes.data() + i * 2, 2);
            (*values)[i] = from_f16(h);
        }
    else if (!bytes.empty())
        std::memcpy(values->data(), bytes.data(), bytes.size());
    const size_t weight = values->size() * 4 + 64;
    return std::static_pointer_cast<const std::vector<float>>(cache_put(key, std::move(values), weight));
}

}   // namespace

std::shared_ptr<const std::vector<float>> hnsw::page(size_t p) const
{
    const std::string key = cache_key(m_file->id, m_kind, static_cast<uint32_t>(p));
    if (auto held = cache_get(key))
        return std::static_pointer_cast<const std::vector<float>>(held);
    if (p >= m_page_crc.size())
        return nullptr;
    const size_t rpp = rows_per_page(), elem = m_half ? 2 : 4;
    const size_t first = p * rpp, rows = std::min(rpp, m_ids.size() - first);
    const uint64_t at = m_vec_at + first * m_dim * elem;
    const size_t n = rows * m_dim;
    const bool half = m_half;
    const uint32_t crc = m_page_crc[p];
    // A pass that only finds out what it needs: the read left to the pool.
    if (cache_defer(key, [f = m_file, key, at, n, half, crc] { (void)read_vec_page(*f, key, at, n, half, crc); }))
        return nullptr;
    return read_vec_page(*m_file, key, at, n, half, crc);
}

vec_view hnsw::vector_at(size_t node) const
{
    if (node >= m_ids.size())
        return {};
    if (!m_file)
        return {held_at(node), nullptr};
    const size_t rpp = rows_per_page();
    auto pg = page(node / rpp);
    if (!pg)
        return {};
    const std::span<const float> s(pg->data() + (node % rpp) * m_dim, m_dim);
    return {s, std::move(pg)};
}

size_t hnsw::memory() const
{
    size_t links = 0;
    for (const auto& levels : m_links)
        for (const auto& nbs : levels)
            links += nbs.capacity() * 4 + 24;
    return m_ids.capacity() * 4 + m_vecs.capacity() * 4 + m_q8.codes.capacity() + m_sq.capacity() * 4 +
           m_bits.capacity() * 8 + m_page_crc.capacity() * 4 + links;
}

std::vector<hnsw::scored> hnsw::layer(const prepared& q, uint32_t entry, size_t ef, int level,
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
            if (similarity(m_metric, held_at(c.second), held_at(k)) > c.first)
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
    // A graph read from a file is built on as one in memory.
    if (m_file)
    {
        std::vector<float> all;
        all.reserve(m_ids.size() * m_dim);
        for (size_t n = 0; n < m_ids.size(); ++n)
        {
            const vec_view x = vector_at(n);
            if (x.size() == m_dim)
                all.insert(all.end(), x.begin(), x.end());
            else
                all.resize(all.size() + m_dim, 0.0f);
        }
        m_vecs = std::move(all);
        m_file.reset();
        m_page_crc.clear();
    }
    const uint32_t node = static_cast<uint32_t>(m_ids.size());
    m_ids.push_back(id);
    const size_t at = m_vecs.size();
    m_vecs.resize(at + m_dim, 0.0f);
    std::copy_n(v.begin(), std::min(v.size(), m_dim), m_vecs.begin() + static_cast<ptrdiff_t>(at));
    if (m_metric == vec_metric::cosine)
        normalize({m_vecs.data() + at, m_dim});
    // Codes made already take the new vector by the calibration they have.
    if (m_coded && m_quant == vec_quant::int8)
    {
        m_q8.add(held_at(node));
        if (m_metric == vec_metric::l2)
        {
            float sq = 0;
            for (size_t d = 0; d < m_dim; ++d)
                sq += m_q8.decode(node, d) * m_q8.decode(node, d);
            m_sq.push_back(sq);
        }
    }
    else if (m_coded)
    {
        const auto b = binary_code(held_at(node));
        m_bits.insert(m_bits.end(), b.begin(), b.end());
    }
    std::uniform_real_distribution<double> uni(0.0, 1.0);
    const int level = static_cast<int>(-std::log(std::max(uni(m_rng), 1e-12)) * m_ml);
    m_links.emplace_back(static_cast<size_t>(level) + 1);
    if (m_entry < 0)
    {
        m_entry = node;
        m_top = level;
        return;
    }
    const prepared q = prepare(held_at(node), false);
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
                    its.push_back({similarity(m_metric, held_at(nb), held_at(x)), x});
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
    const prepared p = prepare(qn, true);
    uint32_t cur = static_cast<uint32_t>(m_entry);
    for (int l = m_top; l > 0; --l)
    {
        const auto best = layer(p, cur, 1, l, nullptr);
        if (!best.empty())
            cur = best.front().second;
    }
    // The walk over codes keeps what the f32 then orders: every one it kept.
    const size_t keep = std::max(ef, k) * (p.coded ? oversample() : 1);
    auto near = layer(p, cur, keep, 0, &allow);
    if (p.coded)
        return rescore(qn, std::move(near), keep, k);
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
    const prepared p = prepare(qn, true);
    if (p.coded)
    {
        // Every allowed vector by its codes, the nearest of them by their f32.
        std::vector<scored> near;
        for (size_t n = 0; n < m_ids.size(); ++n)
            if (!allow || allow(m_ids[n]))
                near.push_back({sim(p, static_cast<uint32_t>(n)), static_cast<uint32_t>(n)});
        const size_t keep = std::min(std::max<size_t>(k * 4, 64) * oversample(), near.size());
        std::partial_sort(near.begin(), near.begin() + static_cast<ptrdiff_t>(keep), near.end(),
                          [](const scored& a, const scored& b) { return a.first > b.first; });
        near.resize(keep);
        return rescore(qn, std::move(near), keep, k);
    }
    std::vector<std::pair<uint32_t, float>> all;
    for (size_t n = 0; n < m_ids.size(); ++n)
        if (!allow || allow(m_ids[n]))
            all.push_back({m_ids[n], sim(p, static_cast<uint32_t>(n))});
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

// The second header word: the metric in its low byte, then the walk's codes, f16 in the file, and page CRCs after the
// vectors (a graph written before codes has none of these).
constexpr uint32_t form_half = 1u << 16, form_page_crcs = 1u << 17;

void hnsw::write(std::string& out) const
{
    put32(out, static_cast<uint32_t>(m_dim));
    put32(out, static_cast<uint32_t>(m_metric) | static_cast<uint32_t>(m_quant) << 8 | (m_half ? form_half : 0) |
                   form_page_crcs);
    put32(out, static_cast<uint32_t>(m_M));
    put32(out, static_cast<uint32_t>(m_ids.size()));
    put32(out, static_cast<uint32_t>(m_entry < 0 ? UINT32_MAX : m_entry));
    put32(out, static_cast<uint32_t>(m_top + 1));
    for (const uint32_t id : m_ids)
        put32(out, id);
    // The vectors a page at a time, each page's CRC after them all.
    const size_t rpp = rows_per_page();
    std::vector<uint32_t> crcs;
    for (size_t first = 0; first < m_ids.size(); first += rpp)
    {
        const size_t from = out.size();
        for (size_t n = first; n < m_ids.size() && n < first + rpp; ++n)
        {
            const vec_view v = vector_at(n);
            for (size_t d = 0; d < m_dim; ++d)
            {
                const float x = d < v.size() ? v.begin()[d] : 0.0f;
                if (m_half)
                {
                    const uint16_t h = to_f16(x);
                    out.append(reinterpret_cast<const char*>(&h), 2);
                }
                else
                    out.append(reinterpret_cast<const char*>(&x), 4);
            }
        }
        crcs.push_back(crc::crc32c(std::string_view(out).substr(from)));
    }
    for (const uint32_t c : crcs)
        put32(out, c);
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

bool hnsw::read(std::string_view in, std::shared_ptr<const seg_file> file, uint64_t base, uint32_t kind)
{
    size_t at = 0;
    uint32_t dim = 0, form = 0, M = 0, n = 0, entry = 0, top = 0;
    if (!get32(in, at, dim) || !get32(in, at, form) || !get32(in, at, M) || !get32(in, at, n) ||
        !get32(in, at, entry) || !get32(in, at, top) || dim > 65536 || M == 0 || M > 1024 || top > 64)
        return false;
    const uint32_t metric = form & 0xff, quant = (form >> 8) & 0xff;
    if (metric > 2 || quant > 2 || (form & ~(0xffffu | form_half | form_page_crcs)) != 0)
        return false;
    *this = hnsw(dim, static_cast<vec_metric>(metric), M);
    m_quant = static_cast<vec_quant>(quant);
    m_half = (form & form_half) != 0;
    const bool crcs = (form & form_page_crcs) != 0;
    if (n > (in.size() - at) / 4)
        return false;
    m_ids.resize(n);
    for (auto& id : m_ids)
        if (!get32(in, at, id))
            return false;
    const size_t elem = m_half ? 2 : 4;
    const size_t bytes = static_cast<size_t>(n) * dim * elem;
    if (at + bytes > in.size())
        return false;
    const size_t vec_at = at;
    m_vecs.resize(static_cast<size_t>(n) * dim);
    if (m_half)
        for (size_t i = 0; i < m_vecs.size(); ++i)
        {
            uint16_t h = 0;
            std::memcpy(&h, in.data() + at + i * 2, 2);
            m_vecs[i] = from_f16(h);
        }
    else if (bytes)
        std::memcpy(m_vecs.data(), in.data() + at, bytes);   // an empty vector's data() may be null
    at += bytes;
    if (crcs)
    {
        const size_t rpp = rows_per_page(), pages = (n + rpp - 1) / rpp;
        m_page_crc.resize(pages);
        for (size_t p = 0; p < pages; ++p)
        {
            if (!get32(in, at, m_page_crc[p]))
                return false;
            const size_t first = p * rpp, rows = std::min<size_t>(rpp, n - first);
            if (crc::crc32c(in.substr(vec_at + first * dim * elem, rows * dim * elem)) != m_page_crc[p])
                return false;
        }
    }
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
    if (at != in.size())
        return false;
    // The codes from the vectors, calibrated as when the graph was built; a file to read them from lets them go.
    quantize();
    if (file && m_coded && crcs)
    {
        m_file = std::move(file);
        m_kind = kind;
        m_vec_at = base + vec_at;
        std::vector<float>().swap(m_vecs);
    }
    else
        m_page_crc.clear();
    return true;
}

}   // namespace socketley::search
