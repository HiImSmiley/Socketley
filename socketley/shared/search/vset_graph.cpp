#include "vset_graph.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstring>

#if defined(__x86_64__)
#include <immintrin.h>
#endif

namespace socketley::search
{

namespace
{

// ─── distances, as the reference computes them ─────────────────────────────

// f32: the dot product of two normalized vectors; its order of additions is the reference's on the same CPU (16
// lanes fused where AVX-512 is, two 8-lane fused sums where AVX2 is, each with an unfused scalar tail, two scalar
// sums of four otherwise), so the scores agree to the bit.
float f32_scalar(const float* x, const float* y, uint32_t dim)
{
    float d0 = 0, d1 = 0;
    uint32_t i = 0;
    for (; i + 7 < dim; i += 8)
    {
        d0 += x[i] * y[i] + x[i + 1] * y[i + 1] + x[i + 2] * y[i + 2] + x[i + 3] * y[i + 3];
        d1 += x[i + 4] * y[i + 4] + x[i + 5] * y[i + 5] + x[i + 6] * y[i + 6] + x[i + 7] * y[i + 7];
    }
    for (; i < dim; ++i) d0 += x[i] * y[i];
    return 1.0f - (d0 + d1);
}

#if defined(__x86_64__)
__attribute__((target("avx512f,avx512bw,fma"))) float f32_avx512(const float* x, const float* y, uint32_t dim)
{
    __m512 s = _mm512_setzero_ps();
    uint32_t i = 0;
    for (; i + 15 < dim; i += 16) s = _mm512_fmadd_ps(_mm512_loadu_ps(x + i), _mm512_loadu_ps(y + i), s);
    float d = _mm512_reduce_add_ps(s);
    for (; i < dim; ++i) d += x[i] * y[i];
    return 1.0f - d;
}

__attribute__((target("avx2,fma"))) float f32_avx2(const float* x, const float* y, uint32_t dim)
{
    __m256 s1 = _mm256_setzero_ps(), s2 = _mm256_setzero_ps();
    uint32_t i = 0;
    for (; i + 15 < dim; i += 16)
    {
        s1 = _mm256_fmadd_ps(_mm256_loadu_ps(x + i), _mm256_loadu_ps(y + i), s1);
        s2 = _mm256_fmadd_ps(_mm256_loadu_ps(x + i + 8), _mm256_loadu_ps(y + i + 8), s2);
    }
    const __m256 s = _mm256_add_ps(s1, s2);
    __m128 h = _mm_add_ps(_mm256_extractf128_ps(s, 1), _mm256_castps256_ps128(s));
    h = _mm_hadd_ps(h, h);
    h = _mm_hadd_ps(h, h);
    float d = _mm_cvtss_f32(h);
    for (; i < dim; ++i) d += x[i] * y[i];
    return 1.0f - d;
}

__attribute__((target("avx2"))) int32_t q8_dot_avx2(const int8_t* x, const int8_t* y, uint32_t dim)
{
    __m256i s = _mm256_setzero_si256();
    uint32_t i = 0;
    for (; i + 31 < dim; i += 32)
    {
        const __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(x + i));
        const __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(y + i));
        s = _mm256_add_epi32(s, _mm256_madd_epi16(_mm256_cvtepi8_epi16(_mm256_castsi256_si128(a)),
                                                  _mm256_cvtepi8_epi16(_mm256_castsi256_si128(b))));
        s = _mm256_add_epi32(s, _mm256_madd_epi16(_mm256_cvtepi8_epi16(_mm256_extracti128_si256(a, 1)),
                                                  _mm256_cvtepi8_epi16(_mm256_extracti128_si256(b, 1))));
    }
    __m128i h = _mm_add_epi32(_mm256_extracti128_si256(s, 1), _mm256_castsi256_si128(s));
    h = _mm_hadd_epi32(h, h);
    h = _mm_hadd_epi32(h, h);
    int32_t d = _mm_cvtsi128_si32(h);
    for (; i < dim; ++i) d += static_cast<int32_t>(x[i]) * y[i];
    return d;
}

struct cpu_caps
{
    bool avx512, avx2fma, avx2;
    cpu_caps()
    {
        __builtin_cpu_init();
        avx512 = __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512bw");
        avx2 = __builtin_cpu_supports("avx2");
        avx2fma = avx2 && __builtin_cpu_supports("fma");
    }
};
const cpu_caps& caps()
{
    static const cpu_caps c;
    return c;
}
#endif

float f32_distance(const float* x, const float* y, uint32_t dim)
{
#if defined(__x86_64__)
    if (dim >= 16 && caps().avx512) return f32_avx512(x, y, dim);
    if (dim >= 16 && caps().avx2fma) return f32_avx2(x, y, dim);
#endif
    return f32_scalar(x, y, dim);
}

// int8: an integer dot product scaled by both vectors' ranges, fused into the distance where the reference's SIMD path fuses it.
float q8_distance(const int8_t* x, const int8_t* y, uint32_t dim, float ra, float rb)
{
    if (ra == 0 || rb == 0) return 1.0f;
    const float scale = (ra / 127) * (rb / 127);
    float d;
#if defined(__x86_64__)
    if (dim >= 32 && caps().avx2fma) d = std::fma(-static_cast<float>(q8_dot_avx2(x, y, dim)), scale, 1.0f);
    else
#endif
    {
        int32_t dot = 0;
        for (uint32_t i = 0; i < dim; ++i) dot += static_cast<int32_t>(x[i]) * y[i];
        d = 1.0f - static_cast<float>(dot) * scale;
    }
    return d < 0 ? 0 : d > 2 ? 2 : d;
}

// Bits: the share of differing signs, doubled into cosine's 0..2.
float bin_distance(const uint64_t* x, const uint64_t* y, uint32_t dim)
{
    const uint32_t words = (dim + 63) / 64;
    const uint32_t diff = hamming(std::span<const uint64_t>(x, words), std::span<const uint64_t>(y, words));
    return static_cast<float>(diff) * 2 / static_cast<float>(dim);
}

// Normalized in place as the reference does it (its sums of four, then sqrtf); `l2` left alone for a zero vector.
void normalize_ref(float* x, uint32_t dim, float& l2)
{
    float s = 0;
    uint32_t i = 0;
    for (; i + 3 < dim; i += 4) s += x[i] * x[i] + x[i + 1] * x[i + 1] + x[i + 2] * x[i + 2] + x[i + 3] * x[i + 3];
    for (; i < dim; ++i) s += x[i] * x[i];
    if (s == 0) return;
    s = std::sqrt(s);
    l2 = s;
    for (i = 0; i < dim; ++i) x[i] /= s;
}

// Each vector scaled by its own greatest magnitude onto -127..127; its range that magnitude.
void quantize_q8(const float* x, int8_t* out, uint32_t dim, float& range)
{
    float top = 0;
    for (uint32_t j = 0; j < dim; ++j)
    {
        if (x[j] > top) top = x[j];
        if (-x[j] > top) top = -x[j];
    }
    range = top;
    if (top == 0)
    {
        std::memset(out, 0, dim);
        return;
    }
    const float scale = 127.0f / top;
    for (uint32_t j = 0; j < dim; ++j) out[j] = static_cast<int8_t>(std::round(x[j] * scale));
}

void quantize_bits(const float* x, uint64_t* out, uint32_t dim)
{
    std::memset(out, 0, (dim + 63) / 64 * sizeof(uint64_t));
    for (uint32_t j = 0; j < dim; ++j)
        if (x[j] > 0) out[j / 64] |= uint64_t{1} << (j % 64);
}

uint64_t splitmix(uint64_t& s)
{
    uint64_t z = (s += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

constexpr uint32_t ef_repair = 200;          // the candidates gathered to relink a node a deletion left short
constexpr uint32_t walk_candidates = 256;    // the most a walk keeps waiting to be expanded

}   // namespace

// ─── the candidate list ─────────────────────────────────────────────────────

void vset_graph::queue::push(uint32_t node, float d)
{
    if (m_cap == 0) return;
    if (m_n < m_cap)
    {
        uint32_t i = m_n;
        while (i > 0 && m_items[i - 1].dist < d)
        {
            m_items[i] = m_items[i - 1];
            --i;
        }
        m_items[i] = {node, d};
        ++m_n;
        return;
    }
    if (d >= m_items[0].dist) return;
    uint32_t i = 0;
    while (i < m_cap - 1 && m_items[i + 1].dist > d)
    {
        m_items[i] = m_items[i + 1];
        ++i;
    }
    m_items[i] = {node, d};
}

float vset_graph::queue::worst() const
{
    return m_n == 0 ? INFINITY : m_items[0].dist;
}

// ─── the graph ──────────────────────────────────────────────────────────────

vset_graph::vset_graph(uint32_t dim, vec_quant q, uint32_t m, uint64_t seed)
    : m_dim(dim), m_quant(q), m_m(std::clamp(m, min_m, max_m)), m_rng(seed)
{
}

size_t vset_graph::code_bytes() const
{
    switch (m_quant)
    {
        case vec_quant::none: return size_t{m_dim} * 4;
        case vec_quant::int8: return m_dim;
        default: return size_t{(m_dim + 63) / 64} * 8;
    }
}

std::string_view vset_graph::code(uint32_t n) const
{
    const size_t b = code_bytes();
    switch (m_quant)
    {
        case vec_quant::none: return {reinterpret_cast<const char*>(m_f32.data() + size_t{n} * m_dim), b};
        case vec_quant::int8: return {reinterpret_cast<const char*>(m_q8.data() + size_t{n} * m_dim), b};
        default: return {reinterpret_cast<const char*>(m_bits.data() + size_t{n} * ((m_dim + 63) / 64)), b};
    }
}

vset_graph::ref vset_graph::ref_of(uint32_t n) const
{
    const size_t words = (m_dim + 63) / 64;
    switch (m_quant)
    {
        case vec_quant::none: return {m_f32.data() + size_t{n} * m_dim, nullptr, nullptr, 0};
        case vec_quant::int8: return {nullptr, m_q8.data() + size_t{n} * m_dim, nullptr, m_nodes[n].range};
        default: return {nullptr, nullptr, m_bits.data() + n * words, 0};
    }
}

float vset_graph::dist(const ref& a, uint32_t n) const
{
    switch (m_quant)
    {
        case vec_quant::none: return f32_distance(a.f, m_f32.data() + size_t{n} * m_dim, m_dim);
        case vec_quant::int8: return q8_distance(a.q8, m_q8.data() + size_t{n} * m_dim, m_dim, a.range, m_nodes[n].range);
        default: return bin_distance(a.bits, m_bits.data() + size_t{n} * ((m_dim + 63) / 64), m_dim);
    }
}

float vset_graph::distance(const query& q, uint32_t n) const { return dist(ref_of(q), n); }
float vset_graph::distance(uint32_t a, uint32_t b) const { return dist(ref_of(a), b); }

void vset_graph::prepare(const float* v, query& q) const
{
    q.f.assign(v, v + m_dim);
    float l2 = 1;
    normalize_ref(q.f.data(), m_dim, l2);
    q.range = 0;
    if (m_quant == vec_quant::int8)
    {
        q.q8.resize(m_dim);
        quantize_q8(q.f.data(), q.q8.data(), m_dim, q.range);
    }
    else if (m_quant == vec_quant::binary)
    {
        q.bits.resize((m_dim + 63) / 64);
        quantize_bits(q.f.data(), q.bits.data(), m_dim);
    }
}

void vset_graph::vector_of(uint32_t n, float* out) const
{
    const node& x = m_nodes[n];
    if (m_quant == vec_quant::none)
        std::memcpy(out, m_f32.data() + size_t{n} * m_dim, size_t{m_dim} * 4);
    else if (m_quant == vec_quant::int8)
    {
        const int8_t* c = m_q8.data() + size_t{n} * m_dim;
        for (uint32_t j = 0; j < m_dim; ++j) out[j] = (static_cast<float>(c[j]) * x.range) / 127;
    }
    else
    {
        const uint64_t* b = m_bits.data() + size_t{n} * ((m_dim + 63) / 64);
        for (uint32_t j = 0; j < m_dim; ++j) out[j] = (b[j / 64] >> (j % 64)) & 1 ? 1.0f : -1.0f;
        return;
    }
    for (uint32_t j = 0; j < m_dim; ++j) out[j] *= x.l2;
}

uint32_t vset_graph::draw_level()
{
    // A level up with chance 1/4: the top two bits of a draw both zero.
    uint32_t lvl = 0;
    while (lvl < level_cap - 1 && (splitmix(m_rng) >> 62) == 0) ++lvl;
    return lvl;
}

uint32_t vset_graph::new_slot()
{
    if (!m_free.empty())
    {
        const uint32_t s = m_free.back();
        m_free.pop_back();
        return s;
    }
    const uint32_t s = static_cast<uint32_t>(m_nodes.size());
    m_nodes.emplace_back();
    m_seen.push_back(0);
    const size_t n = m_nodes.size();
    switch (m_quant)
    {
        case vec_quant::none: m_f32.resize(n * m_dim); break;
        case vec_quant::int8: m_q8.resize(n * m_dim); break;
        default: m_bits.resize(n * ((m_dim + 63) / 64)); break;
    }
    return s;
}

size_t vset_graph::node_bytes(const node& x) const
{
    size_t b = sizeof(node) + code_bytes() + x.layers.capacity() * sizeof(layer);
    for (const layer& l : x.layers) b += size_t{l.cap} * sizeof(uint32_t);
    return b;
}

void vset_graph::layer_search(const ref& q, uint32_t entry, uint32_t ef, uint32_t lvl, queue& out, const gate* g,
                              uint32_t effort) const
{
    if (++m_epoch == 0)
    {
        std::fill(m_seen.begin(), m_seen.end(), 0);
        m_epoch = 1;
    }
    queue& cand = m_cand;
    cand.reset(walk_candidates);
    out.reset(ef);
    uint32_t looked = 1;
    const float d0 = dist(q, entry);
    cand.push(entry, d0);
    if (!g || g->keep(g->ctx, entry)) out.push(entry, d0);
    m_seen[entry] = m_epoch;
    while (cand.count() > 0)
    {
        if (g && effort && looked >= effort) break;
        float cd = 0;
        const uint32_t cur = cand.pop(cd);
        ++looked;
        if (out.count() >= ef && cd > out.worst()) break;
        for (const uint32_t nb : m_nodes[cur].layers[lvl].links)
        {
            if (m_seen[nb] == m_epoch) continue;
            m_seen[nb] = m_epoch;
            const float d = dist(q, nb);
            const float far = out.worst();
            if (!g)
            {
                if (d < far || out.count() < ef)
                {
                    cand.push(nb, d);
                    out.push(nb, d);
                }
                continue;
            }
            // Filtered, the walk goes on through nodes the filter refuses.
            if (d < far || cand.count() < ef) cand.push(nb, d);
            if (g->keep(g->ctx, nb) && (d < far || out.count() < ef)) out.push(nb, d);
        }
    }
}

// The nearest node a greedy walk finds on each level from the top down to just above `lvl`.
uint32_t vset_graph::descend(const ref& q, uint32_t lvl) const
{
    uint32_t ep = m_entry;
    queue best;
    for (uint32_t lc = m_top; lc > lvl; --lc)
    {
        layer_search(q, ep, 1, lc, best, nullptr, 0);
        if (best.count() > 0) ep = best.node_at(0);
    }
    return ep;
}

void vset_graph::link(uint32_t a, uint32_t b, uint32_t lvl, float d)
{
    layer& l = m_nodes[a].layers[lvl];
    l.links.push_back(b);
    if (l.links.size() == 1 || d > l.worst)
    {
        l.worst = d;
        l.worst_i = static_cast<uint32_t>(l.links.size() - 1);
    }
}

void vset_graph::rescan_worst(uint32_t n, uint32_t lvl)
{
    layer& l = m_nodes[n].layers[lvl];
    l.worst = 0;
    l.worst_i = 0;
    for (uint32_t i = 0; i < l.links.size(); ++i)
    {
        const float d = distance(n, l.links[i]);
        if (d > l.worst)
        {
            l.worst = d;
            l.worst_i = i;
        }
    }
}

void vset_graph::drop_link(uint32_t a, uint32_t lvl, uint32_t idx)
{
    layer& l = m_nodes[a].layers[lvl];
    l.links.erase(l.links.begin() + idx);
    if (l.links.empty())
    {
        l.worst = 0;
        l.worst_i = 0;
    }
    else if (idx == l.worst_i)
        rescan_worst(a, lvl);
    else if (idx < l.worst_i)
        --l.worst_i;
}

// Links node `n` on level `lvl` to the candidates, nearest first, until it has `want` links.  Every link goes both
// ways; a candidate with no room gives up its farthest link for `n` when that leaves the dropped node connected
// enough.  Pressure 0 also keeps the links diverse (no candidate nearer to a link already made than to `n`); under
// pressure 1 diversity is waived and a dropped node may keep fewer links; under pressure 2 a full candidate drops
// another well-linked neighbour, or grows by one link.
void vset_graph::select(const queue& cands, uint32_t n, uint32_t lvl, uint32_t want, int pressure)
{
    for (uint32_t i = 0; i < cands.count(); ++i)
    {
        const uint32_t c = cands.node_at(i);
        if (c == n) continue;
        const float d = cands.dist_at(i);
        {
            const layer& own = m_nodes[n].layers[lvl];
            if (own.links.size() >= own.cap || own.links.size() >= want) return;
            if (pressure && std::find(own.links.begin(), own.links.end(), c) != own.links.end()) continue;
            if (!pressure)
            {
                bool crowded = false;
                for (const uint32_t l : own.links)
                    if (distance(c, l) < d)
                    {
                        crowded = true;
                        break;
                    }
                if (crowded) continue;
            }
        }
        layer& cl = m_nodes[c].layers[lvl];
        if (cl.links.size() < cl.cap)
        {
            link(c, n, lvl, d);
            link(n, c, lvl, d);
            continue;
        }
        if (!pressure && d >= cl.worst) continue;
        uint32_t victim = cl.links[cl.worst_i];
        const size_t vlinks = m_nodes[victim].layers[lvl].links.size();
        if (pressure == 0 && vlinks <= m_m / 2) continue;
        if (pressure == 1 && vlinks <= m_m / 4) continue;
        if (pressure == 2 && vlinks <= m_m / 4)
        {
            // Another neighbour that stays linked enough, the farthest such, gives way instead.
            uint32_t pick = nil, pick_i = 0;
            float far = 0;
            for (uint32_t j = 0; j < cl.links.size(); ++j)
            {
                const uint32_t o = cl.links[j];
                if (m_nodes[o].layers[lvl].links.size() <= m_m / 4) continue;
                const float od = distance(c, o);
                if (pick == nil || od > far)
                {
                    pick = o;
                    far = od;
                    pick_i = j;
                }
            }
            if (pick != nil)
            {
                cl.worst = far;
                cl.worst_i = pick_i;
                victim = pick;
            }
            else
            {
                const uint32_t limit = lvl == 0 ? m_m * 3 : m_m * 2;
                if (cl.cap >= limit) continue;
                ++cl.cap;
                m_bytes += sizeof(uint32_t);
                link(c, n, lvl, d);
                link(n, c, lvl, d);
                continue;
            }
        }
        // The victim loses its link back to the candidate, whose link to the victim becomes its link to `n`.
        {
            const auto& vl = m_nodes[victim].layers[lvl].links;
            for (uint32_t j = 0; j < vl.size(); ++j)
                if (vl[j] == c)
                {
                    drop_link(victim, lvl, j);
                    break;
                }
        }
        layer& cl2 = m_nodes[c].layers[lvl];
        cl2.links[cl2.worst_i] = n;
        rescan_worst(c, lvl);
        link(n, c, lvl, d);
    }
}

uint32_t vset_graph::insert(const float* v, uint32_t ef)
{
    const uint32_t lvl = draw_level();
    const uint32_t n = new_slot();
    node& x = m_nodes[n];
    x.id = ++m_last_id;
    x.l2 = 1;
    x.range = 0;
    x.level = lvl;
    x.live = true;
    x.prev = x.next = nil;
    x.layers.assign(lvl + 1, layer{});
    for (uint32_t l = 0; l <= lvl; ++l)
    {
        x.layers[l].cap = l == 0 ? m_m * 2 : m_m;
        x.layers[l].links.reserve(x.layers[l].cap);
    }
    // Its codes: the normalized vector, or its int8 or bits.
    if (m_quant == vec_quant::none)
    {
        float* f = m_f32.data() + size_t{n} * m_dim;
        std::memcpy(f, v, size_t{m_dim} * 4);
        normalize_ref(f, m_dim, x.l2);
    }
    else
    {
        std::vector<float> f(v, v + m_dim);
        normalize_ref(f.data(), m_dim, x.l2);
        if (m_quant == vec_quant::int8) quantize_q8(f.data(), m_q8.data() + size_t{n} * m_dim, m_dim, x.range);
        else quantize_bits(f.data(), m_bits.data() + size_t{n} * ((m_dim + 63) / 64), m_dim);
    }
    m_bytes += node_bytes(x);

    if (m_entry != nil)
    {
        const ref q = ref_of(n);
        uint32_t ep = descend(q, lvl);
        queue cands;
        for (int lc = static_cast<int>(std::min(lvl, m_top)); lc >= 0; --lc)
        {
            const uint32_t l = static_cast<uint32_t>(lc);
            layer_search(q, ep, ef, l, cands, nullptr, 0);
            if (cands.count() > 0) ep = cands.node_at(0);
            select(cands, n, l, m_m, 0);
            if (l == 0 && m_nodes[n].layers[0].links.size() < m_m / 2)
            {
                select(cands, n, 0, m_m, 1);
                if (m_nodes[n].layers[0].links.size() < m_m / 4) select(cands, n, 0, m_m / 4, 2);
            }
        }
    }
    if (m_entry == nil || lvl > m_top)
    {
        m_entry = n;
        m_top = lvl;
    }
    node& y = m_nodes[n];
    y.next = m_head;
    if (m_head != nil) m_nodes[m_head].prev = n;
    m_head = n;
    ++m_count;
    return n;
}

// The nodes a deletion took a link from, paired up again: each pair scored by its closeness and by how poor the
// pairs it rules out would have been, the best pairs linked first; a node left over takes a link from the others or,
// failing that, from a search of the graph.
void vset_graph::relink(const std::vector<uint32_t>& nodes, uint32_t lvl)
{
    const size_t cnt = nodes.size();
    if (cnt == 0) return;
    std::vector<float> d(cnt * cnt, 0), avg(cnt, 0), score(cnt * cnt, -1);
    for (size_t i = 0; i < cnt; ++i)
        for (size_t j = i + 1; j < cnt; ++j) d[i * cnt + j] = d[j * cnt + i] = distance(nodes[i], nodes[j]);
    for (size_t i = 0; i < cnt; ++i)
    {
        float s = 0;
        for (size_t j = 0; j < cnt; ++j)
            if (i != j) s += d[i * cnt + j];
        avg[i] = cnt > 1 ? s / static_cast<float>(cnt - 1) : 0;
    }
    const auto has_room = [&](uint32_t x) {
        const layer& l = m_nodes[x].layers[lvl];
        return l.links.size() < l.cap;
    };
    const auto linked = [&](uint32_t a, uint32_t b) {
        const auto& l = m_nodes[a].layers[lvl].links;
        return std::find(l.begin(), l.end(), b) != l.end();
    };
    for (size_t i = 0; i < cnt; ++i)
        for (size_t j = 0; j < cnt; ++j)
        {
            if (i == j || linked(nodes[i], nodes[j])) continue;
            const float dij = d[i * cnt + j];
            float ai = 0, aj = 0;
            if (cnt > 2)
            {
                ai = (avg[i] * static_cast<float>(cnt - 1) - dij) / static_cast<float>(cnt - 2);
                aj = (avg[j] * static_cast<float>(cnt - 1) - dij) / static_cast<float>(cnt - 2);
            }
            score[i * cnt + j] = 0.7f * (2 - dij) + 0.3f * ((ai + aj) / 2);
        }
    std::vector<uint8_t> used(cnt, 0);
    for (;;)
    {
        float best = -1;
        size_t bi = cnt, bj = cnt;
        for (size_t i = 0; i < cnt; ++i)
        {
            if (used[i] || !has_room(nodes[i])) continue;
            for (size_t j = 0; j < cnt; ++j)
            {
                if (i == j || used[j]) continue;
                const float s = score[i * cnt + j];
                if (s < 0) continue;
                if (s > best && has_room(nodes[j]))
                {
                    best = s;
                    bi = i;
                    bj = j;
                }
            }
        }
        if (bi == cnt) break;
        const float dij = d[bi * cnt + bj];
        link(nodes[bi], nodes[bj], lvl, dij);
        link(nodes[bj], nodes[bi], lvl, dij);
        used[bi] = used[bj] = 1;
    }
    for (size_t i = 0; i < cnt; ++i)
    {
        const uint32_t x = nodes[i];
        if (used[i] || !has_room(x)) continue;
        queue local;
        local.reset(static_cast<uint32_t>(cnt));
        for (size_t j = 0; j < cnt; ++j)
            if (j != i && has_room(nodes[j])) local.push(nodes[j], d[i * cnt + j]);
        const uint32_t want = static_cast<uint32_t>(m_nodes[x].layers[lvl].links.size() + 1);
        if (local.count() > 0) select(local, x, lvl, want, 1);
        if (m_nodes[x].layers[lvl].links.size() == want || m_entry == nil) continue;
        const ref q = ref_of(x);
        const uint32_t ep = descend(q, lvl);
        queue wide;
        layer_search(q, ep, ef_repair, lvl, wide, nullptr, 0);
        select(wide, x, lvl, want, m_nodes[x].layers[lvl].links.size() > m_m / 2 ? 1 : 2);
    }
}

void vset_graph::remove(uint32_t n)
{
    node& x = m_nodes[n];
    std::vector<std::vector<uint32_t>> former(x.level + 1);
    for (uint32_t l = 0; l <= x.level; ++l)
    {
        former[l] = x.layers[l].links;
        for (const uint32_t o : former[l])
        {
            const auto& ol = m_nodes[o].layers[l].links;
            for (uint32_t j = 0; j < ol.size(); ++j)
                if (ol[j] == n)
                {
                    drop_link(o, l, j);
                    break;
                }
        }
    }
    if (x.prev != nil) m_nodes[x.prev].next = x.next;
    else m_head = x.next;
    if (x.next != nil) m_nodes[x.next].prev = x.prev;
    --m_count;
    if (n == m_entry)
    {
        m_entry = nil;
        m_top = 0;
        for (int l = static_cast<int>(x.level); l >= 0; --l)
            if (!former[static_cast<size_t>(l)].empty())
            {
                m_entry = former[static_cast<size_t>(l)][0];
                break;
            }
        if (m_entry == nil)
        {
            uint32_t top = 0;
            for (uint32_t c = m_head; c != nil; c = m_nodes[c].next)
                if (m_nodes[c].level >= top)
                {
                    top = m_nodes[c].level;
                    m_entry = c;
                }
        }
        if (m_entry != nil) m_top = m_nodes[m_entry].level;
    }
    m_bytes -= node_bytes(x);
    x.live = false;
    x.prev = x.next = nil;
    x.layers.clear();
    x.layers.shrink_to_fit();
    m_free.push_back(n);
    for (uint32_t l = 0; l < former.size(); ++l) relink(former[l], l);
}

void vset_graph::search(const query& q, uint32_t k, std::vector<hit>& out, const gate* g, uint32_t effort) const
{
    out.clear();
    if (m_entry == nil || k == 0) return;
    const ref r = ref_of(q);
    const uint32_t ep = descend(r, 0);
    queue res;
    layer_search(r, ep, k, 0, res, g, effort);
    const uint32_t found = std::min(k, res.count());
    out.reserve(found);
    for (uint32_t i = 0; i < found; ++i) out.push_back({res.node_at(i), res.dist_at(i)});
}

void vset_graph::scan(const query& q, uint32_t k, std::vector<hit>& out, const gate* g) const
{
    out.clear();
    if (k == 0) return;
    const ref r = ref_of(q);
    queue res;
    res.reset(k);
    for (uint32_t c = m_head; c != nil; c = m_nodes[c].next)
    {
        if (g && !g->keep(g->ctx, c)) continue;
        res.push(c, dist(r, c));
    }
    const uint32_t found = std::min(k, res.count());
    out.reserve(found);
    for (uint32_t i = 0; i < found; ++i) out.push_back({res.node_at(i), res.dist_at(i)});
}

uint32_t vset_graph::random_node(uint64_t& rng) const
{
    if (m_entry == nil) return nil;
    uint32_t cur = m_entry;
    // Down from the top by random links, then about 3·log2(N) random steps on level 0 (one more, half the time,
    // so two nodes are not visited in a fixed alternation).
    for (uint32_t l = m_top; l > 0; --l)
    {
        const node& x = m_nodes[cur];
        if (x.level < l || x.layers[l].links.empty()) continue;
        cur = x.layers[l].links[splitmix(rng) % x.layers[l].links.size()];
    }
    uint32_t steps = static_cast<uint32_t>(std::log2(static_cast<double>(m_count) + 1) * 3);
    steps += static_cast<uint32_t>(splitmix(rng) & 1);
    for (uint32_t i = 0; i < steps; ++i)
    {
        const auto& l0 = m_nodes[cur].layers[0].links;
        if (l0.empty()) break;
        cur = l0[splitmix(rng) % l0.size()];
    }
    return cur;
}

// ─── the serial form ────────────────────────────────────────────────────────

namespace
{

template <class T>
void put(std::string& out, T v)
{
    char b[sizeof(T)];
    std::memcpy(b, &v, sizeof(T));
    out.append(b, sizeof(T));
}

template <class T>
bool get(std::string_view& in, T& v)
{
    if (in.size() < sizeof(T)) return false;
    std::memcpy(&v, in.data(), sizeof(T));
    in.remove_prefix(sizeof(T));
    return true;
}

}   // namespace

void vset_graph::write(std::string& out) const
{
    put<uint8_t>(out, 1);
    put<uint32_t>(out, m_dim);
    put<uint8_t>(out, static_cast<uint8_t>(m_quant));
    put<uint32_t>(out, m_m);
    put<uint64_t>(out, m_rng);
    put<uint64_t>(out, m_last_id);
    put<uint32_t>(out, m_top);
    put<uint32_t>(out, m_entry);
    put<uint32_t>(out, m_head);
    put<uint64_t>(out, m_count);
    put<uint32_t>(out, static_cast<uint32_t>(m_nodes.size()));
    for (uint32_t s = 0; s < m_nodes.size(); ++s)
    {
        const node& x = m_nodes[s];
        put<uint8_t>(out, x.live ? 1 : 0);
        if (!x.live) continue;
        put<uint64_t>(out, x.id);
        put<float>(out, x.l2);
        put<float>(out, x.range);
        put<uint32_t>(out, x.prev);
        put<uint32_t>(out, x.next);
        put<uint32_t>(out, x.level);
        out.append(code(s));
        for (const layer& l : x.layers)
        {
            put<uint32_t>(out, l.cap);
            put<float>(out, l.worst);
            put<uint32_t>(out, l.worst_i);
            put<uint32_t>(out, static_cast<uint32_t>(l.links.size()));
            for (const uint32_t o : l.links) put<uint32_t>(out, o);
        }
    }
    put<uint32_t>(out, static_cast<uint32_t>(m_free.size()));
    for (const uint32_t f : m_free) put<uint32_t>(out, f);
}

bool vset_graph::read(std::string_view& in)
{
    uint8_t ver = 0, q = 0;
    uint32_t slots = 0;
    uint64_t count = 0;
    if (!get(in, ver) || ver != 1 || !get(in, m_dim) || !get(in, q) || !get(in, m_m) || !get(in, m_rng) ||
        !get(in, m_last_id) || !get(in, m_top) || !get(in, m_entry) || !get(in, m_head) || !get(in, count) ||
        !get(in, slots))
        return false;
    if (m_dim == 0 || m_dim > 65536 || q > 2 || m_m < min_m || m_m > max_m) return false;
    m_quant = static_cast<vec_quant>(q);
    // Every slot takes at least a byte: more slots than bytes left is no graph.
    if (slots > in.size()) return false;
    m_nodes.assign(slots, node{});
    m_seen.assign(slots, 0);
    m_f32.clear();
    m_q8.clear();
    m_bits.clear();
    const size_t cb = code_bytes();
    switch (m_quant)
    {
        case vec_quant::none: m_f32.resize(size_t{slots} * m_dim); break;
        case vec_quant::int8: m_q8.resize(size_t{slots} * m_dim); break;
        default: m_bits.resize(size_t{slots} * ((m_dim + 63) / 64)); break;
    }
    size_t live = 0;
    m_bytes = 0;
    for (uint32_t s = 0; s < slots; ++s)
    {
        node& x = m_nodes[s];
        uint8_t lv = 0;
        if (!get(in, lv) || lv > 1) return false;
        if (!lv) continue;
        x.live = true;
        ++live;
        if (!get(in, x.id) || !get(in, x.l2) || !get(in, x.range) || !get(in, x.prev) || !get(in, x.next) ||
            !get(in, x.level) || x.level >= level_cap || in.size() < cb)
            return false;
        char* dst = m_quant == vec_quant::none   ? reinterpret_cast<char*>(m_f32.data() + size_t{s} * m_dim)
                    : m_quant == vec_quant::int8 ? reinterpret_cast<char*>(m_q8.data() + size_t{s} * m_dim)
                                                 : reinterpret_cast<char*>(m_bits.data() + size_t{s} * ((m_dim + 63) / 64));
        std::memcpy(dst, in.data(), cb);
        in.remove_prefix(cb);
        x.layers.resize(x.level + 1);
        for (uint32_t l = 0; l <= x.level; ++l)
        {
            layer& y = x.layers[l];
            uint32_t nl = 0;
            const uint32_t limit = l == 0 ? m_m * 3 : m_m * 2;
            if (!get(in, y.cap) || !get(in, y.worst) || !get(in, y.worst_i) || !get(in, nl) || y.cap > limit ||
                nl > y.cap || (nl > 0 && y.worst_i >= nl) || (nl == 0 && y.worst_i != 0) ||
                in.size() / sizeof(uint32_t) < nl)
                return false;
            y.links.reserve(y.cap);
            for (uint32_t i = 0; i < nl; ++i)
            {
                uint32_t o = 0;
                get(in, o);
                if (o >= slots || o == s) return false;
                y.links.push_back(o);
            }
        }
        m_bytes += node_bytes(x);
    }
    uint32_t nfree = 0;
    if (!get(in, nfree) || nfree != slots - live || in.size() / sizeof(uint32_t) < nfree) return false;
    m_free.resize(nfree);
    std::vector<uint8_t> freed(slots, 0);
    for (uint32_t& f : m_free)
    {
        get(in, f);
        if (f >= slots || m_nodes[f].live || freed[f]) return false;
        freed[f] = 1;
    }
    if (live != count) return false;
    m_count = live;
    // Every link leads to a live node that has the level; the list holds every live node once; the entry is the top.
    for (uint32_t s = 0; s < slots; ++s)
    {
        const node& x = m_nodes[s];
        if (!x.live) continue;
        for (uint32_t l = 0; l <= x.level; ++l)
            for (const uint32_t o : x.layers[l].links)
                if (!m_nodes[o].live || m_nodes[o].level < l) return false;
    }
    size_t walked = 0;
    uint32_t prev = nil;
    for (uint32_t c = m_head; c != nil; c = m_nodes[c].next)
    {
        if (c >= slots || !m_nodes[c].live || m_nodes[c].prev != prev || ++walked > live) return false;
        prev = c;
    }
    if (walked != live) return false;
    if (live == 0) return m_entry == nil && m_head == nil;
    if (m_entry >= slots || !m_nodes[m_entry].live || m_nodes[m_entry].level != m_top) return false;
    for (uint32_t s = 0; s < slots; ++s)
        if (m_nodes[s].live && m_nodes[s].level > m_top) return false;
    return true;
}

}   // namespace socketley::search
