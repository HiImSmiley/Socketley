#pragma once
// A hierarchical navigable small world graph over a segment's vectors (Malkov and Yashunin): each vector a node on
// layer 0 and, with falling chance, on layers above, linked to its nearest; a search walks down from the top layer's
// entry and keeps the `ef` nearest it meets on layer 0.  A filter is honoured while collecting -- a node it refuses is
// walked through but never kept -- and a small allowed set is searched exactly instead.
//
// Plan 8.3.8: the f32 vectors (f16 on disk where asked) stay in the file; the walk goes over their int8 codes,
// calibrated on the segment's vectors, or their sign bits, and the nearest it found are scored again from the f32
// read through the block cache.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "vectors.h"

namespace socketley::search
{

struct seg_file;

// A graph's vector as a caller reads it, and what keeps the page it stands in.
class vec_view
{
public:
    vec_view() = default;
    vec_view(std::span<const float> s, std::shared_ptr<const void> hold) : m_s(s), m_hold(std::move(hold)) {}
    const float* begin() const { return m_s.data(); }
    const float* end() const { return m_s.data() + m_s.size(); }
    size_t size() const { return m_s.size(); }
    bool empty() const { return m_s.empty(); }
    operator std::span<const float>() const { return m_s; }

private:
    std::span<const float> m_s;
    std::shared_ptr<const void> m_hold;
};

class hnsw
{
public:
    hnsw(size_t dim = 0, vec_metric m = vec_metric::cosine, size_t M = 16, size_t ef_construction = 128,
         uint64_t seed = 0x5eed);

    // How the graph keeps its vectors: what the walk goes over, and f16 in the file instead of f32.
    void set_form(vec_quant q, bool half)
    {
        m_quant = q;
        m_half = half;
    }
    vec_quant quant() const { return m_quant; }
    bool half() const { return m_half; }
    // The codes the walk goes over, calibrated on every vector added so far; a graph built calls it once at its end.
    void quantize();

    // `id` (a document's ordinal) with its vector, normalized first for cosine.
    void add(uint32_t id, std::span<const float> v);
    // The `k` nearest ids and their similarity, nearest first, of those `allow` takes (all where it is empty).
    std::vector<std::pair<uint32_t, float>> search(std::span<const float> q, size_t k, size_t ef,
                                                   const std::function<bool(uint32_t)>& allow = {}) const;
    // The same by comparing every vector `allow` takes, for a filter that leaves few.
    std::vector<std::pair<uint32_t, float>> search_exact(std::span<const float> q, size_t k,
                                                         const std::function<bool(uint32_t)>& allow = {}) const;

    size_t size() const { return m_ids.size(); }
    size_t dim() const { return m_dim; }
    vec_metric metric() const { return m_metric; }
    uint32_t id_at(size_t node) const { return m_ids[node]; }
    const std::vector<uint32_t>& ids() const { return m_ids; }
    // The node of `id`, or size() where it has none.
    size_t node_of(uint32_t id) const
    {
        for (size_t n = 0; n < m_ids.size(); ++n)
            if (m_ids[n] == id)
                return n;
        return m_ids.size();
    }
    // A node's f32 vector; empty where its page cannot be read.
    vec_view vector_at(size_t node) const;
    // Its f32 vectors are read from its file, not held.
    bool paged() const { return m_file != nullptr; }
    size_t memory() const;

    void write(std::string& out) const;
    // `in` as write() made it.  With `file`, the file `in` stands in at byte `base`, a quantized graph lets its f32
    // vectors go and reads them from there, page by page through the block cache under `kind`.
    bool read(std::string_view in, std::shared_ptr<const seg_file> file = {}, uint64_t base = 0, uint32_t kind = 0);

private:
    using scored = std::pair<float, uint32_t>;   // similarity, node
    // A query as the walk compares it: normalized, and its codes where the walk goes over codes.
    struct prepared
    {
        std::span<const float> q;
        bool coded{false};
        int8_codes::prepared q8;
        float qq{0};
        float sum{0};   // binary: the query's values summed
    };
    prepared prepare(std::span<const float> qn, bool coded) const;
    std::vector<scored> layer(const prepared& p, uint32_t entry, size_t ef, int level,
                              const std::function<bool(uint32_t)>* allow) const;
    std::vector<uint32_t> select(const std::vector<scored>& near, size_t m) const;
    // The walk's similarity: from the codes where the query has them, from the f32 vectors otherwise.
    float sim(const prepared& p, uint32_t node) const;
    // From the f32 vectors, held or read.
    float exact(std::span<const float> qn, uint32_t node) const;
    // The best `k` of the first `window` of `near` (nearest first by codes) scored again from the f32 vectors.
    std::vector<std::pair<uint32_t, float>> rescore(std::span<const float> qn, std::vector<scored> near, size_t window,
                                                    size_t k) const;
    // How many the codes choose for the f32 to order: sign bits tell near from far coarsely, so three times as many
    // (Elasticsearch's oversampling for its bbq).
    size_t oversample() const { return m_quant == vec_quant::binary ? 3 : 1; }
    std::span<const float> held_at(size_t node) const { return {m_vecs.data() + node * m_dim, m_dim}; }
    size_t rows_per_page() const;
    std::shared_ptr<const std::vector<float>> page(size_t p) const;

    size_t m_dim;
    vec_metric m_metric;
    size_t m_M, m_M0, m_efc;
    double m_ml;
    std::mt19937_64 m_rng;
    std::vector<uint32_t> m_ids;
    std::vector<float> m_vecs;
    std::vector<std::vector<std::vector<uint32_t>>> m_links;   // per node, per level its neighbours
    int64_t m_entry{-1};
    int m_top{-1};

    vec_quant m_quant{vec_quant::none};
    bool m_half{false};
    bool m_coded{false};       // the codes are made (quantize ran)
    int8_codes m_q8;
    std::vector<float> m_sq;   // l2: each node's squared length from its codes
    std::vector<uint64_t> m_bits;
    size_t m_words{0};         // sign words per node

    // A paged graph's file, where its vectors start and each page's CRC32C.
    std::shared_ptr<const seg_file> m_file;
    uint32_t m_kind{0};
    uint64_t m_vec_at{0};
    std::vector<uint32_t> m_page_crc;
};

}   // namespace socketley::search
