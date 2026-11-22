#pragma once
// A hierarchical navigable small world graph over a segment's vectors (Malkov and Yashunin): each vector a node on
// layer 0 and, with falling chance, on layers above, linked to its nearest; a search walks down from the top layer's
// entry and keeps the `ef` nearest it meets on layer 0.  A filter is honoured while collecting -- a node it refuses is
// walked through but never kept -- and a small allowed set is searched exactly instead.
#include <cstddef>
#include <cstdint>
#include <functional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "vectors.h"

namespace socketley::search
{

class hnsw
{
public:
    hnsw(size_t dim = 0, vec_metric m = vec_metric::cosine, size_t M = 16, size_t ef_construction = 128,
         uint64_t seed = 0x5eed);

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
    std::span<const float> vector_at(size_t node) const { return {m_vecs.data() + node * m_dim, m_dim}; }

    void write(std::string& out) const;
    bool read(std::string_view in);

private:
    using scored = std::pair<float, uint32_t>;   // similarity, node
    std::vector<scored> layer(std::span<const float> q, uint32_t entry, size_t ef, int level,
                              const std::function<bool(uint32_t)>* allow) const;
    std::vector<uint32_t> select(const std::vector<scored>& near, size_t m) const;
    float sim(std::span<const float> q, uint32_t node) const;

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
};

}   // namespace socketley::search
