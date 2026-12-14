#pragma once
// The graph of a Redis 8 vector set: an HNSW (Malkov and Yashunin) that takes nodes out as well as in, its vectors
// normalized and kept as f32, as int8 scaled per vector (each by its own greatest magnitude) or as sign bits, and its
// distances computed as Redis's vector sets compute them (1 - cosine, 0..2), to the last bit, so the scores a client
// reads are the reference's.  hnsw.h's graph serves a search segment, built once and read many times; this one is
// changed element by element, so a deleted node's neighbours are linked to each other again, and its levels are drawn
// from a generator the graph carries (and writes out), so a follower applying the same commands builds the same graph.
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "vectors.h"

namespace socketley::search
{

class vset_graph
{
public:
    static constexpr uint32_t nil = 0xffffffffu;
    static constexpr uint32_t level_cap = 16;   // a node's levels are 0..15
    static constexpr uint32_t min_m = 4, max_m = 4096;

    vset_graph(uint32_t dim, vec_quant q, uint32_t m, uint64_t seed);

    uint32_t dim() const { return m_dim; }
    vec_quant quant() const { return m_quant; }
    uint32_t m() const { return m_m; }
    size_t size() const { return m_count; }
    uint32_t top_level() const { return m_top; }
    uint64_t last_id() const { return m_last_id; }
    // The nodes newest first, as the reference lists them.
    uint32_t head() const { return m_head; }
    uint32_t next(uint32_t n) const { return m_nodes[n].next; }
    uint32_t level(uint32_t n) const { return m_nodes[n].level; }
    std::span<const uint32_t> links(uint32_t n, uint32_t lvl) const { return m_nodes[n].layers[lvl].links; }
    // A node's stored form: its bytes (f32, int8 or sign words), its length before normalizing and its int8 range.
    std::string_view code(uint32_t n) const;
    size_t code_bytes() const;
    float l2(uint32_t n) const { return m_nodes[n].l2; }
    float range(uint32_t n) const { return m_nodes[n].range; }
    // Slots a node may stand in (live or free), for tables indexed by node.
    size_t slots() const { return m_nodes.size(); }
    bool live(uint32_t n) const { return n < m_nodes.size() && m_nodes[n].live; }

    // A vector made ready to compare with the nodes: normalized and coded as they are.
    struct query
    {
        std::vector<float> f;
        std::vector<int8_t> q8;
        std::vector<uint64_t> bits;
        float range{0};
    };
    void prepare(const float* v, query& q) const;
    // The vector a node holds, its int8 or bits decoded and its length restored (bits are ±1, not scaled).
    void vector_of(uint32_t n, float* out) const;

    // The distance of a query, or of two nodes, as 1 - their cosine (int8 clamped to 0..2, bits as Hamming * 2/dim).
    float distance(const query& q, uint32_t n) const;
    float distance(uint32_t a, uint32_t b) const;

    // Adds a vector, returning its node; `ef` the candidates gathered for its links.
    uint32_t insert(const float* v, uint32_t ef);
    void remove(uint32_t n);

    struct hit
    {
        uint32_t node;
        float dist;
    };
    // Whether a node may be returned, for a filtered search.
    struct gate
    {
        bool (*keep)(void* ctx, uint32_t node);
        void* ctx;
    };
    // The `k` nearest a walk of the graph finds, nearest first; with a gate, only nodes it keeps, the walk stopping
    // after `effort` nodes (0: no limit).
    void search(const query& q, uint32_t k, std::vector<hit>& out, const gate* g = nullptr, uint32_t effort = 0) const;
    // The same by comparing every node, newest first.
    void scan(const query& q, uint32_t k, std::vector<hit>& out, const gate* g = nullptr) const;
    // A node reached by a random walk from the entry point.
    uint32_t random_node(uint64_t& rng) const;

    size_t memory() const { return m_bytes; }
    void write(std::string& out) const;
    // A graph as write() made it, false (and the graph unusable) when the bytes are not one.
    bool read(std::string_view& in);

private:
    struct layer
    {
        std::vector<uint32_t> links;
        uint32_t cap{0};
        float worst{0};
        uint32_t worst_i{0};
    };
    struct node
    {
        uint64_t id{0};
        float l2{1};
        float range{0};
        uint32_t prev{nil}, next{nil};
        uint32_t level{0};
        bool live{false};
        std::vector<layer> layers;
    };
    // The reference's candidate list: a sorted array holding the `cap` nearest, ties ordered as it orders them.
    class queue
    {
    public:
        void reset(uint32_t cap)
        {
            m_cap = cap;
            m_n = 0;
            if (m_items.size() < cap) m_items.resize(cap);
        }
        uint32_t count() const { return m_n; }
        void push(uint32_t node, float d);
        uint32_t pop(float& d)
        {
            --m_n;
            d = m_items[m_n].dist;
            return m_items[m_n].node;
        }
        float worst() const;
        // The i-th nearest.
        uint32_t node_at(uint32_t i) const { return m_items[m_n - 1 - i].node; }
        float dist_at(uint32_t i) const { return m_items[m_n - 1 - i].dist; }

    private:
        std::vector<hit> m_items;   // farthest first
        uint32_t m_cap{0}, m_n{0};
    };

    // What a distance is taken from: a query's codes or a node's.
    struct ref
    {
        const float* f;
        const int8_t* q8;
        const uint64_t* bits;
        float range;
    };
    ref ref_of(const query& q) const { return {q.f.data(), q.q8.data(), q.bits.data(), q.range}; }
    ref ref_of(uint32_t n) const;
    float dist(const ref& a, uint32_t n) const;

    uint32_t draw_level();
    uint32_t new_slot();
    void layer_search(const ref& q, uint32_t entry, uint32_t ef, uint32_t lvl, queue& out, const gate* g,
                      uint32_t effort) const;
    uint32_t descend(const ref& q, uint32_t from_top_to) const;
    void select(const queue& cands, uint32_t n, uint32_t lvl, uint32_t want, int pressure);
    void link(uint32_t a, uint32_t b, uint32_t lvl, float d);
    void drop_link(uint32_t a, uint32_t lvl, uint32_t idx);
    void rescan_worst(uint32_t n, uint32_t lvl);
    void relink(const std::vector<uint32_t>& orphans, uint32_t lvl);
    size_t node_bytes(const node& x) const;

    uint32_t m_dim;
    vec_quant m_quant;
    uint32_t m_m;
    uint64_t m_rng;
    uint64_t m_last_id{0};
    uint32_t m_top{0};
    uint32_t m_entry{nil};
    uint32_t m_head{nil};
    size_t m_count{0};
    size_t m_bytes{0};
    std::vector<node> m_nodes;
    std::vector<uint32_t> m_free;
    // Each node's codes, at its slot: one of the three is used, by the graph's form.
    std::vector<float> m_f32;
    std::vector<int8_t> m_q8;
    std::vector<uint64_t> m_bits;

    // A walk's marks: a node is seen in this walk when its mark is the epoch.
    mutable std::vector<uint32_t> m_seen;
    mutable uint32_t m_epoch{0};
    mutable queue m_cand;
};

}   // namespace socketley::search
