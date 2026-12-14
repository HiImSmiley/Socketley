#pragma once
// An index of the Redis Query Engine's kind in memory: documents by id in the order they were indexed (an update is a
// new id, its old one dead), TEXT fields as inverted lists of terms with their weighted frequencies, field masks and
// positions (stems and synonym groups beside the words), TAG fields as lists per tag, NUMERIC, GEO, GEOSHAPE and
// VECTOR fields by document; a dead document's records stay in the term and tag lists (and count in their document
// frequencies) until the collector clears them, as Redis's fork GC does. A query tree is run into hits, each with the
// tree of records that matched it, which the scorers turn into Redis's scores and explanations.
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "rq_query.h"
#include "rq_schema.h"

namespace socketley::search
{
class stemmer;
}

namespace socketley::search::rq
{

// A value as a sort vector or a row holds it.
struct value
{
    enum class kind : uint8_t { null, num, str, arr, map };
    kind k{kind::null};
    double n{0};
    std::string s;
    std::vector<value> a;   // arr: items; map: key, value, key, value...
    static value number(double d)
    {
        value v;
        v.k = kind::num;
        v.n = d;
        return v;
    }
    static value string(std::string x)
    {
        value v;
        v.k = kind::str;
        v.s = std::move(x);
        return v;
    }
};

// One field's values in a document as the index reads them.
struct field_input
{
    bool present{false};
    std::vector<std::string> strs;   // TEXT, TAG; GEO as "lon,lat"; VECTOR a blob; GEOSHAPE WKT
    std::vector<double> nums;        // NUMERIC; a JSON array of numbers for a VECTOR
    // A value of the wrong kind (a JSON number at a TEXT path...): the document fails with `bad`.
    std::string bad;
};

struct doc_input
{
    std::string key;
    double score{1.0};
    std::optional<std::string> payload;
    std::string language;
    std::vector<field_input> f;   // by schema field
};

// A record of a hit's tree.
struct rnode
{
    enum class kind : uint8_t { term, uni, inter, virt, wildcard, numeric, metric };
    kind k{kind::virt};
    float freq{0};
    double weight{1.0};
    uint32_t term{0};   // the query's term table
    uint32_t kid0{0}, nkids{0};
    double metric{0};
};

struct hit
{
    uint64_t id{0};
    std::string key;
    double docscore{1.0};
    uint32_t len{0};
    float maxfreq{0};
    uint32_t slop{1};
    uint32_t root{0};
    std::optional<std::string> payload;
    std::vector<value> sortv;     // the SORTABLE fields' values, by slot
    double dist{0};               // KNN / vector range distance
    bool has_dist{false};
};

struct partial
{
    uint64_t num_docs{0};
    double total_len{0};
    std::vector<std::string> terms;
    std::vector<uint64_t> df;
    std::vector<rnode> nodes;
    std::vector<uint32_t> kids;
    std::vector<hit> hits;
    uint32_t term_of(const std::string& t, uint64_t df);
};

struct run_options
{
    int slop{-1};
    bool inorder{false};
    std::vector<std::string> inkeys;     // empty: every document
    fmask infields;                      // INFIELDS
    bool has_infields{false};
    std::string language;
};

struct index_stats
{
    uint64_t num_docs{0}, max_doc_id{0}, num_terms{0}, num_records{0}, failures{0};
    double total_len{0};
    size_t inverted_bytes{0}, doc_bytes{0}, sortable_bytes{0}, tag_bytes{0}, text_bytes{0}, vector_bytes{0},
        offset_bytes{0}, geoshape_bytes{0};
    uint64_t blocks{0}, offsets{0};
};

class index
{
public:
    explicit index(schema s);
    ~index();

    const schema& spec() const { return m_s; }
    schema& spec_mut() { return m_s; }

    // The document indexed under `id` (an id higher than any before), the key's older one dead; false with `why`
    // where a value is not of its field's type, the document then not indexed (and an older one dead).
    bool put(const doc_input& d, uint64_t id, std::string& why);
    void remove(std::string_view key);
    bool has(std::string_view key) const { return m_by_key.count(std::string(key)) != 0; }
    uint64_t id_of(std::string_view key) const;
    // The dead documents' records cleared from the lists, as the collector does; how many documents were.
    size_t collect();
    // One share of a collector's cycle, which clears the documents dead when it began, a term's list at a time until
    // `stop` says so; whether the cycle is through.  A document that dies meanwhile waits for the next cycle.
    bool collect_step(const std::function<bool()>& stop);
    bool collecting() const;
    size_t dead() const { return m_dead; }
    // The live documents.
    size_t docs() const { return m_by_key.size(); }

    // The tree's hits with their records and what the scorers read; `why` a refusal (a vector of the wrong size...).
    bool run(const qnode& q, const run_options& o, partial& out, std::string& why) const;

    // A stem of `w` in the index's or `lang`'s language, as the query expander takes it.
    const socketley::search::stemmer* stemmer_for(std::string_view lang) const;

    index_stats stats() const;
    // The highest id a document was indexed under.
    uint64_t last_id() const;
    // The tags of a TAG field, as FT.TAGVALS lists them.
    std::vector<std::string> tag_values(int field) const;
    // Every term of the TEXT fields, stems ("+") and synonym groups ("~") included, and its document frequency.
    void each_term(const std::function<void(const std::string&, uint64_t)>& f) const;
    uint64_t term_df(const std::string& t) const;
    // A document's sort vector by key.
    const std::vector<value>* sortables(std::string_view key) const;
    // The synonym groups, by term.
    std::map<std::string, std::vector<std::string>>& synonyms() { return m_syn; }
    const std::map<std::string, std::vector<std::string>>& synonyms() const { return m_syn; }
    // Every document's key in id order.
    std::vector<std::string> keys() const;
    size_t memory() const;
    // What the index takes of the heap, its containers' nodes and slack included, as a memory limit counts it.
    size_t heap_bytes() const;

    struct impl;

private:
    schema m_s;
    std::unique_ptr<impl> m;
    std::unordered_map<std::string, uint64_t> m_by_key;
    std::map<std::string, std::vector<std::string>> m_syn;
    size_t m_dead{0};
};

// The record tree of a hit, as a list of the records that are terms (for the slop and highlighting).
void collect_terms(const partial& p, uint32_t node, std::vector<uint32_t>& out);

}   // namespace socketley::search::rq
