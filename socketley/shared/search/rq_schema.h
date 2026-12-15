#pragma once
// The schema of an index of the Redis Query Engine's kind (FT.CREATE): its fields by identifier (a hash field, or a
// JSONPath over a JSON document) and attribute name, each of a type with its options, and what the index as a whole
// was made with (prefixes, stop words, language, scores and payloads read from the documents).
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::search::rq
{

enum class ftype : uint8_t { text, tag, numeric, geo, vector, geoshape };

// A VECTOR field's algorithm and attributes, as FT.CREATE named them.
struct vec_def
{
    std::string algo;    // FLAT, HNSW or SVS-VAMANA, upper case
    std::string type;    // FLOAT32, FLOAT64, FLOAT16, BFLOAT16, INT8, UINT8
    uint32_t dim{0};
    std::string metric;  // L2, IP, COSINE
    // Every attribute as written (upper-case names), for FT.INFO.
    std::vector<std::pair<std::string, std::string>> attrs;
    // The bytes one element of a blob takes.
    uint32_t elem_bytes() const;
};

struct field_def
{
    std::string path;   // identifier: the hash field, or the JSONPath
    std::string name;   // attribute: what queries name it by
    ftype type{ftype::text};
    double weight{1.0};
    bool sortable{false}, unf{false}, nostem{false}, noindex{false}, suffixtrie{false};
    bool indexmissing{false}, indexempty{false}, casesensitive{false};
    std::string phonetic;   // the matcher, "dm:en" ...; empty when none
    char separator{','};
    bool geo_flat{false};   // GEOSHAPE COORD_SYSTEM FLAT (else SPHERICAL)
    vec_def vec;
    // The bit of a TEXT field in a term's field mask; -1 for the other types.
    int text_bit{-1};
    // The slot of a SORTABLE field in a document's sort vector; -1 when it has none.
    int sort_slot{-1};
};

enum class on_type : uint8_t { hash, json };

struct schema
{
    on_type on{on_type::hash};
    std::vector<std::string> prefixes;
    std::string filter;   // FILTER's expression, empty when none
    std::string language{"english"};
    std::string language_field, score_field, payload_field;
    double default_score{1.0};
    bool custom_stopwords{false};
    std::vector<std::string> stopwords;   // as given (custom), else the default list
    bool nooffsets{false}, nohl{false}, nofields{false}, nofreqs{false}, maxtextfields{false};
    bool skip_initial_scan{false}, temporary{false}, indexall{false};
    // The shortest word a PHONETIC field indexes a sound-alike code for (MIN_PHONETIC_TERM_LEN).
    uint32_t min_phonetic{3};
    int64_t temporary_secs{0};
    std::vector<field_def> fields;
    int sort_slots{0};

    const field_def* find(std::string_view name) const
    {
        for (const field_def& f : fields)
            if (f.name == name)
                return &f;
        return nullptr;
    }
    int index_of(std::string_view name) const
    {
        for (size_t i = 0; i < fields.size(); ++i)
            if (fields[i].name == name)
                return static_cast<int>(i);
        return -1;
    }
    bool is_stopword(std::string_view w) const
    {
        for (const std::string& s : stopwords)
            if (s == w)
                return true;
        return false;
    }
};

// Redis's default English stop words.
const std::vector<std::string>& default_stopwords();

}   // namespace socketley::search::rq
