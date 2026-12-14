#pragma once
// RedisJSON's path language over a jtree document: the legacy dotted path (".a.b[0]", "a.b") and JSONPath ("$..a[?(@.x
// > 1)]") with names, unions, slices, wildcards, recursive descent and filters (comparisons, =~, in, nin, subsetof,
// anyof, noneof, size, empty, && || !), Jayway's functions (length() min() max() avg() sum() stddev() first() last()
// index() keys() concat() append()), the ~ of an object's keys and arithmetic between single values; a path is
// compiled once and evaluated to the values it names: references into the document where it names some, values made
// where it computes them.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "jtree.h"

namespace socketley::json
{

struct jexpr;

// Where a value sits: its parent and its place there (an array's index, an object's member index); none for the root.
struct jloc
{
    jnode* parent{nullptr};
    size_t at{0};
};

// One value a path names, with how to reach it from the root when asked for (keys and indexes, outermost first).
struct jhit
{
    jnode* v{nullptr};
    jloc loc;
    std::vector<std::pair<std::string, int64_t>> chain;   // a key, or ("", index)
};

class jpath
{
public:
    jpath();
    ~jpath();
    jpath(jpath&&) noexcept;
    jpath& operator=(jpath&&) noexcept;

    // The path in `text`; false with `err` RedisJSON's error for it.
    bool compile(std::string_view text, std::string& err);

    // A legacy path: its commands answer with one value and fail where it names none.
    bool legacy() const { return m_legacy; }
    // A path that computes (arithmetic, a function, ~): it names values made, not places in the document.
    bool computed() const { return m_computed; }
    // Keys and indexes only, each naming one place: what a value can be added at.
    bool is_static() const { return m_static; }
    // The path naming the parent of what this one names and the last step's key, for a static path ending in a key;
    // false otherwise.
    bool last_key(std::string& key) const;
    // Whether its last step names a key ("$.a", "$..a", "$['a','b']") and which, for adding one where it is missing.
    bool last_step_keys(std::vector<std::string>& keys) const;
    // Whether its last step is a single index, and which.
    bool last_index(int64_t& idx) const;
    bool is_root() const;
    const std::string& text() const { return m_text; }

    // The places it names in `root`, in RedisJSON's order; with `chains` each with its keys and indexes.
    void find(jnode& root, std::vector<jhit>& out, bool chains = false) const;
    // The places its last step is taken from: where a value it names would be added.
    void find_parents(jnode& root, std::vector<jhit>& out, bool chains = false) const;
    // The values it names: the places' values copied, or what it computes.
    void values(const jnode& root, std::vector<jnode>& out) const;

private:
    std::unique_ptr<jexpr> m_e;
    std::string m_text;
    bool m_legacy{false};
    bool m_computed{false};
    bool m_static{false};
};

}   // namespace socketley::json
