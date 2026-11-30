#pragma once
// A regular expression matched in time linear in the string: RE2's syntax against a whole string, as Prometheus anchors
// every label matcher, or POSIX's extended syntax searched for anywhere, as Sieve's :regex asks.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley
{

// A node of a compiled pattern's syntax tree, which the regex exports for what reads a pattern rather than runs it
// (the trigrams every match holds, a term dictionary walked by a pattern).
struct regex_node
{
    enum kind_t : uint8_t { empty, lit, cls, any, cat, alt, rep, cap, assertion };
    kind_t   kind{empty};
    uint32_t rune{0};     // a literal's code point
    bool     fold{false};   // a literal or class taking ASCII letters in either case
    bool     nl{true};      // `any` matching a newline
    int      min{0}, max{-1};   // a repetition's bounds, -1 for none
    bool     greedy{true};
    uint32_t idx{0};      // a class's, a group's or an assertion's number
    std::vector<uint32_t> kids;
};

class regex
{
public:
    enum class syntax : uint8_t { re2, posix_extended };

    // False with `why` set when the pattern is not syntax this engine reads, where `.` matches a newline in both,
    // `search` finds the leftmost match anywhere (group 0 spanning it) and `fold` takes ASCII letters in either case.
    bool compile(std::string_view pattern, std::string& why, syntax dialect = syntax::re2, bool search = false,
                 bool fold = false);

    bool matches(std::string_view s) const;
    // The byte offsets of each group of a match, begin and end per group, -1 for a group that took no part; `most`
    // bounds how many groups are tracked, which is what a match's cost grows with.
    bool matches(std::string_view s, std::vector<int>& groups, int most = -1) const;
    // The same search begun at byte `from` of `s`, its anchors and word boundaries still reading the whole of `s`
    // (a search compiled with `search`).
    bool matches_from(std::string_view s, size_t from, std::vector<int>& groups, int most = -1) const;

    // What one byte of a string can cost at most, in instructions, which with the groups tracked bounds a match.
    size_t program_size() const { return m_prog.size(); }

    // Groups including the whole match, group 0.
    int  group_count() const { return m_groups; }
    int  group_named(std::string_view name) const;
    bool matches_empty() const { return m_matches_empty; }

    // The syntax tree as parsed: its nodes, the root's index, and the classes' ranges (code point pairs, inclusive).
    const std::vector<regex_node>& ast() const { return m_nodes; }
    uint32_t ast_root() const { return m_root; }
    const std::vector<std::vector<std::pair<uint32_t, uint32_t>>>& classes() const { return m_classes; }

    struct inst
    {
        uint8_t  op{0};
        uint32_t x{0};
        uint32_t y{0};
    };

private:
    enum class shape : uint8_t { program, literal, anything, nonempty, prefix, suffix, contains, literals };

    bool run(std::string_view s, int* groups, int ngroups, size_t from = 0) const;
    bool fast(std::string_view s) const;

    shape m_shape{shape::program};
    std::string m_lit;
    std::vector<std::string> m_lits;
    std::vector<inst> m_prog;
    std::vector<std::vector<std::pair<uint32_t, uint32_t>>> m_classes;
    std::vector<std::string> m_names;   // by group index, empty for an unnamed one
    std::vector<regex_node> m_nodes;
    uint32_t m_root{0};
    int m_groups{1};
    bool m_matches_empty{false};
    bool m_search{false};

    // The thread lists of one match, kept so a match allocates nothing once it has run once.
    struct scratch
    {
        std::vector<uint32_t> dense, sparse;
        std::vector<int> caps;
        uint32_t n{0};
    };
    mutable scratch m_lists[2];
    mutable std::vector<int> m_cur;
    mutable std::vector<uint64_t> m_stack;
};

}   // namespace socketley
