#pragma once
// A finite state transducer from byte strings to numbers: the keys of a set, added in ascending order, become a
// minimal acyclic automaton whose shared prefixes and suffixes are stored once, and each key's number is the sum of
// the outputs along its path.  A term dictionary as Lucene and the fst crate keep one: the lookup of a word, the
// words of a range, and the words an automaton accepts (a prefix, a typo budget) walk it without unpacking it.
//
// The bytes are what fst_builder::finish() returns, read in place by fst_reader; a reader checks every offset it
// follows, so damaged bytes give no keys rather than a read past the end, and a walk ends after a million descents
// more than the keys it gave took, so paths of shared damaged nodes that lead to no key cannot hold it.
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace socketley::search
{

class fst_builder
{
public:
    fst_builder();
    ~fst_builder();
    fst_builder(const fst_builder&) = delete;
    fst_builder& operator=(const fst_builder&) = delete;

    // False where `key` is not after the key before it.
    bool add(std::string_view key, uint64_t value);
    // The transducer's bytes; the builder is spent.
    std::string finish();
    size_t size() const { return m_count; }

private:
    struct transition
    {
        uint8_t byte{0};
        uint64_t out{0};
        uint64_t target{0};
    };
    struct node
    {
        bool final{false};
        uint64_t final_out{0};
        std::vector<transition> next;
    };
    // The node written, or the one already written that is the same.
    uint64_t freeze(const node& n);
    void freeze_down_to(size_t depth);

    std::vector<node> m_open;   // the path of the last key, its nodes not yet written
    std::string m_last;
    std::string m_bytes;
    std::unordered_map<std::string, uint64_t> m_written;
    size_t m_count{0};
    bool m_done{false};
};

// What fst_reader::search walks the transducer with: a deterministic automaton over bytes.
class fst_automaton
{
public:
    virtual ~fst_automaton() = default;
    virtual int start() const = 0;
    // The state after `b`, or a negative one where nothing after can be accepted.
    virtual int step(int state, uint8_t b) const = 0;
    virtual bool accepts(int state) const = 0;
};

// Every key starting with `prefix`.
class fst_prefix final : public fst_automaton
{
public:
    explicit fst_prefix(std::string prefix) : m_p(std::move(prefix)) {}
    int start() const override { return 0; }
    int step(int s, uint8_t b) const override
    {
        if (static_cast<size_t>(s) >= m_p.size())
            return s;
        return static_cast<uint8_t>(m_p[static_cast<size_t>(s)]) == b ? s + 1 : -1;
    }
    bool accepts(int s) const override { return static_cast<size_t>(s) >= m_p.size(); }

private:
    std::string m_p;
};

class fst_reader
{
public:
    // Over `bytes`, which must outlive the reader; false where they are not a transducer's.
    bool open(std::string_view bytes);
    std::optional<uint64_t> get(std::string_view key) const;
    // The keys in [lo, hi) in order, as fn(key, value) until it returns false; an empty `hi` has no end.
    void range(std::string_view lo, std::string_view hi,
               const std::function<bool(std::string_view, uint64_t)>& fn) const;
    // The keys `a` accepts, in order, as fn(key, value) until it returns false.
    void search(const fst_automaton& a, const std::function<bool(std::string_view, uint64_t)>& fn) const;
    uint64_t size() const { return m_count; }

private:
    struct node
    {
        bool final{false};
        uint64_t final_out{0};
        uint32_t count{0};
        size_t trans{0};   // where its transitions start
        uint64_t start{0};
    };
    bool read_node(uint64_t at, node& n) const;
    // The `i`th transition of `n`: false where the bytes are damaged.
    bool read_transition(const node& n, uint32_t i, uint8_t& b, uint64_t& out, uint64_t& target, size_t& at) const;
    template <class Visit>
    void walk(uint64_t at, std::string& key, uint64_t sum, int depth, const Visit& visit, bool& go) const;

    std::string_view m_b;
    uint64_t m_root{0};
    uint64_t m_count{0};
};

}   // namespace socketley::search
