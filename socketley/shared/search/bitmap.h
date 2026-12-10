#pragma once
// A set of 32-bit document numbers as Roaring keeps one: the numbers split by their top 16 bits into containers, a
// sorted array of the low halves while a container holds at most 4096 of them, 8 KiB of bits once it holds more.
// Filters, facet values, postings and deletions are sets of this kind, and the queries are their intersections.
// Serialized in Roaring's portable format (no run containers written; run containers read).
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::search
{

class bitmap
{
public:
    bitmap() = default;
    // From numbers in ascending order, duplicates allowed.
    static bitmap from_sorted(const uint32_t* v, size_t n);
    static bitmap from_sorted(const std::vector<uint32_t>& v) { return from_sorted(v.data(), v.size()); }
    // Every number in [lo, hi).
    static bitmap range(uint32_t lo, uint32_t hi);
    // The numbers whose bits are set in `words` (number k at bit k % 64 of word k / 64), with no list of them made.
    static bitmap from_words(const std::vector<uint64_t>& words);

    void add(uint32_t x);
    void remove(uint32_t x);
    bool contains(uint32_t x) const;
    uint64_t size() const;
    bool empty() const { return m_c.empty(); }
    void clear() { m_c.clear(); }
    uint32_t min() const;
    uint32_t max() const;

    bitmap operator&(const bitmap& o) const;
    bitmap operator|(const bitmap& o) const;
    bitmap operator-(const bitmap& o) const;
    bitmap& operator&=(const bitmap& o) { return *this = *this & o; }
    // In place: this set's containers are kept, or moved where o adds keys, never copied.
    bitmap& operator|=(const bitmap& o);
    bitmap& operator-=(const bitmap& o);
    bool operator==(const bitmap& o) const;
    // How many numbers this and `o` share, without making the set.
    uint64_t and_size(const bitmap& o) const;
    bool intersects(const bitmap& o) const;

    // Each number in ascending order, as fn(x) returning false to stop.
    template <typename F>
    void each(F&& fn) const
    {
        for (const container& c : m_c)
        {
            const uint32_t hi = uint32_t{c.key} << 16;
            if (!c.bits.empty())
            {
                for (size_t w = 0; w < 1024; ++w)
                    for (uint64_t word = c.bits[w]; word; word &= word - 1)
                        if (!fn(hi | static_cast<uint32_t>(w * 64 + static_cast<unsigned>(__builtin_ctzll(word)))))
                            return;
            }
            else
                for (const uint16_t lo : c.arr)
                    if (!fn(hi | lo))
                        return;
        }
    }
    std::vector<uint32_t> to_vector() const;
    // The numbers below n * 64 as bits of `words` (number k at bit k % 64 of word k / 64), the rest of them zero.
    void to_words(uint64_t* words, size_t n) const;
    // How many of the numbers below n * 64 have their bit set in `words`.
    uint64_t count_in(const uint64_t* words, size_t n) const;
    // The bits two runs of n words share.
    static uint64_t and_count_words(const uint64_t* a, const uint64_t* b, size_t n);

    // Roaring's portable serialization, and back; false for bytes that are not one, `out` then empty.
    void write(std::string& out) const;
    static bool read(std::string_view in, bitmap& out, size_t* used = nullptr);

    // Bytes held, for a budget.
    size_t memory() const;

private:
    struct container
    {
        uint16_t key{0};
        uint32_t card{0};
        std::vector<uint16_t> arr;   // sorted, when bits is empty
        std::vector<uint64_t> bits;  // 1024 words, when the container is dense
    };
    static constexpr uint32_t array_max = 4096;
    static void to_bits(container& c);
    static void to_array(container& c);
    static container and_of(const container& a, const container& b);
    static uint64_t and_count(const container& a, const container& b);
    static container or_of(const container& a, const container& b);
    static container andnot_of(const container& a, const container& b);
    // `a` made a | b, a - b, where it is.
    static void or_into(container& a, const container& b);
    static void andnot_into(container& a, const container& b);
    static void settle(container& c);
    container* find(uint16_t key);
    const container* find(uint16_t key) const;
    std::vector<container> m_c;   // sorted by key, none empty
};

}   // namespace socketley::search
