#pragma once
// The FILTER expressions of Redis 8's VSIM: arithmetic, comparison, logic and `in` over numbers, strings, tuples and
// the top-level fields of an element's JSON attributes (".year"), evaluated for each element a search meets.  Written
// from the module's documentation and its observed answers: precedence from `or` (lowest) through `and`, the
// comparisons and `in`, `+ -`, `* / %`, `**` (right-associative) to `!`/`not`; a field missing, nested or unreadable
// makes the whole expression false; strings compare as bytes, mixed operands as numbers.
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::search
{

class vset_filter
{
public:
    // `text` compiled, or null with `err_at` the offset the reference's refusal quotes the expression from.  The text
    // is read up to its first NUL, as the reference reads a C string.
    static std::unique_ptr<vset_filter> compile(std::string_view text, size_t& err_at);

    // Whether an element with these attributes passes.
    bool test(std::string_view json) const;

    // A value of the language: its own kinds, as the reference keeps them.
    enum class vk : uint8_t
    {
        num,
        str,
        tuple,
        sel,
        null,
        op,
    };
    struct val
    {
        vk k{vk::num};
        uint8_t op{0};
        double n{0};
        const char* p{nullptr};   // str, sel: the bytes; tuple: unused
        size_t len{0};            // str, sel: byte count; tuple: element count
        const val* items{nullptr};
    };

private:
    std::string m_text;
    std::vector<val> m_prog;
    // The literal tuples' elements, each tuple's run kept whole.
    std::deque<std::vector<val>> m_tuples;

    // What one test() reads from the JSON, kept between tests to spare allocations.
    mutable std::vector<val> m_stack;
    mutable std::deque<std::string> m_own;
    mutable std::deque<std::vector<val>> m_arrays;

    bool field(std::string_view json, std::string_view name, val& out) const;
    bool json_value(const char*& p, const char* end, unsigned depth, val& out) const;
};

}   // namespace socketley::search
