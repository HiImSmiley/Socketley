#pragma once
// CBOR (RFC 8949) as WebAuthn and COSE write it: definite lengths and no tags, read strictly, item by item, to a
// bounded depth, with every length held to the bytes that are left.
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace socketley::cbor
{

enum class major : uint8_t
{
    uint   = 0,
    nint   = 1,
    bytes  = 2,
    text   = 3,
    array  = 4,
    map    = 5,
    tag    = 6,
    simple = 7,
};

// The head of one item: its major type and its argument -- the value of an integer or a simple value, the length of a
// string, the count of an array or the pairs of a map.
struct head
{
    major    m{major::uint};
    uint64_t arg{0};
};

class reader
{
public:
    // How deep skip() follows arrays and maps, far past the three levels an attestation nests.
    static constexpr int max_depth = 16;

    explicit reader(std::string_view in) : m_in(in) {}

    // The next item's head, a string's bytes taken with it into `str`; false for an item not whole, of indefinite
    // length, with a reserved argument or a tag, or an array or map counting more items than bytes are left.
    bool next(head& h, std::string_view* str = nullptr);
    // The next item whole, whatever it holds, `depth` levels down at most.
    bool skip(int depth = max_depth);
    // The next item as an integer, of either sign, that fits in 64 bits.
    bool integer(int64_t& v);
    bool bytes(std::string_view& v);
    bool text(std::string_view& v);
    // The next item a map, and how many pairs it has.
    bool map(uint64_t& pairs);

    size_t pos() const { return m_pos; }
    size_t left() const { return m_in.size() - m_pos; }
    bool done() const { return m_pos == m_in.size(); }

private:
    std::string_view m_in;
    size_t m_pos{0};
};

}   // namespace socketley::cbor
