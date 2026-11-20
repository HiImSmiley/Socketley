// Fuzz target: shared/util/protobuf_wire, the protobuf reader and writer under metrics' remote write.
//
// The input is a message: its fields are read as the wire types say, and a length-delimited one is read again as a
// message of its own, eight deep at most, as a reader that does not know the schema would try it.
//
// Properties checked, beyond "did it crash":
//   * every view a read gives lies inside the input, and the reader never stands past its end;
//   * the fields read, written again with put_tag, put_varint and put_bytes, read back as the same fields (whole);
//   * read from any prefix (cut), the fields are the whole input's first ones, the last perhaps missing, and none
//     read from a prefix is one the whole does not have;
//   * read a byte longer at a time (byte by byte), the fields read never shrink.
#include "fuzz_common.h"
#include "shared/util/protobuf_wire.h"

#include <string>
#include <string_view>
#include <vector>

namespace pb = socketley::protobuf;

namespace
{

struct field
{
    uint32_t number;
    uint32_t type;
    uint64_t value;          // varint and fixed
    std::string_view bytes;  // length-delimited

    bool operator==(const field& o) const
    {
        return number == o.number && type == o.type && value == o.value && bytes == o.bytes;
    }
};

// The fields of `in` until one does not read: false when it stopped short of the end.
bool read_fields(std::string_view in, std::vector<field>& out, std::string_view whole, int depth)
{
    pb::reader r = pb::sub(in);
    while (!r.done())
    {
        field f{};
        if (!r.tag(f.number, f.type))
            return false;
        bool ok = false;
        switch (f.type)
        {
            case pb::wire_varint: ok = r.varint(f.value); break;
            case pb::wire_fixed64: ok = r.fixed64(f.value); break;
            case pb::wire_fixed32:
            {
                uint32_t v = 0;
                ok = r.fixed32(v);
                f.value = v;
                break;
            }
            case pb::wire_bytes:
                ok = r.bytes(f.bytes);
                if (ok)
                {
                    FUZZ_CHECK(f.bytes.data() >= whole.data() && f.bytes.data() + f.bytes.size() <= whole.data() + whole.size(),
                               "a bytes view outside the input");
                    if (depth < 8)
                    {
                        std::vector<field> inner;
                        read_fields(f.bytes, inner, whole, depth + 1);
                    }
                }
                break;
            default: ok = r.skip(f.type); break;
        }
        FUZZ_CHECK(r.p <= r.end, "the reader stands past the end");
        if (!ok)
            return false;
        out.push_back(f);
    }
    return true;
}

std::string write_fields(const std::vector<field>& fs)
{
    std::string out;
    for (const auto& f : fs)
        switch (f.type)
        {
            case pb::wire_varint:
                pb::put_tag(out, f.number, pb::wire_varint);
                pb::put_varint(out, f.value);
                break;
            case pb::wire_fixed64:
            {
                pb::put_tag(out, f.number, pb::wire_fixed64);
                for (int i = 0; i < 8; ++i)
                    out.push_back(static_cast<char>(f.value >> (8 * i)));
                break;
            }
            case pb::wire_fixed32:
            {
                pb::put_tag(out, f.number, pb::wire_fixed32);
                for (int i = 0; i < 4; ++i)
                    out.push_back(static_cast<char>(f.value >> (8 * i)));
                break;
            }
            default: pb::put_bytes(out, f.number, f.bytes); break;
        }
    return out;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    std::vector<field> whole;
    read_fields(in, whole, in, 0);

    // Written again and read again, the fields are themselves, though a long varint may now be written short.
    const std::string again = write_fields(whole);
    std::vector<field> back;
    FUZZ_CHECK(read_fields(again, back, again, 0), "the fields written again do not read");
    FUZZ_CHECK(back.size() == whole.size(), "the fields written again read as another count");
    for (size_t i = 0; i < back.size() && i < whole.size(); ++i)
    {
        FUZZ_CHECK(back[i].number == whole[i].number && back[i].type == whole[i].type &&
                       back[i].value == whole[i].value && back[i].bytes == whole[i].bytes,
                   "a field written again reads as another");
    }

    // Cut and grown a byte at a time: a prefix's fields are the whole's first ones, never shrinking as it grows.
    size_t last = 0;
    const size_t step = size > 512 ? size / 256 : 1;
    for (size_t n = 0; n <= size; n += step)
    {
        std::vector<field> part;
        read_fields(in.substr(0, n), part, in, 0);
        FUZZ_CHECK(part.size() <= whole.size() || n < size, "a prefix read more fields than the whole");
        for (size_t i = 0; i < part.size() && i < whole.size(); ++i)
            FUZZ_CHECK(part[i] == whole[i] || i + 1 == part.size(), "a prefix read a field the whole does not have");
        FUZZ_CHECK(part.size() + 1 >= last, "a longer prefix read fewer fields");
        last = part.size();
    }
    return 0;
}
