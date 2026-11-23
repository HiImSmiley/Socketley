// The consumer protocol's bytes a classic member of a KIP-848 group sends and is sent (ConsumerProtocolSubscription
// v0-3, ConsumerProtocolAssignment), read and written apart from the coordinator so a fuzzer reads them alone.
#include "stream_groups.h"

namespace socketley::stream
{

namespace
{
// The embedded protocol's fields, big-endian as Kafka's non-flexible messages are.
struct proto_reader
{
    std::string_view b;
    size_t at{0};
    bool ok{true};
    int16_t i16()
    {
        if (at + 2 > b.size())
            return ok = false, 0;
        const auto v = static_cast<int16_t>((static_cast<uint8_t>(b[at]) << 8) | static_cast<uint8_t>(b[at + 1]));
        at += 2;
        return v;
    }
    int32_t i32()
    {
        if (at + 4 > b.size())
            return ok = false, 0;
        uint32_t v = 0;
        for (int k = 0; k < 4; ++k)
            v = (v << 8) | static_cast<uint8_t>(b[at + k]);
        at += 4;
        return static_cast<int32_t>(v);
    }
    std::string str()
    {
        const int16_t n = i16();
        if (!ok || n < 0 || at + static_cast<size_t>(n) > b.size())
            return ok = false, std::string();
        std::string s(b.substr(at, static_cast<size_t>(n)));
        at += static_cast<size_t>(n);
        return s;
    }
    // An array's count, bounded by what is left so a forged one asks for nothing.
    int32_t count(size_t least_each)
    {
        const int32_t n = i32();
        if (!ok || n < -1 || (n > 0 && static_cast<size_t>(n) * least_each > b.size() - at))
            return ok = false, 0;
        return n;
    }
    bool parts(std::map<std::string, std::set<int32_t>>& out)
    {
        const int32_t nt = count(6);
        for (int32_t i = 0; ok && i < nt; ++i)
        {
            std::string t = str();
            const int32_t np = count(4);
            auto& set = out[t];
            for (int32_t j = 0; ok && j < np; ++j)
                set.insert(i32());
        }
        return ok;
    }
};

void put_i16(std::string& o, int16_t v)
{
    o += static_cast<char>((v >> 8) & 0xff);
    o += static_cast<char>(v & 0xff);
}
void put_i32(std::string& o, int32_t v)
{
    for (int k = 3; k >= 0; --k)
        o += static_cast<char>((static_cast<uint32_t>(v) >> (8 * k)) & 0xff);
}
}   // namespace

bool decode_subscription(std::string_view b, consumer_subscription& out)
{
    proto_reader r{b};
    const int16_t version = r.i16();
    if (!r.ok || version < 0)
        return false;
    const int32_t n = r.count(2);
    for (int32_t i = 0; r.ok && i < n; ++i)
        out.topics.push_back(r.str());
    const int32_t ud = r.i32();   // user data, skipped
    if (r.ok && ud > 0)
    {
        if (r.at + static_cast<size_t>(ud) > b.size())
            return false;
        r.at += static_cast<size_t>(ud);
    }
    if (r.ok && version >= 1 && r.at < b.size())
    {
        out.owned_given = r.parts(out.owned);
        if (!out.owned_given)
            return false;
    }
    return r.ok;
}

bool decode_assignment(std::string_view b, std::map<std::string, std::set<int32_t>>& out)
{
    if (b.empty())
        return true;
    proto_reader r{b};
    if (r.i16() < 0 || !r.ok)
        return false;
    return r.parts(out);
}

std::string encode_assignment(const std::map<std::string, std::set<int32_t>>& parts)
{
    std::string o;
    put_i16(o, 0);
    put_i32(o, static_cast<int32_t>(parts.size()));
    for (const auto& [name, ps] : parts)
    {
        put_i16(o, static_cast<int16_t>(name.size()));
        o += name;
        put_i32(o, static_cast<int32_t>(ps.size()));
        for (const int32_t p : ps)
            put_i32(o, p);
    }
    put_i32(o, -1);   // no user data
    return o;
}

}   // namespace socketley::stream
