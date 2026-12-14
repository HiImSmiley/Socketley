#pragma once
// The little-endian fields the probabilistic types write themselves in, and a bounds-checked reader of them.
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

#include "../util/byte_codec.h"

namespace socketley::prob
{

inline void put_u8(std::string& out, uint8_t v) { out.push_back(static_cast<char>(v)); }
inline void put_u16(std::string& out, uint16_t v) { socketley::bytes::append16(out, v); }
inline void put_u32(std::string& out, uint32_t v) { socketley::bytes::append32(out, v); }
inline void put_u64(std::string& out, uint64_t v) { socketley::bytes::append64(out, v); }
inline void put_f64(std::string& out, double v)
{
    uint64_t u;
    std::memcpy(&u, &v, 8);
    put_u64(out, u);
}

struct wire_in
{
    std::string_view in;
    size_t at{0};
    bool ok{true};

    bool need(size_t n)
    {
        if (!ok || in.size() - at < n) ok = false;
        return ok;
    }
    uint8_t u8()
    {
        if (!need(1)) return 0;
        return static_cast<uint8_t>(in[at++]);
    }
    uint16_t u16()
    {
        if (!need(2)) return 0;
        const uint16_t v = socketley::bytes::load16(in.data() + at);
        at += 2;
        return v;
    }
    uint32_t u32()
    {
        if (!need(4)) return 0;
        const uint32_t v = socketley::bytes::load32(in.data() + at);
        at += 4;
        return v;
    }
    uint64_t u64()
    {
        if (!need(8)) return 0;
        const uint64_t v = socketley::bytes::load64(in.data() + at);
        at += 8;
        return v;
    }
    double f64()
    {
        const uint64_t u = u64();
        double v;
        std::memcpy(&v, &u, 8);
        return v;
    }
    // `n` raw bytes copied to `to`, false (and nothing copied) when fewer are left.
    bool raw(void* to, uint64_t n)
    {
        if (!ok || in.size() - at < n) return ok = false;
        if (n) std::memcpy(to, in.data() + at, static_cast<size_t>(n));
        at += static_cast<size_t>(n);
        return true;
    }
    size_t left() const { return in.size() - at; }
    bool done() const { return ok && at == in.size(); }
};

}   // namespace socketley::prob
