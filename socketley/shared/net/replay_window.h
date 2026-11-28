#pragma once
// Which sequence numbers of a stream of datagrams were taken already, for those within a window below the newest
// (RFC 6479's bitmap): a new number is taken once, one older than the window or seen before is refused, and the window
// moves up without walking it bit by bit. WireGuard keeps one per session, 2048 counters.
#include <algorithm>
#include <array>
#include <cstdint>

namespace socketley::net
{

template <uint64_t Bits = 2048>
class replay_window
{
    static_assert(Bits % 64 == 0 && Bits >= 128);

public:
    // Whether `n` is new and within the window; taken when it is.
    bool accept(uint64_t n)
    {
        if (!m_any || n > m_top)
        {
            // The words between the old newest and the new one are cleared, at most the whole map.
            const uint64_t from = m_top / 64, to = n / 64;
            const uint64_t clear = m_any ? std::min<uint64_t>(to - from, words) : words;
            for (uint64_t i = 1; i <= clear; ++i)
                m_map[(from + i) % words] = 0;
            if (!m_any)
                m_map.fill(0);
            m_top = n;
            m_any = true;
        }
        // One word of the map is the one the window moves into, so what lies a word short of the whole is too old.
        else if (m_top - n >= Bits - 64)
            return false;
        uint64_t& word = m_map[(n / 64) % words];
        const uint64_t bit = uint64_t{1} << (n % 64);
        if (word & bit)
            return false;
        word |= bit;
        return true;
    }

private:
    static constexpr uint64_t words = Bits / 64;
    uint64_t m_top{0};
    bool m_any{false};
    std::array<uint64_t, words> m_map{};
};

}   // namespace socketley::net
