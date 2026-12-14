#pragma once
// A block of (timestamp, value) samples packed as Facebook's Gorilla paper (Pelkonen et al., VLDB 2015) describes:
// the first sample whole, then each timestamp by its delta-of-delta in one of five buckets, and each value by its XOR
// with the one before, written inside the window of meaningful bits the previous XOR used when it fits there and with
// a fresh window otherwise.  Samples are appended in time order into a block of a fixed bit budget; reading walks it
// from the start.  Used by the cache's time series (TS.*), whose compressed chunks are these blocks.
#include <bit>
#include <cstdint>
#include <cstring>
#include <vector>

namespace socketley::gorilla
{

class block
{
public:
    block() = default;
    explicit block(size_t cap_bytes) : m_cap_bits(cap_bytes * 8) {}

    size_t count() const { return m_n; }
    bool empty() const { return m_n == 0; }
    // The bytes the packed bits take, rounded up, the first sample not included.
    size_t bytes_used() const { return (m_bits + 7) / 8; }
    size_t cap_bytes() const { return m_cap_bits / 8; }
    void set_cap_bytes(size_t b) { m_cap_bits = b * 8; }
    size_t heap_bytes() const { return m_words.capacity() * sizeof(uint64_t); }
    int64_t first_ts() const { return m_first_ts; }
    int64_t last_ts() const { return m_prev_ts; }
    double last_value() const
    {
        double d;
        std::memcpy(&d, &m_prev_val, 8);
        return d;
    }

    // Appends a sample no older than the last; false when its bits would pass the budget (the first always fits).
    bool append(int64_t ts, double v)
    {
        uint64_t bits;
        std::memcpy(&bits, &v, 8);
        if (m_n == 0)
        {
            m_first_ts = m_prev_ts = ts;
            m_first_val = m_prev_val = bits;
            m_prev_delta = 0;
            m_lead = 0xff;
            m_n = 1;
            return true;
        }
        const uint64_t delta = static_cast<uint64_t>(ts) - static_cast<uint64_t>(m_prev_ts);
        const int64_t dod = static_cast<int64_t>(delta - m_prev_delta);
        unsigned ts_bits;
        if (dod == 0) ts_bits = 1;
        else if (dod >= -63 && dod <= 64) ts_bits = 2 + 7;
        else if (dod >= -255 && dod <= 256) ts_bits = 3 + 9;
        else if (dod >= -2047 && dod <= 2048) ts_bits = 4 + 12;
        else ts_bits = 4 + 64;
        const uint64_t x = bits ^ m_prev_val;
        unsigned v_bits = 1, lead = 0, trail = 0;
        bool reuse = false;
        if (x != 0)
        {
            lead = static_cast<unsigned>(std::countl_zero(x));
            trail = static_cast<unsigned>(std::countr_zero(x));
            if (lead > 31) lead = 31;
            reuse = m_lead != 0xff && lead >= m_lead && trail >= m_trail;
            v_bits = reuse ? 2 + (64 - m_lead - m_trail) : 2 + 5 + 6 + (64 - lead - trail);
        }
        if (m_bits + ts_bits + v_bits > m_cap_bits) return false;
        if (dod == 0) put(0, 1);
        else if (ts_bits == 9) { put(0b10, 2); put(static_cast<uint64_t>(dod + 63), 7); }
        else if (ts_bits == 12) { put(0b110, 3); put(static_cast<uint64_t>(dod + 255), 9); }
        else if (ts_bits == 16) { put(0b1110, 4); put(static_cast<uint64_t>(dod + 2047), 12); }
        else { put(0b1111, 4); put(static_cast<uint64_t>(dod), 64); }
        if (x == 0) put(0, 1);
        else if (reuse)
        {
            put(0b10, 2);
            put(x >> m_trail, 64 - m_lead - m_trail);
        }
        else
        {
            put(0b11, 2);
            const unsigned len = 64 - lead - trail;
            put(lead, 5);
            put(len - 1, 6);
            put(x >> trail, len);
            m_lead = static_cast<uint8_t>(lead);
            m_trail = static_cast<uint8_t>(trail);
        }
        m_prev_delta = delta;
        m_prev_ts = ts;
        m_prev_val = bits;
        ++m_n;
        return true;
    }

    // Walks the samples from the first.
    class reader
    {
    public:
        explicit reader(const block& b) : m_b(b) {}
        bool next(int64_t& ts, double& v)
        {
            if (m_i >= m_b.m_n) return false;
            if (m_i == 0)
            {
                m_ts = m_b.m_first_ts;
                m_val = m_b.m_first_val;
            }
            else
            {
                int64_t dod;
                if (get(1) == 0) dod = 0;
                else if (get(1) == 0) dod = static_cast<int64_t>(get(7)) - 63;
                else if (get(1) == 0) dod = static_cast<int64_t>(get(9)) - 255;
                else if (get(1) == 0) dod = static_cast<int64_t>(get(12)) - 2047;
                else dod = static_cast<int64_t>(get(64));
                m_delta += static_cast<uint64_t>(dod);
                m_ts = static_cast<int64_t>(static_cast<uint64_t>(m_ts) + m_delta);
                if (get(1) != 0)
                {
                    if (get(1) == 0) m_val ^= get(64 - m_lead - m_trail) << m_trail;
                    else
                    {
                        m_lead = static_cast<unsigned>(get(5));
                        const unsigned len = static_cast<unsigned>(get(6)) + 1;
                        m_trail = 64 - m_lead - len;
                        m_val ^= get(len) << m_trail;
                    }
                }
            }
            ++m_i;
            ts = m_ts;
            std::memcpy(&v, &m_val, 8);
            return true;
        }

    private:
        uint64_t get(unsigned n)
        {
            uint64_t out = 0;
            while (n > 0)
            {
                const size_t w = m_pos >> 6;
                const unsigned off = static_cast<unsigned>(m_pos & 63);
                const unsigned take = n < 64 - off ? n : 64 - off;
                const uint64_t word = m_b.m_words[w] << off;
                const uint64_t piece = take == 64 ? word : word >> (64 - take);
                out = take == 64 ? piece : (out << take) | piece;
                m_pos += take;
                n -= take;
            }
            return out;
        }

        const block& m_b;
        size_t m_i{0}, m_pos{0};
        int64_t m_ts{0};
        uint64_t m_delta{0}, m_val{0};
        unsigned m_lead{0}, m_trail{0};
    };

private:
    // The low `n` bits of `v`, most significant first.
    void put(uint64_t v, unsigned n)
    {
        while (n > 0)
        {
            const size_t w = m_bits >> 6;
            if (w >= m_words.size()) m_words.push_back(0);
            const unsigned off = static_cast<unsigned>(m_bits & 63);
            const unsigned take = n < 64 - off ? n : 64 - off;
            const uint64_t piece = take == 64 ? v : (v >> (n - take)) & ((uint64_t{1} << take) - 1);
            m_words[w] |= take == 64 ? piece : piece << (64 - off - take);
            m_bits += take;
            n -= take;
        }
    }

    std::vector<uint64_t> m_words;
    size_t m_bits{0}, m_cap_bits{0}, m_n{0};
    int64_t m_first_ts{0}, m_prev_ts{0};
    uint64_t m_first_val{0}, m_prev_val{0}, m_prev_delta{0};
    uint8_t m_lead{0xff}, m_trail{0};
};

}   // namespace socketley::gorilla
