#pragma once
// What the broker and its transport count out from 1, sessions by key and connections by id: a power-of-two table
// probed in order, so a lookup per subscriber is a multiply and a shift where an unordered_map divides by a prime.
#include <bit>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace socketley::mqtt
{

template <class T>
class key_index
{
public:
    T* find(uint64_t key) const
    {
        if (m_tab.empty())
            return nullptr;
        const size_t mask = m_tab.size() - 1;
        for (size_t i = slot_of(key);; i = (i + 1) & mask)
        {
            const entry& e = m_tab[i];
            if (e.key == key)
                return e.value;
            if (e.key == 0)
                return nullptr;
        }
    }

    // Key 0 is the empty slot's, which the broker never hands out.
    void set(uint64_t key, T* value)
    {
        if ((m_size + 1) * 4 > m_tab.size() * 3)
            grow();
        const size_t mask = m_tab.size() - 1;
        size_t i = slot_of(key);
        while (m_tab[i].key != 0 && m_tab[i].key != key)
            i = (i + 1) & mask;
        if (m_tab[i].key == 0)
        {
            m_tab[i].key = key;
            ++m_size;
        }
        m_tab[i].value = value;
    }

    void erase(uint64_t key)
    {
        if (m_tab.empty())
            return;
        const size_t mask = m_tab.size() - 1;
        size_t i = slot_of(key);
        while (m_tab[i].key != key)
        {
            if (m_tab[i].key == 0)
                return;
            i = (i + 1) & mask;
        }
        m_tab[i] = entry{};
        --m_size;
        // The ones after it in its run move back, so a probe never stops at the hole it left.
        for (size_t j = (i + 1) & mask; m_tab[j].key != 0; j = (j + 1) & mask)
        {
            const size_t home = slot_of(m_tab[j].key);
            if (i <= j ? (i < home && home <= j) : (i < home || home <= j))
                continue;
            m_tab[i] = m_tab[j];
            m_tab[j] = entry{};
            i = j;
        }
    }

    size_t size() const { return m_size; }

private:
    struct entry
    {
        uint64_t key{0};
        T* value{nullptr};
    };

    size_t slot_of(uint64_t key) const { return static_cast<size_t>((key * 0x9E3779B97F4A7C15ull) >> m_shift); }

    void grow()
    {
        std::vector<entry> old = std::move(m_tab);
        const size_t cap = old.empty() ? 16 : old.size() * 2;
        m_tab.assign(cap, entry{});
        m_shift = 64 - static_cast<unsigned>(std::countr_zero(cap));
        m_size = 0;
        for (const entry& e : old)
            if (e.key != 0)
                set(e.key, e.value);
    }

    std::vector<entry> m_tab;
    unsigned m_shift{64};
    size_t m_size{0};
};

}   // namespace socketley::mqtt
