#pragma once
// The deadlines of a hash's fields or a set's members, kept beside the value and only for a key that was given one,
// so a hash or set no member of which ever had a deadline costs nothing more to read or write than it did before.
//
// A deadline is a wall-clock time in milliseconds since the epoch, as HPEXPIREAT and SPEXPIREAT name it, so a dump
// restored a week later or a follower on another machine reads the same instant.  The members are found by name in a
// key_table and walked in deadline order through an ordered index of views into that table's entries, which never
// move once placed: the earliest deadline is the index's first entry, and the members due are a prefix of it.

#include <cstddef>
#include <cstdint>
#include <limits>
#include <set>
#include <string_view>
#include <utility>

#include "key_table.h"

class member_deadlines
{
public:
    static constexpr int64_t none = -1;
    static constexpr int64_t never = std::numeric_limits<int64_t>::max();

    member_deadlines() = default;
    // The index views the table's own entries, so a copy indexes the copy's.
    member_deadlines(const member_deadlines& o) : m_at(o.m_at), m_template(o.m_template) { reindex(); }
    member_deadlines& operator=(const member_deadlines& o)
    {
        if (this != &o)
        {
            m_at = o.m_at;
            m_template = o.m_template;
            reindex();
        }
        return *this;
    }
    member_deadlines(member_deadlines&&) noexcept = default;
    member_deadlines& operator=(member_deadlines&&) noexcept = default;

    size_t size() const { return m_at.size(); }
    bool empty() const { return m_at.empty(); }

    // The deadline of `m`, or none.
    int64_t get(std::string_view m) const
    {
        auto it = m_at.find(m);
        return it == m_at.end() ? none : it->second;
    }

    // `m` due at `at`, or without a deadline when `at` is negative; answers whether anything changed.
    bool set(std::string_view m, int64_t at)
    {
        if (at < 0) return erase(m);
        auto [it, fresh] = m_at.try_emplace(m, at);
        if (!fresh)
        {
            if (it->second == at) return false;
            m_order.erase({ it->second, it->first.view() });
            it->second = at;
        }
        m_order.emplace(at, it->first.view());
        return true;
    }

    bool erase(std::string_view m)
    {
        auto it = m_at.find(m);
        if (it == m_at.end()) return false;
        m_order.erase({ it->second, it->first.view() });
        m_at.erase(it);
        return true;
    }

    // The earliest deadline, never when there is none.
    int64_t next() const { return m_order.empty() ? never : m_order.begin()->first; }

    // How many deadlines are before `now`, counting at most `max`.
    size_t due(int64_t now, size_t max = std::numeric_limits<size_t>::max()) const
    {
        size_t n = 0;
        for (auto it = m_order.begin(); it != m_order.end() && it->first < now && n < max; ++it) ++n;
        return n;
    }

    // Each (member, deadline) in deadline order.
    template <class F>
    void each(F&& f) const
    {
        for (const auto& [at, m] : m_order) f(m, at);
    }

    // Whether the hash was made by HIMPORT SET from a fieldset, which Redis names a template encoding until a field
    // is given a deadline.
    bool is_template() const { return m_template; }
    void set_template(bool v) { m_template = v; }

    // The heap this holds past the members' names, which the store charges by count.
    static constexpr size_t per_member = 48 + 16 + 8;

private:
    key_table<int64_t> m_at;
    std::set<std::pair<int64_t, std::string_view>> m_order;
    bool m_template{false};

    void reindex()
    {
        m_order.clear();
        for (const auto& e : m_at) m_order.emplace(e.second, e.first.view());
    }
};
