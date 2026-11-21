#pragma once
// A map from key to value that also keeps its entries in the order they were last used: the links live in the map's
// own nodes, so using an entry moves no allocation and finding the coldest one is O(1). An entry can be pinned, and
// the coldest that is not pinned is what eviction takes.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

#include "transparent_string.h"

namespace socketley::util
{

template <typename V>
class lru_index
{
private:
    struct node;

public:
    lru_index() = default;
    lru_index(const lru_index&) = delete;
    lru_index& operator=(const lru_index&) = delete;
    lru_index(lru_index&& o) noexcept { take(std::move(o)); }
    lru_index& operator=(lru_index&& o) noexcept
    {
        if (this != &o)
            take(std::move(o));
        return *this;
    }

    size_t size() const { return m_map.size(); }
    bool empty() const { return m_map.empty(); }
    size_t bucket_count() const { return m_map.bucket_count(); }

    // The value of `key` without using it; null when there is none.
    V* find(std::string_view key)
    {
        const auto it = m_map.find(key);
        return it == m_map.end() ? nullptr : &it->second.value;
    }
    const V* find(std::string_view key) const
    {
        const auto it = m_map.find(key);
        return it == m_map.end() ? nullptr : &it->second.value;
    }
    bool contains(std::string_view key) const { return m_map.find(key) != m_map.end(); }

    // The value of `key`, made the most recently used; null when there is none.
    V* touch(std::string_view key)
    {
        const auto it = m_map.find(key);
        if (it == m_map.end())
            return nullptr;
        to_front(it->second);
        return &it->second.value;
    }

    // The value of `key`, made the most recently used and made empty first where there was none; and whether it was.
    template <typename K>
    std::pair<V*, bool> use(K&& key)
    {
        const auto [it, made] = m_map.try_emplace(std::forward<K>(key));
        node& n = it->second;
        if (made)
        {
            n.key = &it->first;
            link_front(n);
        }
        else
            to_front(n);
        return {&n.value, made};
    }

    // The same, but placed as the least recently used where it is made, and left where it is otherwise.
    template <typename K>
    std::pair<V*, bool> use_cold(K&& key)
    {
        const auto [it, made] = m_map.try_emplace(std::forward<K>(key));
        node& n = it->second;
        if (made)
        {
            n.key = &it->first;
            link_back(n);
        }
        return {&n.value, made};
    }

    bool erase(std::string_view key)
    {
        const auto it = m_map.find(key);
        if (it == m_map.end())
            return false;
        unlink(it->second);
        m_map.erase(it);
        return true;
    }

    void clear()
    {
        m_map.clear();
        m_head = m_tail = nullptr;
    }

    // A found entry, to use or erase without hashing its key again; null when there is none.
    using handle = node*;
    handle locate(std::string_view key)
    {
        const auto it = m_map.find(key);
        return it == m_map.end() ? nullptr : &it->second;
    }
    static V& value(handle h) { return h->value; }
    static const std::string& key(handle h) { return *h->key; }
    void touch(handle h) { to_front(*h); }
    void erase(handle h)
    {
        unlink(*h);
        m_map.erase(m_map.find(*h->key));
    }
    // Takes out every entry for which pred(key, value) holds, and says how many.
    template <typename F>
    size_t erase_if(F&& pred)
    {
        size_t n = 0;
        for (node* at = m_head; at;)
        {
            node* next = at->next;
            if (pred(static_cast<const std::string&>(*at->key), at->value))
            {
                erase(at);
                ++n;
            }
            at = next;
        }
        return n;
    }

    // An entry that is pinned is passed over by coldest() until it is unpinned as often as it was pinned.
    bool pin(std::string_view key)
    {
        const auto it = m_map.find(key);
        if (it == m_map.end())
            return false;
        ++it->second.pins;
        return true;
    }
    bool unpin(std::string_view key)
    {
        const auto it = m_map.find(key);
        if (it == m_map.end() || it->second.pins == 0)
            return false;
        --it->second.pins;
        return true;
    }
    uint32_t pins(std::string_view key) const
    {
        const auto it = m_map.find(key);
        return it == m_map.end() ? 0 : it->second.pins;
    }

    // The least recently used entry that is not pinned, its key and value; {null, null} when every one is.
    std::pair<const std::string*, V*> coldest()
    {
        for (node* n = m_tail; n; n = n->prev)
            if (n->pins == 0)
                return {n->key, &n->value};
        return {nullptr, nullptr};
    }
    // The most recently used entry, pinned or not; {null, null} when empty.
    std::pair<const std::string*, V*> hottest()
    {
        return m_head ? std::pair<const std::string*, V*>{m_head->key, &m_head->value}
                      : std::pair<const std::string*, V*>{nullptr, nullptr};
    }
    // Takes out the least recently used entry that is not pinned; false when none is.
    bool pop_coldest()
    {
        const auto [key, value] = coldest();
        return key && erase(*key);
    }

    // Each entry from the most recently used to the least, as fn(key, value); fn must not change the index.
    template <typename F>
    void each_hot_first(F&& fn)
    {
        for (node* n = m_head; n; n = n->next)
            fn(*n->key, n->value);
    }
    // From the least recently used to the most, as fn(key, value) returning false to stop; fn must not change it.
    template <typename F>
    void each_cold_first(F&& fn)
    {
        for (node* n = m_tail; n; n = n->prev)
            if (!fn(*n->key, n->value))
                return;
    }

    // The entries of one bucket of the map, as fn(key, value), for a choice at random that costs no walk of the list.
    template <typename F>
    void each_in_bucket(size_t bucket, F&& fn)
    {
        for (auto it = m_map.begin(bucket); it != m_map.end(bucket); ++it)
            fn(it->first, it->second.value);
    }
    size_t bucket_size(size_t bucket) const { return m_map.bucket_size(bucket); }

private:
    struct node
    {
        V value{};
        node* prev{nullptr};
        node* next{nullptr};
        const std::string* key{nullptr};
        uint32_t pins{0};
    };

    void link_front(node& n)
    {
        n.prev = nullptr;
        n.next = m_head;
        if (m_head)
            m_head->prev = &n;
        m_head = &n;
        if (!m_tail)
            m_tail = &n;
    }
    void link_back(node& n)
    {
        n.next = nullptr;
        n.prev = m_tail;
        if (m_tail)
            m_tail->next = &n;
        m_tail = &n;
        if (!m_head)
            m_head = &n;
    }
    void unlink(node& n)
    {
        (n.prev ? n.prev->next : m_head) = n.next;
        (n.next ? n.next->prev : m_tail) = n.prev;
        n.prev = n.next = nullptr;
    }
    void to_front(node& n)
    {
        if (m_head == &n)
            return;
        unlink(n);
        link_front(n);
    }
    // Moving the map moves no node, so the links and key pointers stay good.
    void take(lru_index&& o)
    {
        m_map = std::move(o.m_map);
        m_head = o.m_head;
        m_tail = o.m_tail;
        o.m_map.clear();
        o.m_head = o.m_tail = nullptr;
    }

    // Not noexcept, so libstdc++ keeps each node's hash code and a probe never hashes a neighbour's key again.
    struct kept_hash
    {
        using is_transparent = void;
        size_t operator()(std::string_view sv) const { return socketley::nh_hash(sv); }
    };
    std::unordered_map<std::string, node, kept_hash, string_equal> m_map;
    node* m_head{nullptr};
    node* m_tail{nullptr};
};

}   // namespace socketley::util
