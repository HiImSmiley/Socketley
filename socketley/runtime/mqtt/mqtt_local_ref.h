#pragma once
// A reference held only on the thread that routes messages, so taking one for a delivery is a plain add, not the
// locked add a shared_ptr pays; a message reaches another shard as bytes, never as this pointer.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <type_traits>
#include <utility>

namespace socketley::mqtt
{

// The count a counted object carries, started again at zero when the object is copied or moved.
struct local_count
{
    mutable uint32_t n{0};

    local_count() noexcept = default;
    local_count(const local_count&) noexcept {}
    local_count& operator=(const local_count&) noexcept { return *this; }
};

// A weak reference that a copy or an assignment of its holder starts empty, so it never points at another's bytes.
template <class T>
struct fresh_weak
{
    mutable std::weak_ptr<T> p;

    fresh_weak() noexcept = default;
    fresh_weak(const fresh_weak&) noexcept {}
    fresh_weak& operator=(const fresh_weak&) noexcept
    {
        p.reset();
        return *this;
    }
};

template <class T>
class local_ref
{
    template <class>
    friend class local_ref;

public:
    local_ref() noexcept = default;
    local_ref(std::nullptr_t) noexcept {}
    [[gnu::always_inline]] explicit local_ref(T* p) noexcept : m_p(p) { hold(); }
    [[gnu::always_inline]] local_ref(const local_ref& o) noexcept : m_p(o.m_p) { hold(); }
    local_ref(local_ref&& o) noexcept : m_p(std::exchange(o.m_p, nullptr)) {}
    template <class U>
        requires std::is_convertible_v<U*, T*>
    [[gnu::always_inline]] local_ref(const local_ref<U>& o) noexcept : m_p(o.m_p) { hold(); }
    template <class U>
        requires std::is_convertible_v<U*, T*>
    local_ref(local_ref<U>&& o) noexcept : m_p(std::exchange(o.m_p, nullptr)) {}
    [[gnu::always_inline]] ~local_ref() { drop(); }

    local_ref& operator=(const local_ref& o) noexcept
    {
        local_ref(o).swap(*this);
        return *this;
    }
    local_ref& operator=(local_ref&& o) noexcept
    {
        local_ref(std::move(o)).swap(*this);
        return *this;
    }
    local_ref& operator=(std::nullptr_t) noexcept
    {
        reset();
        return *this;
    }

    void swap(local_ref& o) noexcept { std::swap(m_p, o.m_p); }
    void reset() noexcept
    {
        drop();
        m_p = nullptr;
    }
    T* get() const noexcept { return m_p; }
    T& operator*() const noexcept { return *m_p; }
    T* operator->() const noexcept { return m_p; }
    explicit operator bool() const noexcept { return m_p != nullptr; }
    uint32_t use_count() const noexcept { return m_p ? m_p->refs.n : 0; }

    friend bool operator==(const local_ref& a, const local_ref& b) noexcept { return a.m_p == b.m_p; }
    friend bool operator==(const local_ref& a, std::nullptr_t) noexcept { return a.m_p == nullptr; }

private:
    [[gnu::always_inline]] void hold() const noexcept
    {
        if (m_p)
            ++m_p->refs.n;
    }
    [[gnu::always_inline]] void drop() const noexcept
    {
        if (m_p && --m_p->refs.n == 0)
            destroy(m_p);
    }
    // Out of line, so the drop every delivery makes is a decrement in place and not a call.
    [[gnu::noinline]] static void destroy(T* p) noexcept { delete p; }

    T* m_p{nullptr};
};

template <class T, class... A>
local_ref<T> make_local(A&&... a)
{
    return local_ref<T>(new T(std::forward<A>(a)...));
}

}
