#pragma once
// A callable kept inside the object when it fits, where std::function puts anything over two pointers, and anything
// not trivially copyable (a shared_ptr capture), on the heap: a completion callback was an allocation per operation.
#include <cstddef>
#include <new>
#include <type_traits>
#include <utility>

namespace socketley
{

template <typename Sig, size_t Size = 64>
class inline_fn;

template <typename R, typename... A, size_t Size>
class inline_fn<R(A...), Size>
{
public:
    inline_fn() noexcept = default;
    inline_fn(std::nullptr_t) noexcept {}

    template <typename F, typename D = std::decay_t<F>,
              typename = std::enable_if_t<!std::is_same_v<D, inline_fn> && std::is_invocable_r_v<R, D&, A...>>>
    inline_fn(F&& f)
    {
        if constexpr (local<D>)
            ::new (static_cast<void*>(m_buf)) D(std::forward<F>(f));
        else
            *reinterpret_cast<D**>(m_buf) = new D(std::forward<F>(f));
        m_ops = &ops_of<D>;
    }

    inline_fn(const inline_fn& o) : m_ops(o.m_ops)
    {
        if (m_ops)
            m_ops->copy(m_buf, o.m_buf);
    }
    inline_fn(inline_fn&& o) noexcept : m_ops(o.m_ops)
    {
        if (m_ops)
        {
            m_ops->move(m_buf, o.m_buf);
            o.m_ops = nullptr;
        }
    }
    inline_fn& operator=(const inline_fn& o)
    {
        if (this != &o)
        {
            inline_fn t(o);
            *this = std::move(t);
        }
        return *this;
    }
    inline_fn& operator=(inline_fn&& o) noexcept
    {
        if (this != &o)
        {
            reset();
            m_ops = o.m_ops;
            if (m_ops)
            {
                m_ops->move(m_buf, o.m_buf);
                o.m_ops = nullptr;
            }
        }
        return *this;
    }
    inline_fn& operator=(std::nullptr_t) noexcept
    {
        reset();
        return *this;
    }
    ~inline_fn() { reset(); }

    explicit operator bool() const noexcept { return m_ops != nullptr; }

    R operator()(A... a) const { return m_ops->call(m_buf, std::forward<A>(a)...); }

private:
    struct ops
    {
        R    (*call)(void*, A&&...);
        void (*copy)(void* to, const void* from);
        void (*move)(void* to, void* from) noexcept;
        void (*destroy)(void*) noexcept;
    };

    template <typename D>
    static constexpr bool local = sizeof(D) <= Size && alignof(D) <= alignof(std::max_align_t) &&
                                  std::is_nothrow_move_constructible_v<D>;

    template <typename D>
    static D* get(void* b) noexcept
    {
        if constexpr (local<D>)
            return std::launder(reinterpret_cast<D*>(b));
        else
            return *reinterpret_cast<D**>(b);
    }

    template <typename D>
    static constexpr ops ops_of{
        [](void* b, A&&... a) -> R { return (*get<D>(b))(std::forward<A>(a)...); },
        [](void* to, const void* from)
        {
            const D& f = *get<D>(const_cast<void*>(from));
            if constexpr (local<D>)
                ::new (to) D(f);
            else
                *reinterpret_cast<D**>(to) = new D(f);
        },
        [](void* to, void* from) noexcept
        {
            if constexpr (local<D>)
            {
                ::new (to) D(std::move(*get<D>(from)));
                get<D>(from)->~D();
            }
            else
                *reinterpret_cast<D**>(to) = *reinterpret_cast<D**>(from);
        },
        [](void* b) noexcept
        {
            if constexpr (local<D>)
                get<D>(b)->~D();
            else
                delete get<D>(b);
        },
    };

    void reset() noexcept
    {
        if (m_ops)
        {
            m_ops->destroy(m_buf);
            m_ops = nullptr;
        }
    }

    alignas(std::max_align_t) mutable unsigned char m_buf[Size];
    const ops* m_ops{nullptr};
};

}   // namespace socketley
