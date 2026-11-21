#pragma once
// A region of shared memory behind a memfd, which a daemon makes before it forks and a worker maps after exec, and the
// seqlock that lets one writer publish what many processes read without a lock any of them could die holding.
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>

namespace memfd_region
{

// `len` zeroed bytes behind a new memfd named `name`, mapped shared; MFD_CLOEXEC, so it reaches only a child it is
// placed into on purpose. False, with nothing left open, when any step fails.
inline bool create(const char* name, size_t len, int& fd_out, void*& base_out)
{
    const int fd = static_cast<int>(::syscall(SYS_memfd_create, name, MFD_CLOEXEC));
    if (fd < 0)
        return false;
    if (::ftruncate(fd, static_cast<off_t>(len)) < 0)
    {
        ::close(fd);
        return false;
    }
    void* p = ::mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED)
    {
        ::close(fd);
        return false;
    }
    fd_out   = fd;
    base_out = p;
    return true;
}

// Whether `fd` is `len` bytes long, which a region handed across exec must be before it is mapped.
inline bool has_size(int fd, size_t len)
{
    struct stat st{};
    return fd >= 0 && ::fstat(fd, &st) == 0 && st.st_size == static_cast<off_t>(len);
}

// How many bytes `fd` holds, 0 when that cannot be read.
inline size_t size_of(int fd)
{
    struct stat st{};
    return fd >= 0 && ::fstat(fd, &st) == 0 && st.st_size > 0 ? static_cast<size_t>(st.st_size) : 0;
}

// Whether `fd` is a memfd named `name` of `len` bytes: memfd's name in /proc/self/fd is the test, because "is this
// descriptor open" is the wrong one and a guess would take a descriptor somebody else owns.
inline bool is_named(int fd, const char* name, size_t len)
{
    if (!has_size(fd, len))
        return false;
    char path[64];
    const int n = std::snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(path))
        return false;
    char link[256];
    const ssize_t got = ::readlink(path, link, sizeof(link) - 1);
    if (got <= 0)
        return false;
    // "/memfd:<name> (deleted)", the name ended by the space or the end, because the suffix is the kernel's and has
    // changed between versions while a bare prefix would take "socketley-shard" for "socketley-shards".
    const std::string want = std::string("/memfd:") + name;
    const std::string_view l(link, static_cast<size_t>(got));
    return l.starts_with(want) && (l.size() == want.size() || l[want.size()] == ' ');
}

// `len` bytes of `fd` mapped shared, null when they cannot be; the descriptor is left as it was.
inline void* map(int fd, size_t len)
{
    void* p = ::mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    return p == MAP_FAILED ? nullptr : p;
}

// A region's descriptor, held and closed when this goes, with nothing of it mapped: how the daemon keeps a region for
// every child of a runtime, so a replacement maps what the others already have.
class held
{
public:
    held() = default;
    ~held() { reset(); }
    held(const held&) = delete;
    held& operator=(const held&) = delete;
    held(held&& o) noexcept : m_fd(std::exchange(o.m_fd, -1)), m_len(std::exchange(o.m_len, 0)) {}
    held& operator=(held&& o) noexcept
    {
        if (this != &o)
        {
            reset();
            m_fd = std::exchange(o.m_fd, -1);
            m_len = std::exchange(o.m_len, 0);
        }
        return *this;
    }

    // A new region of `len` zeroed bytes named `name`, given mapped to `fill` and unmapped after; false, with nothing
    // held, when it cannot be made or `fill` says no.
    template <class Fill>
    bool make(const char* name, size_t len, Fill&& fill)
    {
        reset();
        int fd = -1;
        void* base = nullptr;
        if (!create(name, len, fd, base))
            return false;
        const bool filled = fill(base, len);
        ::munmap(base, len);
        if (!filled)
        {
            ::close(fd);
            return false;
        }
        m_fd = fd;
        m_len = len;
        return true;
    }

    void reset()
    {
        if (m_fd >= 0)
            ::close(m_fd);
        m_fd = -1;
        m_len = 0;
    }

    int fd() const { return m_fd; }
    size_t size() const { return m_len; }

private:
    int m_fd{-1};
    size_t m_len{0};
};

// A region mapped in this process, unmapped when this goes.
class mapping
{
public:
    mapping() = default;
    mapping(void* base, size_t len) : m_base(base), m_len(len) {}
    ~mapping()
    {
        if (m_base)
            ::munmap(m_base, m_len);
    }
    mapping(const mapping&) = delete;
    mapping& operator=(const mapping&) = delete;
    mapping(mapping&& o) noexcept : m_base(std::exchange(o.m_base, nullptr)), m_len(std::exchange(o.m_len, 0)) {}
    mapping& operator=(mapping&& o) noexcept
    {
        if (this != &o)
        {
            if (m_base)
                ::munmap(m_base, m_len);
            m_base = std::exchange(o.m_base, nullptr);
            m_len = std::exchange(o.m_len, 0);
        }
        return *this;
    }

    void* base() const { return m_base; }
    size_t size() const { return m_len; }

private:
    void* m_base{nullptr};
    size_t m_len{0};
};

// ── Seqlock: one writer per version word, any number of readers in any process ──

// Odd while a writer is inside, made so from whatever is there because a writer killed inside left it odd already;
// the fence keeps the stores after it on a CPU that reorders stores, as ARM does.
inline uint64_t begin_write(std::atomic<uint64_t>& version)
{
    const uint64_t v = version.load(std::memory_order_relaxed) | 1u;
    version.store(v, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    return v;
}

// Even again, once everything the write covers is stored.
inline void end_write(std::atomic<uint64_t>& version, uint64_t v)
{
    version.store(v + 1, std::memory_order_release);
}

// `read` run until it saw no writer start or finish around it, at most `attempts` times; `undo` drops what a torn
// attempt took. False when every attempt was torn.
template <class Read, class Undo>
bool read_consistent(const std::atomic<uint64_t>& version, int attempts, Read&& read, Undo&& undo)
{
    for (int attempt = 0; attempt < attempts; ++attempt)
    {
        const uint64_t v1 = version.load(std::memory_order_acquire);
        if (v1 & 1u)
            continue;
        read();
        std::atomic_thread_fence(std::memory_order_acquire);
        if (version.load(std::memory_order_acquire) == v1)
            return true;
        undo();
    }
    return false;
}

}   // namespace memfd_region
