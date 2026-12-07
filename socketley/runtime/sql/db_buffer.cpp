#include "db_buffer.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

#include "../../shared/loop/file_io.h"

namespace socketley::sql::db
{

buffer_pool::buffer_pool(size_t cache_bytes) : m_bound(std::max<size_t>(64, cache_bytes / page_size)) {}

buffer_pool::~buffer_pool()
{
    *m_alive = false;
    close();
    if (m_region)
        ::munmap(m_region, m_bound * page_size);
}

bool buffer_pool::open(const std::string& path, uint32_t pages, std::vector<page_no> free, socketley::file_io* io,
                       std::string& why)
{
    close();
    m_fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (m_fd < 0)
    {
        why = path + ": " + std::strerror(errno);
        return false;
    }
    m_path = path;
    m_io = io;
    m_file_pages = pages;
    // A min-heap: the lowest numbers first, so the file stays short.
    m_free = std::move(free);
    std::make_heap(m_free.begin(), m_free.end(), std::greater<>());
    return true;
}

void buffer_pool::close()
{
    m_map.clear();
    m_region_next = 0;
    m_region_free.clear();
    m_clock.clear();
    m_loading.clear();
    m_write_wait.clear();
    m_writing.clear();
    m_page_after.clear();
    m_queued.clear();
    m_dirty = 0;
    if (m_fd >= 0)
        ::close(m_fd);
    m_fd = -1;
}

buffer_pool::slot* buffer_pool::find(page_no p)
{
    const auto it = m_map.find(p);
    return it == m_map.end() ? nullptr : &it->second;
}

const char* buffer_pool::page(page_no p)
{
    slot* s = find(p);
    if (!s)
        return nullptr;
    ++m_hits;
    s->referenced = true;
    return s->bytes;
}

char* buffer_pool::fresh(page_no& p)
{
    char* f = take(p);
    m_fresh.push_back(p);
    return f;
}

char* buffer_pool::fresh_load(page_no& p)
{
    return take(p);
}

void buffer_pool::reserve(const std::vector<page_no>& pages)
{
    if (pages.empty())
        return;
    const std::unordered_set<page_no> held(pages.begin(), pages.end());
    std::erase_if(m_free, [&](page_no p) { return held.count(p) != 0; });
    const page_no top = *std::max_element(pages.begin(), pages.end());
    for (; m_file_pages <= top; ++m_file_pages)
        if (m_file_pages != 0 && !held.count(m_file_pages))
            m_free.push_back(m_file_pages);
    std::make_heap(m_free.begin(), m_free.end(), std::greater<>());
}

char* buffer_pool::take(page_no& p)
{
    // Page 0 is the "none" of an overflow link and a row's first overflow page, so it is never handed out.
    do
    {
        if (!m_free.empty())
        {
            std::pop_heap(m_free.begin(), m_free.end(), std::greater<>());
            p = m_free.back();
            m_free.pop_back();
        }
        else
            p = m_file_pages++;
    } while (p == 0);
    slot& s = m_map[p];
    // No published root reaches a fresh page, so it is shown at once; a page number used again was a disk page's.
    if (!s.bytes)
        give_frame(s);
    shown(p, s, false);
    if (!s.dirty)
        ++m_dirty;
    s.dirty = true;
    s.referenced = true;
    m_clock.push_back(p);
    return s.bytes;
}

void buffer_pool::give_frame(slot& s)
{
    if (m_shared)
    {
        uint32_t f = no_frame;
        if (!m_retired.empty() && m_shared->quiet_since(m_retired.front().second))
        {
            f = m_retired.front().first;
            m_retired.pop_front();
        }
        else if (m_next_frame < m_shared->frames())
            f = m_next_frame++;
        if (f != no_frame)
        {
            s.shared = f;
            s.bytes = m_shared->frame(f);
            return;
        }
    }
    else
    {
        if (!m_region && !m_region_tried)
        {
            m_region_tried = true;
            void* r = ::mmap(nullptr, m_bound * page_size, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
            if (r != MAP_FAILED)
                m_region = static_cast<char*>(r);
        }
        uint32_t f = no_frame;
        if (!m_region_free.empty())
        {
            f = m_region_free.back();
            m_region_free.pop_back();
        }
        else if (m_region && m_region_next < m_bound)
            f = m_region_next++;
        if (f != no_frame)
        {
            s.own = f;
            s.bytes = m_region + size_t{f} * page_size;
            return;
        }
    }
    s.f = std::make_unique<frame>();
    s.bytes = s.f->bytes;
}

void buffer_pool::shown(page_no p, const slot& s, bool on_disk)
{
    if (!m_shared)
        return;
    if (s.shared != no_frame)
        m_shared->map_page(p, s.shared);
    else if (on_disk)
        m_shared->unmap_page(p);
    else
        m_shared->map_page(p, shared_pages::owner_only);
}

void buffer_pool::drop_frame(page_no p, const slot& s)
{
    if (s.f)
        m_heap_freed += sizeof(frame);
    if (s.own != no_frame)
        m_region_free.push_back(s.own);
    if (!m_shared)
        return;
    m_shared->unmap_page(p);
    if (s.shared != no_frame)
        m_retired.emplace_back(s.shared, m_shared->retire());
}

void buffer_pool::replaced(page_no p)
{
    m_replaced.push_back(p);
}

std::vector<page_no> buffer_pool::take_replaced()
{
    std::vector<page_no> out;
    out.swap(m_replaced);
    return out;
}

std::vector<page_no> buffer_pool::take_fresh()
{
    std::vector<page_no> out;
    out.swap(m_fresh);
    return out;
}

uint32_t buffer_pool::cut_tail()
{
    // Sorted ascending, the free pages are a min-heap still.
    std::sort(m_free.begin(), m_free.end());
    m_free.erase(std::unique(m_free.begin(), m_free.end()), m_free.end());
    while (!m_free.empty() && m_file_pages > 1 && m_free.back() == m_file_pages - 1)
    {
        m_free.pop_back();
        --m_file_pages;
    }
    return m_file_pages;
}

bool buffer_pool::truncate_file()
{
    struct stat st{};
    if (m_fd < 0 || ::fstat(m_fd, &st) != 0)
        return false;
    const off_t want = static_cast<off_t>(uint64_t(m_file_pages) * page_size);
    return st.st_size <= want || ::ftruncate(m_fd, want) == 0;
}

void buffer_pool::release(const std::vector<page_no>& pages)
{
    for (const page_no p : pages)
    {
        if (const auto it = m_map.find(p); it != m_map.end())
        {
            if (it->second.dirty)
                --m_dirty;
            drop_frame(p, it->second);
            m_map.erase(it);
        }
        m_free.push_back(p);
        std::push_heap(m_free.begin(), m_free.end(), std::greater<>());
    }
}

bool buffer_pool::read_now(page_no p, std::string& why)
{
    auto f = std::make_unique<frame>();
    size_t got = 0;
    while (got < page_size)
    {
        const ssize_t n = ::pread(m_fd, f->bytes + got, page_size - got, static_cast<off_t>(uint64_t(p) * page_size + got));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
        {
            why = "page " + std::to_string(p) + " could not be read: " + (n < 0 ? std::strerror(errno) : "short file");
            return false;
        }
        got += static_cast<size_t>(n);
    }
    std::string bad;
    if (!page_view(f->bytes).check(bad))
    {
        why = "page " + std::to_string(p) + " of " + m_path + " is damaged: " + bad;
        return false;
    }
    slot& s = m_map[p];
    give_frame(s);
    std::memcpy(s.bytes, f->bytes, page_size);
    shown(p, s, true);
    s.referenced = true;
    m_clock.push_back(p);
    ++m_reads;
    return true;
}

void buffer_pool::fetch(page_no p, std::function<void(bool, const std::string&)> done)
{
    if (find(p))
    {
        done(true, {});
        return;
    }
    if (!m_io)
    {
        std::string why;
        const bool ok = read_now(p, why);
        done(ok, why);
        return;
    }
    auto& waiters = m_loading[p];
    waiters.push_back(std::move(done));
    if (waiters.size() > 1)
        return;
    if (m_reads_out >= max_reads)
    {
        m_read_wait.push_back(p);
        return;
    }
    start_read(p);
}

void buffer_pool::start_read(page_no p)
{
    ++m_reads_out;
    auto f = std::shared_ptr<frame>(new frame);
    const auto finish = [this, p, alive = std::weak_ptr<bool>(m_alive), f](int64_t res) {
        if (!alive.lock())
            return;
        --m_reads_out;
        std::string why;
        bool ok = res == static_cast<int64_t>(page_size);
        if (!ok)
            why = "page " + std::to_string(p) + " could not be read: " + (res < 0 ? std::strerror(int(-res)) : "short file");
        else if (std::string bad; !page_view(f->bytes).check(bad))
        {
            ok = false;
            why = "page " + std::to_string(p) + " of " + m_path + " is damaged: " + bad;
        }
        if (ok && !find(p))
        {
            // A read comes from the loop, where no one holds a view into a page: a scan of more than the cache
            // makes room as it goes, not in frames from the heap until the next tick; a 32nd at a time.
            if (m_map.size() >= m_bound && m_map.size() > m_dirty + m_bound / 32)
                trim(m_bound - m_bound / 32);
            slot& s = m_map[p];
            give_frame(s);
            std::memcpy(s.bytes, f->bytes, page_size);
            shown(p, s, true);
            s.referenced = true;
            m_clock.push_back(p);
            ++m_reads;
        }
        auto ws = std::move(m_loading[p]);
        m_loading.erase(p);
        for (auto& w : ws)
            w(ok, why);
        // The pages waiting for a read take this one's place.
        while (m_reads_out < max_reads && !m_read_wait.empty())
        {
            const page_no q = m_read_wait.front();
            m_read_wait.pop_front();
            if (m_loading.count(q))
                start_read(q);
        }
    };
    if (!m_io->pread(m_fd, f->bytes, static_cast<uint32_t>(page_size), uint64_t(p) * page_size, finish))
        finish(-EIO);
}

std::vector<page_no> buffer_pool::dirty() const
{
    std::vector<page_no> out;
    out.reserve(m_dirty);
    for (const auto& [p, s] : m_map)
        if (s.dirty)
            out.push_back(p);
    std::sort(out.begin(), out.end());
    return out;
}

bool buffer_pool::write_now(page_no p)
{
    slot* s = find(p);
    if (!s)
        return true;
    size_t done = 0;
    while (done < page_size)
    {
        const ssize_t n = ::pwrite(m_fd, s->bytes + done, page_size - done,
                                   static_cast<off_t>(uint64_t(p) * page_size + done));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        done += static_cast<size_t>(n);
    }
    if (s->dirty)
        --m_dirty;
    s->dirty = false;
    return true;
}

void buffer_pool::write(page_no p, std::function<void(bool)> done)
{
    if (!m_io)
    {
        done(write_now(p));
        return;
    }
    slot* s = find(p);
    if (!s || !s->dirty)
    {
        done(true);
        return;
    }
    // A write of the page not yet sent takes this one's answer too: it sends what the page holds when it goes out, and
    // trim() asks again for the same pages each turn (400k waiting writes for 53k dirty pages under a long load).
    if (const auto q = m_queued.find(p); q != m_queued.end())
    {
        q->second.push_back(std::move(done));
        return;
    }
    m_queued[p].push_back(std::move(done));
    // A checkpoint asks for every dirty page at once; each waits for room and is copied as it goes out, so at most
    // max_writes copies exist, not one per dirty page.  A page the checkpoint's root reaches changes no more and is
    // not freed before it ends; one that changed meanwhile stays dirty, and the copy keeps a release while the write
    // is in flight from freeing what the ring reads.
    m_write_wait.emplace_back(p, [this, p, alive = std::weak_ptr<bool>(m_alive)] {
        std::vector<std::function<void(bool)>> done;
        if (const auto q = m_queued.find(p); q != m_queued.end())
        {
            done = std::move(q->second);
            m_queued.erase(q);
        }
        ++m_writes_out;
        const slot* now = find(p);
        std::shared_ptr<frame> copy;
        if (now && now->dirty)
        {
            copy = std::shared_ptr<frame>(new frame);
            std::memcpy(copy->bytes, now->bytes, page_size);
        }
        const auto ended = [this, p, copy, done = std::move(done), alive](int64_t res) {
            if (!alive.lock())
                return;
            --m_writes_out;
            m_writing.erase(p);
            // The next write of this page goes first, in the order it was asked for.
            if (const auto it = m_page_after.find(p); it != m_page_after.end())
            {
                m_write_wait.emplace_front(p, std::move(it->second.front()));
                it->second.pop_front();
                if (it->second.empty())
                    m_page_after.erase(it);
            }
            const bool ok = res == static_cast<int64_t>(page_size);
            if (ok && copy)
                if (slot* x = find(p); x && x->dirty && std::memcmp(x->bytes, copy->bytes, page_size) == 0)
                {
                    x->dirty = false;
                    --m_dirty;
                }
            for (const auto& d : done)
                d(ok);
            pump_writes();
            release_held();
        };
        // Released or written meanwhile: nothing left to write.
        if (!copy)
            return ended(static_cast<int64_t>(page_size));
        if (!m_io->pwrite(m_fd, copy->bytes, static_cast<uint32_t>(page_size), uint64_t(p) * page_size, ended))
            ended(-EIO);
    });
    pump_writes();
}

void buffer_pool::pump_writes()
{
    // A write that ends at once (its page clean by then) pumps from inside the loop: the loop goes on instead, as
    // a recursion per clean page overflowed the stack on a load four times the cache.
    if (m_pumping)
        return;
    m_pumping = true;
    while (m_writes_out < max_writes && !m_write_wait.empty())
    {
        auto [p, issue] = std::move(m_write_wait.front());
        m_write_wait.pop_front();
        if (!m_writing.insert(p).second)
        {
            m_page_after[p].push_back(std::move(issue));
            continue;
        }
        issue();
    }
    m_pumping = false;
}

void buffer_pool::when_caught_up(std::function<void()> then)
{
    if (!held_back())
        return then();
    m_held.push_back(std::move(then));
}

void buffer_pool::release_held()
{
    if (m_held.empty() || (m_dirty > m_bound + m_bound / 4 && (m_writes_out != 0 || !m_write_wait.empty())))
        return;
    for (auto& f : std::exchange(m_held, {}))
        f();
}

void buffer_pool::write_out(page_no first, page_no last)
{
    if (!m_io || last < first)
        return;
    // It takes the slot of the write that ended the slice, so the ring never holds more than max_writes of the pool's.
    ++m_writes_out;
    if (!m_io->sync_range(m_fd, uint64_t(first) * page_size, static_cast<uint32_t>((uint64_t(last) - first + 1) * page_size),
                          SYNC_FILE_RANGE_WRITE, [this, alive = std::weak_ptr<bool>(m_alive)](int64_t) {
                              if (!alive.lock())
                                  return;
                              --m_writes_out;
                              pump_writes();
                              release_held();
                          }))
        --m_writes_out;
}

void buffer_pool::sync(std::function<void(bool)> done)
{
    if (!m_io)
    {
        done(::fdatasync(m_fd) == 0);
        return;
    }
    if (!m_io->sync(m_fd, true, [done, alive = std::weak_ptr<bool>(m_alive)](int64_t res) {
            if (alive.lock())
                done(res >= 0);
        }))
        done(false);
}

size_t buffer_pool::trim(size_t to)
{
    // Entries of pages gone (released, evicted) are dropped from the clock as the hand passes them.
    size_t passes = 0;
    while (m_map.size() > to && !m_clock.empty() && passes < 2 * m_clock.size() + 2)
    {
        if (m_hand >= m_clock.size())
            m_hand = 0;
        const page_no p = m_clock[m_hand];
        slot* s = find(p);
        if (!s)
        {
            m_clock[m_hand] = m_clock.back();
            m_clock.pop_back();
            continue;
        }
        ++passes;
        if (s->dirty || s->referenced)
        {
            s->referenced = false;
            ++m_hand;
            continue;
        }
        drop_frame(p, *s);
        m_map.erase(p);
        ++m_evictions;
        m_clock[m_hand] = m_clock.back();
        m_clock.pop_back();
    }
    // The clock is kept no larger than twice what is resident, so released pages do not pile up in it.
    if (m_clock.size() > 2 * m_map.size() + 64)
    {
        m_clock.clear();
        for (const auto& [p, s] : m_map)
            m_clock.push_back(p);
        m_hand = 0;
    }
    return m_map.size() > m_bound ? std::min(m_dirty, m_map.size() - m_bound) : 0;
}

}   // namespace socketley::sql::db
