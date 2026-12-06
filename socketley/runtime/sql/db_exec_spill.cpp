// db_exec's spill files (plan sqldb_P61 8.7.3): what a sort or an aggregate holds past work_mem goes to an unnamed
// file of temp_dir, written and read through the ring's file_io when the statement has one.
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

#include "../../shared/loop/file_io.h"
#include "db_exec_internal.h"

namespace socketley::sql::db::exec
{

namespace
{

uint64_t g_spilled = 0;

// The ring's answer to one file operation, waited on by the coroutine that asked.
struct io_reply
{
    std::shared_ptr<std::optional<int64_t>> v = std::make_shared<std::optional<int64_t>>();
    std::shared_ptr<std::function<void()>> ready = std::make_shared<std::function<void()>>();
    // `keep` holds the buffer the kernel reads or fills until it answered, even when the statement went first.
    file_io::done cb(std::shared_ptr<const void> keep = nullptr) const
    {
        return [v = v, ready = ready, keep = std::move(keep)](int64_t r) {
            *v = r;
            if (*ready)
                (*ready)();
        };
    }
    std::function<void(std::function<void()>)> arm() const
    {
        return [v = v, ready = ready](std::function<void()> c) {
            if (*v)
                return c();
            *ready = std::move(c);
        };
    }
};

db_error io_error(const char* what, int64_t r)
{
    return db_error{r == -ENOSPC ? "53100" : "58030",
                    std::string("could not ") + what + " a temporary file: " + std::strerror(static_cast<int>(-r))};
}

}   // namespace

spill_file::~spill_file()
{
    if (m_fd >= 0)
        ::close(m_fd);
}

task<bool> spill_file::open()
{
    if (m_e.opt.temp_dir.empty())
    {
        m_e.fail("53200", "out of memory: work_mem exceeded and no temp_dir to spill to");
        co_return false;
    }
    const int flags = O_TMPFILE | O_RDWR | O_CLOEXEC;
    int64_t r = 0;
    if (m_e.opt.io)
    {
        io_reply rp;
        if (!m_e.opt.io->openat(AT_FDCWD, m_e.opt.temp_dir, flags, 0600, rp.cb()))
            r = -EAGAIN;
        else
        {
            if (!*rp.v)
                co_await wait_awaiter{m_e, rp.arm()};
            r = **rp.v;
        }
    }
    else
    {
        r = ::open(m_e.opt.temp_dir.c_str(), flags, 0600);
        if (r < 0)
            r = -errno;
    }
    if (r < 0)
    {
        m_e.fail(io_error("create", r));
        co_return false;
    }
    m_fd = static_cast<int>(r);
    co_return true;
}

task<bool> spill_file::append(std::string bytes, uint64_t& at)
{
    auto buf = std::make_shared<std::string>(std::move(bytes));
    const std::string_view v(*buf);
    co_return co_await write(std::move(buf), v, at);
}

task<bool> spill_file::append(std::string_view bytes, uint64_t& at)
{
    auto buf = std::make_shared<std::string>(bytes);
    const std::string_view v(*buf);
    co_return co_await write(std::move(buf), v, at);
}

task<bool> spill_file::append(std::shared_ptr<const void> owner, std::string_view bytes, uint64_t& at)
{
    co_return co_await write(std::move(owner), bytes, at);
}

// The bytes' owner is shared with the ring's callback: a statement ended while the write runs leaves them to the kernel.
task<bool> spill_file::write(std::shared_ptr<const void> keep, std::string_view bytes, uint64_t& at)
{
    if (m_fd < 0 && !co_await open())
        co_return false;
    at = m_size;
    int64_t r = 0;
    size_t done = 0;
    while (done < bytes.size())
    {
        if (m_e.opt.io)
        {
            io_reply rp;
            if (!m_e.opt.io->pwrite(m_fd, bytes.data() + done, static_cast<uint32_t>(bytes.size() - done), at + done,
                                    rp.cb(keep)))
                r = -EAGAIN;
            else
            {
                if (!*rp.v)
                    co_await wait_awaiter{m_e, rp.arm()};
                r = **rp.v;
            }
        }
        else
        {
            const ssize_t w = ::pwrite(m_fd, bytes.data() + done, bytes.size() - done, static_cast<off_t>(at + done));
            r = w < 0 ? -errno : w;
            if (r == -EINTR)
                continue;
        }
        if (r == 0)
            r = -ENOSPC;   // a write that takes nothing would loop forever: the disk is full
        if (r < 0)
            break;
        done += static_cast<size_t>(r);
    }
    if (r < 0)
    {
        m_e.fail(io_error("write", r));
        co_return false;
    }
    m_size += bytes.size();
    g_spilled += bytes.size();
    co_return true;
}

task<bool> spill_file::read(uint64_t off, uint32_t len, std::string& out)
{
    int64_t r = 0;
    if (m_e.opt.io)
    {
        // The read lands in out's own room, shared with the ring's callback until the read is done.
        io_reply rp;
        auto buf = std::make_shared<std::string>(std::move(out));
        buf->resize(len);
        if (!m_e.opt.io->pread(m_fd, buf->data(), len, off, rp.cb(buf)))
            r = -EAGAIN;
        else
        {
            if (!*rp.v)
                co_await wait_awaiter{m_e, rp.arm()};
            r = **rp.v;
        }
        out = std::move(*buf);
    }
    else
    {
        out.resize(len);
        for (;;)
        {
            const ssize_t g = ::pread(m_fd, out.data(), len, static_cast<off_t>(off));
            if (g < 0 && errno == EINTR)
                continue;
            r = g < 0 ? -errno : g;
            break;
        }
    }
    if (r < 0)
    {
        m_e.fail(io_error("read", r));
        co_return false;
    }
    out.resize(static_cast<size_t>(r));
    co_return true;
}

}   // namespace socketley::sql::db::exec

namespace socketley::sql::db
{

uint64_t spill_bytes_written() { return exec::g_spilled; }

}   // namespace socketley::sql::db
