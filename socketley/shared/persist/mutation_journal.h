#pragma once
// An append-only journal of mutations between two snapshots, so a process
// killed mid-run loses at most one flush interval rather than everything
// since the last dump.
//
// Layout: a fixed magic, then an owner blob the caller supplies and judges,
// then records framed `u32 length | u32 crc32 | payload` -- length-prefixed
// because payloads carry newlines, and checksummed because a torn write must
// end the replay rather than replay garbage as a command.
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <functional>

#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

#include "../loop/blocking_write.h"
#include "../util/crc.h"
#include "../util/logging.h"
#include "record_frames.h"
#include "../util/byte_codec.h"


class mutation_journal
{
public:
    static constexpr char   magic[8]      = { 'S','K','L','J','R','N','L','1' };
    static constexpr size_t record_head   = 8;             // u32 length + u32 crc
    // Any length the head can state is data: a command is as long as the runtime's --read-buffer allows, and the CRC
    // and the file's end are what tell damage. A cap below that refused a long MSET on replay and cut every record
    // after it away.
    static constexpr size_t max_record    = UINT32_MAX;
    // What is held for a disk that takes nothing before the journal stops.
    static constexpr size_t max_pending   = size_t{256} << 20;

    // What a file at the journal's name turned out to be, judged before this
    // run writes a byte of its own.
    enum class probe_result : uint8_t
    {
        absent,        // no file, which is not an error
        empty,         // a journal with no complete record, whoever wrote it
        has_records,   // a journal with at least one complete record
        not_a_journal, // some other file at the journal's name
        unreadable,    // open or read failed
    };

    struct replay_stats
    {
        uint64_t records{0};
        uint64_t dropped_bytes{0};  // everything after the last complete record
        bool     torn{false};
        // A record that does not read with whole ones after it and no block of zeros between: damage inside the
        // file, at this byte, which nothing cuts.
        bool     damaged{false};
        uint64_t damaged_at{0};
        // The same with a block of zeros between, the hole a power cut leaves: cut like a tail, and the whole
        // records behind it, which had no sync of their own, counted.
        bool     hole{false};
        uint64_t hole_at{0};
        uint64_t dropped_records{0};
    };

    // What is said of a journal cut at a hole: where, and how many records behind it went with the cut.
    static std::string hole_text(const std::string& path, const replay_stats& st)
    {
        return path + " holds a block of zeros with " + std::to_string(st.dropped_records) +
               " whole record(s) behind it, as a power cut leaves that kept a later write and lost an earlier one; "
               "it is cut at byte " + std::to_string(st.hole_at) + " and those records are dropped: none of them "
               "was on the disk before the one that is lost";
    }

    // What a start says when it refuses a damaged journal: where the damage is and how to go on without what follows.
    static std::string damage_text(const std::string& path, uint64_t at)
    {
        return path + " is damaged at byte " + std::to_string(at) + ": the record there does not read, whole "
               "records follow it and no block of zeros lies between, so it is neither the tail a crash tore nor the "
               "hole a power cut leaves. Nothing starts on it. To go on without everything from that byte on: "
               "truncate -s " + std::to_string(at) + " " + path;
    }

    // Read the head and count complete records, filling `owner` with the blob
    // the writer stamped, so the caller can tell its own journal from one a
    // differently-sharded run left behind.
    static probe_result probe(const std::string& path, std::string& owner)
    {
        owner.clear();
        std::string data;
        if (!slurp(path, data))
            return ::access(path.c_str(), F_OK) == 0 ? probe_result::unreadable
                                                     : probe_result::absent;
        // A file of no bytes holds no records, which is what `empty` means,
        // and open_append writes the head over it.  Judging it not-a-journal
        // refused the start: creat(2) makes the file before the head is
        // written, so a full disk leaves exactly this and a cache that will
        // not come back until someone deletes an empty file.
        if (data.empty())
            return probe_result::empty;

        size_t off = 0;
        if (!take_header(data, off, owner))
            return probe_result::not_a_journal;

        replay_stats st;
        walk(data, off, nullptr, st);
        return st.records > 0 ? probe_result::has_records : probe_result::empty;
    }

    // Hand every complete record to `apply` in write order and stop at the
    // first torn or corrupt frame, because everything after it is a tail the
    // crash already took: also behind a block of zeros with whole records
    // after it (out.hole), which is said in the log. False, with out.damaged,
    // where whole records follow bytes that are no record and no such hole.
    static bool replay(const std::string& path,
                       const std::function<void(std::string_view)>& apply,
                       replay_stats& out)
    {
        out = replay_stats{};
        std::string data;
        if (!slurp(path, data))
            return false;
        size_t off = 0;
        std::string owner;
        if (!take_header(data, off, owner))
            return false;
        walk(data, off, &apply, out);
        if (out.hole)
            LOG_WARN(hole_text(path, out).c_str());
        return !out.damaged;
    }

    // replay() of a journal another process writes, open at `fd`, with the offset after its last complete record,
    // which tail() goes on from.
    static bool replay_fd(int fd, std::string& owner,
                          const std::function<void(std::string_view)>& apply,
                          uint64_t& end)
    {
        std::string data;
        size_t off = 0;
        if (!slurp_fd(fd, data) || !take_header(data, off, owner))
            return false;
        replay_stats st;
        walk(data, off, &apply, st);
        end = data.size() - st.dropped_bytes;
        return true;
    }

    // The complete records between `from`, where one begins, and `to`, in order; the offset after the last of them.
    static uint64_t tail(int fd, uint64_t from, uint64_t to,
                         const std::function<void(std::string_view)>& apply)
    {
        if (to <= from)
            return from;
        std::string data(static_cast<size_t>(to - from), '\0');
        size_t got = 0;
        while (got < data.size())
        {
            const ssize_t n = ::pread(fd, data.data() + got, data.size() - got,
                                      static_cast<off_t>(from + got));
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
            got += static_cast<size_t>(n);
        }
        data.resize(got);
        replay_stats st;
        walk(data, 0, &apply, st);
        return from + (data.size() - st.dropped_bytes);
    }

    // Open for appending, writing the head when the file is new or empty; an
    // existing head that does not match `owner` is refused here as well,
    // because the caller's probe and this open race nothing but a mistake.
    bool open_append(const std::string& path, std::string_view owner)
    {
        close();
        m_refusal.clear();
        const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_APPEND, 0600);
        if (fd < 0)
            return false;

        struct stat st{};
        if (::fstat(fd, &st) != 0)
        {
            ::close(fd);
            return false;
        }

        const size_t head = sizeof(magic) + 4 + owner.size();
        if (st.st_size == 0)
        {
            std::string h;
            h.reserve(head);
            h.append(magic, sizeof(magic));
            char len4[4];
            socketley::bytes::store32(len4, static_cast<uint32_t>(owner.size()));
            h.append(len4, 4);
            h.append(owner.data(), owner.size());
            if (!socketley::write_all(fd, h.data(), h.size()))
            {
                // Back to empty, or the next start finds a part of a header and refuses the journal for good.
                if (::ftruncate(fd, 0) != 0) {}
                ::close(fd);
                return false;
            }
        }
        else
        {
            std::string data;
            if (!slurp_fd(fd, data))
            {
                ::close(fd);
                return false;
            }
            size_t off = 0;
            std::string found;
            if (!take_header(data, off, found) || found != owner)
            {
                ::close(fd);
                return false;
            }
            // A torn tail is cut here, because replay stops at the first bad
            // frame and a record appended behind it could never be read back.
            replay_stats st;
            walk(data, off, nullptr, st);
            // Damage with whole records behind it is cut by nobody; a power cut's hole is cut like a tail.
            if (st.damaged)
            {
                m_refusal = damage_text(path, st.damaged_at);
                ::close(fd);
                return false;
            }
            if (st.torn &&
                ::ftruncate(fd, static_cast<off_t>(data.size() - st.dropped_bytes)) != 0)
            {
                ::close(fd);
                return false;
            }
            m_size = data.size() - st.dropped_bytes;
        }

        m_fd = fd;
        m_head = head;
        if (st.st_size == 0)
            m_size = head;
        m_pending.clear();
        m_given_up = false;
        return true;
    }

    // The records so far moved to `aside`, flushed first, and a fresh journal opened at `path` for what follows, so a
    // snapshot taken now holds exactly what is aside; false leaves the journal as it was.
    bool set_aside(const std::string& path, const std::string& aside, std::string_view owner)
    {
        if (m_fd < 0 || !flush())
            return false;
        if (::rename(path.c_str(), aside.c_str()) != 0)
            return false;
        if (open_append(path, owner))
            return true;
        if (::rename(aside.c_str(), path.c_str()) != 0) {}
        if (!open_append(path, owner)) {}
        return false;
    }

    void append(std::string_view record)
    {
        // A length the head cannot carry would be written short and read as damage; such a record is not kept.
        if (record.size() > max_record)
            return;
        // Bounded while the disk takes nothing: past it the journal stops, and the dump is the record from then on.
        if (m_given_up || m_pending.size() > max_pending)
        {
            m_given_up = true;
            m_pending.clear();
            return;
        }
        socketley::persist::append_frame(m_pending, socketley::persist::frame_crc::crc32,
                                         std::string_view(record.data(), record.size()));
    }

    // One write of whatever accumulated and no fsync: the page cache is the
    // promise, which covers a dead process but not a dead machine.  What was
    // delivered leaves the buffer even on a short write, so a retry cannot
    // append the same bytes twice.
    bool flush()
    {
        if (m_given_up)
            return false;
        if (m_fd < 0 || m_pending.empty())
            return true;
        size_t written = 0;
        const bool ok = socketley::write_all(m_fd, m_pending.data(),
                                             m_pending.size(), &written);
        m_pending.erase(0, written);
        m_size += written;
        return ok;
    }

    // What was appended since the file held `size` bytes taken out again, written or still held, so a change its
    // owner refused is in no later flush; false where the file could not be cut back.
    bool rewind(uint64_t size)
    {
        m_pending.clear();
        m_given_up = false;
        if (m_fd < 0 || size >= m_size)
            return true;
        if (::ftruncate(m_fd, static_cast<off_t>(size)) != 0)
            return false;
        m_size = size;
        return true;
    }

    // flush() and then the disk's own promise, for a record that must outlive a dead machine.
    bool sync()
    {
        return flush() && m_fd >= 0 && ::fdatasync(m_fd) == 0;
    }

    // Cut the records off behind a snapshot that now contains their effects,
    // buffer included, because both describe state the dump has absorbed.
    bool reset()
    {
        m_pending.clear();
        if (m_fd < 0)
            return true;
        if (::ftruncate(m_fd, static_cast<off_t>(m_head)) != 0)
            return false;
        m_size = m_head;
        return true;
    }

    void close()
    {
        if (m_fd >= 0)
            ::close(m_fd);
        m_fd = -1;
        m_size = 0;
        m_pending.clear();
    }

    // The descriptor given up to a caller that closes it itself, through a loop whose ring may still name it.
    int release()
    {
        const int fd = m_fd;
        m_fd = -1;
        m_size = 0;
        m_pending.clear();
        return fd;
    }

    bool   is_open() const       { return m_fd >= 0; }
    // Why the last open_append refused a journal that is damaged, empty where it did not.
    const std::string& refusal() const { return m_refusal; }
    // The descriptor, for a caller that syncs it off its loop after flush().
    int    fd() const            { return m_fd; }
    size_t pending_bytes() const { return m_pending.size(); }
    // What the journal holds, on disk and buffered, head included.
    uint64_t bytes() const       { return m_size + m_pending.size(); }
    // What its file holds, without what is buffered.
    uint64_t written() const     { return m_size; }

    ~mutation_journal() { close(); }

    mutation_journal() = default;
    mutation_journal(const mutation_journal&) = delete;
    mutation_journal& operator=(const mutation_journal&) = delete;

private:
    static bool slurp(const std::string& path, std::string& out)
    {
        const int fd = ::open(path.c_str(), O_RDONLY);
        if (fd < 0)
            return false;
        const bool ok = slurp_fd(fd, out);
        ::close(fd);
        return ok;
    }

    static bool slurp_fd(int fd, std::string& out)
    {
        struct stat st{};
        if (::fstat(fd, &st) != 0 || st.st_size < 0)
            return false;
        out.resize(static_cast<size_t>(st.st_size));
        size_t got = 0;
        while (got < out.size())
        {
            const ssize_t n = ::pread(fd, out.data() + got, out.size() - got,
                                      static_cast<off_t>(got));
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                return false;
            got += static_cast<size_t>(n);
        }
        return true;
    }

    static bool take_header(const std::string& data, size_t& off, std::string& owner)
    {
        if (data.size() < sizeof(magic) + 4
            || std::memcmp(data.data(), magic, sizeof(magic)) != 0)
            return false;
        const uint32_t olen = socketley::bytes::load32(data.data() + sizeof(magic));
        if (data.size() < sizeof(magic) + 4 + olen)
            return false;
        owner.assign(data.data() + sizeof(magic) + 4, olen);
        off = sizeof(magic) + 4 + olen;
        return true;
    }

    // The one frame walk both probe and replay use, so they cannot disagree
    // about where the last complete record ends.
    static void walk(const std::string& data, size_t off,
                     const std::function<void(std::string_view)>* apply,
                     replay_stats& st)
    {
        // A file whose size reached the disk before its last blocks did (a power cut under --fsync interval or never,
        // seen with dm-flakey) reads zeros there, and zeros frame as records: length 0, and 0 is the CRC32 of nothing.
        // So an empty frame with nothing but zeros after it is that tail, torn and cut, and one that begins a whole
        // block of zeros is the hole of a cut that kept a later write; one with data close after it is a record as
        // it was written.
        const auto zeros_from = [&](size_t at) {
            const size_t data_at = data.find_first_not_of('\0', at);
            return data_at == std::string::npos ||
                   socketley::persist::zero_block_between(data, at - socketley::persist::frame_head, data_at);
        };
        const size_t p = socketley::persist::walk_frames(data, off, socketley::persist::frame_crc::crc32, {},
                                                         [&](std::string_view rec, size_t at) {
                                                             if (rec.empty() && zeros_from(at))
                                                                 return false;
                                                             if (apply)
                                                                 (*apply)(rec);
                                                             ++st.records;
                                                             return true;
                                                         });
        st.dropped_bytes = data.size() - p;
        // Whole records behind the one that does not read: behind a block of zeros they are what a power cut kept
        // of writes never synced, and go with the cut; behind anything else the file is damaged, and nothing cuts it.
        const size_t next = st.dropped_bytes > 0
                                ? socketley::persist::whole_frame_after(data, p, socketley::persist::frame_crc::crc32)
                                : std::string::npos;
        if (next != std::string::npos && socketley::persist::zero_block_between(data, p, next))
        {
            st.hole    = true;
            st.hole_at = p;
            socketley::persist::walk_frames(data, next, socketley::persist::frame_crc::crc32, {},
                                            [&](std::string_view, size_t) { return ++st.dropped_records, true; });
        }
        else if (next != std::string::npos)
        {
            st.damaged    = true;
            st.damaged_at = p;
        }
        st.torn = st.dropped_bytes > 0 && !st.damaged;
    }

    int         m_fd{-1};
    size_t      m_head{0};
    uint64_t    m_size{0};
    std::string m_pending;
    // Set when m_pending outgrew max_pending with nothing written; cleared by the next open.
    bool m_given_up{false};
    std::string m_refusal;
};
