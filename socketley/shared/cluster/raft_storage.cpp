#include "raft_storage.h"
#include "../persist/page_cache.h"

#include "../loop/event_loop.h"
#include "../persist/replaced_file.h"
#include "../persist/read_file.h"
#include "../util/crc.h"
#include "../util/byte_codec.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace socketley::raft::storage
{

// ─── records ───

namespace {

// Two record types only a segment's opening image uses: its base snapshot, and the mark that the image is whole.
constexpr uint8_t rec_base = 5;
constexpr uint8_t rec_seal = 6;

void frame(std::string& out, uint8_t type, const std::string& payload)
{
    bytes::append32(out, static_cast<uint32_t>(payload.size()));
    uint32_t crc = crc::crc32c(&type, 1);
    crc = crc::crc32c(payload.data(), payload.size(), crc);
    bytes::append32(out, crc);
    out += static_cast<char>(type);
    out += payload;
}

}   // namespace

void append_base(std::string& out, index_t index, term_t term)
{
    std::string p;
    bytes::append64(p, index);
    bytes::append64(p, term);
    frame(out, rec_base, p);
}

void append_seal(std::string& out)
{
    frame(out, rec_seal, {});
}

namespace {

struct cursor
{
    std::string_view in;
    size_t off = 0;

    bool u64(uint64_t& v)
    {
        if (in.size() - off < 8)
            return false;
        v = bytes::load64(in.data() + off);
        off += 8;
        return true;
    }

    bool u32(uint32_t& v)
    {
        if (in.size() - off < 4)
            return false;
        v = bytes::load32(in.data() + off);
        off += 4;
        return true;
    }

    bool bytes(std::string& s)
    {
        uint32_t n = 0;
        if (!u32(n) || n > in.size() - off)
            return false;
        s.assign(in.substr(off, n));
        off += n;
        return true;
    }

    bool ids(std::vector<node_id>& v)
    {
        uint32_t n = 0;
        if (!u32(n) || static_cast<uint64_t>(n) * 8 > in.size() - off)
            return false;
        v.resize(n);
        for (node_id& id : v)
            if (!u64(id))
                return false;
        return true;
    }

    bool done() const { return off == in.size(); }
};

bool parse_snapshot(std::string_view payload, snapshot& s)
{
    cursor c{payload};
    return c.u64(s.index) && c.u64(s.term) && c.ids(s.voters) && c.ids(s.learners) && c.bytes(s.data) && c.done();
}

// One record at `off`: false when what is there is not a whole record with a matching CRC.
bool next_record(std::string_view bytes, size_t off, uint8_t& type, std::string_view& payload, size_t& next)
{
    if (bytes.size() - off < record_header)
        return false;
    const uint32_t len = bytes::load32(bytes.data() + off);
    const uint32_t crc = bytes::load32(bytes.data() + off + 4);
    if (len > max_record || bytes.size() - off - record_header < len)
        return false;
    type = static_cast<uint8_t>(bytes[off + 8]);
    payload = bytes.substr(off + record_header, len);
    uint32_t c = crc::crc32c(&type, 1);
    c = crc::crc32c(payload.data(), payload.size(), c);
    if (c != crc)
        return false;
    next = off + record_header + len;
    return true;
}

// Whether what begins at `off` has the shape of a record of `len` bytes, asked before any of it is summed: a type this
// file holds, with the length that type's payload has.
bool record_shaped(std::string_view bytes, size_t off, uint32_t len)
{
    const char* p = bytes.data() + off + record_header;
    switch (static_cast<uint8_t>(bytes[off + 8]))
    {
        case static_cast<uint8_t>(record::hard):
        case rec_base:
            return len == 16;
        case static_cast<uint8_t>(record::truncate):
        case static_cast<uint8_t>(record::commit):
            return len == 8;
        case rec_seal:
            return len == 0;
        case static_cast<uint8_t>(record::entry):
            return len >= 21 && bytes::load32(p + 17) == len - 21;
        case static_cast<uint8_t>(record::snapshot):
            return len >= 28;
        default:
            return false;
    }
}

// Whether a record that reads whole begins anywhere after `from`. Every byte is a place one may begin, and summing a
// candidate costs its length: only what is shaped as a record is summed, and a tail made to look like records all the
// same is given up on past sixteen times its size, as one that may hold a record, which refuses the start.
bool whole_record_after(std::string_view bytes, size_t from)
{
    uint64_t budget = 16 * static_cast<uint64_t>(bytes.size() - from) + (64u << 20);
    for (size_t off = from + 1; off + record_header <= bytes.size(); ++off)
    {
        const uint32_t len = bytes::load32(bytes.data() + off);
        if (len > max_record || bytes.size() - off - record_header < len || !record_shaped(bytes, off, len))
            continue;
        if (len > budget)
            return true;
        budget -= len;
        uint8_t type = 0;
        std::string_view payload;
        size_t next = 0;
        if (next_record(bytes, off, type, payload, next))
            return true;
    }
    return false;
}

index_t last_of(const persisted& st)
{
    return st.log.empty() ? st.snap.index : st.log.back().index;
}

}   // namespace

void append_hard(std::string& out, const hard_state& h)
{
    std::string p;
    bytes::append64(p, h.term);
    bytes::append64(p, h.vote);
    frame(out, static_cast<uint8_t>(record::hard), p);
}

namespace {

// An entry record's 30 bytes before its data, the CRC summed over the data where it lies.
void entry_head(std::string& out, const entry& e)
{
    char pre[21];
    bytes::store64(pre, e.term);
    bytes::store64(pre + 8, e.index);
    pre[16] = static_cast<char>(e.type);
    bytes::store32(pre + 17, static_cast<uint32_t>(e.data.size()));
    const uint8_t type = static_cast<uint8_t>(record::entry);
    uint32_t crc = crc::crc32c(&type, 1);
    crc = crc::crc32c(pre, sizeof pre, crc);
    crc = crc::crc32c(e.data.data(), e.data.size(), crc);
    bytes::append32(out, static_cast<uint32_t>(sizeof pre + e.data.size()));
    bytes::append32(out, crc);
    out += static_cast<char>(type);
    out.append(pre, sizeof pre);
}

// A payload this big is written from where it lies rather than copied into the write's buffer.
constexpr size_t piece_min = 4096;
// The pieces one write takes at most, under the kernel's IOV_MAX of 1024.
constexpr size_t max_pieces = 1000;

}   // namespace

void append_entry(std::string& out, const entry& e)
{
    entry_head(out, e);
    out += e.data.str();
}

void append_truncate(std::string& out, index_t from)
{
    std::string p;
    bytes::append64(p, from);
    frame(out, static_cast<uint8_t>(record::truncate), p);
}

void append_commit(std::string& out, index_t commit)
{
    std::string p;
    bytes::append64(p, commit);
    frame(out, static_cast<uint8_t>(record::commit), p);
}

void append_snapshot(std::string& out, const snapshot& s)
{
    std::string p;
    bytes::append64(p, s.index);
    bytes::append64(p, s.term);
    bytes::append32(p, static_cast<uint32_t>(s.voters.size()));
    for (node_id v : s.voters)
        bytes::append64(p, v);
    bytes::append32(p, static_cast<uint32_t>(s.learners.size()));
    for (node_id l : s.learners)
        bytes::append64(p, l);
    bytes::append32(p, static_cast<uint32_t>(s.data.size()));
    p += s.data;
    frame(out, static_cast<uint8_t>(record::snapshot), p);
}

bool decode_snapshot_file(std::string_view bytes, snapshot& out)
{
    uint8_t type = 0;
    std::string_view payload;
    size_t next = 0;
    if (!next_record(bytes, 0, type, payload, next) || next != bytes.size()
        || type != static_cast<uint8_t>(record::snapshot))
        return false;
    return parse_snapshot(payload, out);
}

replay_result replay(std::string_view bytes, persisted& state)
{
    replay_result r;
    size_t off = 0;
    while (off < bytes.size())
    {
        uint8_t type = 0;
        std::string_view payload;
        size_t next = 0;
        if (!next_record(bytes, off, type, payload, next))
        {
            r.stopped = "torn or corrupt record at byte " + std::to_string(off);
            break;
        }

        cursor c{payload};
        bool ok = true;
        switch (type)
        {
        case static_cast<uint8_t>(record::hard):
        {
            hard_state h;
            ok = c.u64(h.term) && c.u64(h.vote) && c.done();
            if (ok)
                state.hard = h;
            break;
        }
        case static_cast<uint8_t>(record::entry):
        {
            entry e;
            uint8_t t = 0;
            ok = c.u64(e.term) && c.u64(e.index);
            if (ok && c.off < payload.size())
                t = static_cast<uint8_t>(payload[c.off++]);
            else
                ok = false;
            std::string data;
            ok = ok && t <= static_cast<uint8_t>(entry_type::config) && c.bytes(data) && c.done();
            if (!ok)
                break;
            e.type = static_cast<entry_type>(t);
            e.data = std::move(data);
            if (e.index <= state.snap.index)
                break;
            const index_t last = last_of(state);
            if (e.index > last + 1)
            {
                r.stopped = "entry " + std::to_string(e.index) + " leaves a gap after " + std::to_string(last);
                r.valid = off;
                return r;
            }
            if (e.index <= last)
            {
                entry& have = state.log[e.index - state.snap.index - 1];
                // A segment's image re-states entries the log already holds, which must not cut off what follows them.
                if (have.term == e.term)
                    break;
                state.log.resize(e.index - state.snap.index - 1);
            }
            state.log.push_back(std::move(e));
            break;
        }
        case static_cast<uint8_t>(record::truncate):
        {
            index_t from = 0;
            ok = c.u64(from) && c.done();
            if (ok)
                std::erase_if(state.log, [from](const entry& e) { return e.index >= from; });
            break;
        }
        case static_cast<uint8_t>(record::commit):
        {
            index_t commit = 0;
            ok = c.u64(commit) && c.done();
            if (ok)
                state.commit = std::max(state.commit, commit);
            break;
        }
        case rec_base:
        case rec_seal:
            break;
        default:
            ok = false;
        }
        if (!ok)
        {
            r.stopped = "unreadable record of type " + std::to_string(type) + " at byte " + std::to_string(off);
            break;
        }
        off = next;
    }
    r.valid = off;
    return r;
}

// ─── files ───

std::string segment_name(uint64_t seq)
{
    char buf[40];
    std::snprintf(buf, sizeof buf, "wal-%016" PRIx64 ".log", seq);
    return buf;
}

std::string snapshot_name(index_t index, term_t term)
{
    char buf[64];
    std::snprintf(buf, sizeof buf, "snap-%016" PRIx64 "-%016" PRIx64, index, term);
    return buf;
}

namespace {

bool parse_segment_name(const std::string& n, uint64_t& seq)
{
    unsigned long long s = 0;
    char tail[8] = {};
    if (n.size() != 4 + 16 + 4 || std::sscanf(n.c_str(), "wal-%16llx%4s", &s, tail) != 2 || std::strcmp(tail, ".log") != 0)
        return false;
    seq = s;
    return true;
}

bool parse_snapshot_name(const std::string& n, index_t& index, term_t& term)
{
    unsigned long long i = 0, t = 0;
    if (n.size() != 5 + 16 + 1 + 16 || std::sscanf(n.c_str(), "snap-%16llx-%16llx", &i, &t) != 2)
        return false;
    index = i;
    term  = t;
    return true;
}

bool fsync_dir(const std::string& dir)
{
    const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return false;
    const bool ok = ::fsync(fd) == 0;
    ::close(fd);
    return ok;
}

// Written, fsynced and renamed into place, so a crash leaves the old file or the new one and never half of either.
bool write_durably(const std::string& dir, const std::string& name, const std::string& data, std::string& err, bool sync)
{
    // The directory is synced by the caller, once for the files it puts in place together.
    return socketley::replace_file(dir + "/" + name, data, sync ? socketley::durability::data : socketley::durability::none,
                                   &err);
}

struct listing
{
    std::vector<uint64_t> segments;
    std::vector<std::pair<index_t, term_t>> snapshots;
    std::vector<std::string> temporaries;
};

bool list_dir(const std::string& dir, listing& out, std::string& err)
{
    DIR* d = ::opendir(dir.c_str());
    if (!d)
    {
        err = "cannot read " + dir + ": " + std::strerror(errno);
        return false;
    }
    while (const dirent* e = ::readdir(d))
    {
        const std::string n = e->d_name;
        uint64_t seq = 0;
        index_t i = 0;
        term_t t = 0;
        // <snapshot>.tmp, and <snapshot>.tmp.<pid>-<n> as each WAL names its own.
        if ((n.size() > 4 && n.compare(n.size() - 4, 4, ".tmp") == 0) || n.find(".tmp.") != std::string::npos)
            out.temporaries.push_back(n);
        else if (parse_segment_name(n, seq))
            out.segments.push_back(seq);
        else if (parse_snapshot_name(n, i, t))
            out.snapshots.emplace_back(i, t);
    }
    ::closedir(d);
    std::sort(out.segments.begin(), out.segments.end());
    return true;
}

bool ensure_dir(const std::string& dir, std::string& err)
{
    if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST)
    {
        err = "cannot create " + dir + ": " + std::strerror(errno);
        return false;
    }
    return true;
}

}   // namespace

bool initialize(const std::string& dir, const persisted& state, std::string& err, bool sync)
{
    if (!ensure_dir(dir, err))
        return false;

    std::string snap;
    append_snapshot(snap, state.snap);
    if (!write_durably(dir, snapshot_name(state.snap.index, state.snap.term), snap, err, sync))
        return false;

    std::string seg;
    append_base(seg, state.snap.index, state.snap.term);
    append_hard(seg, state.hard);
    for (const entry& e : state.log)
        append_entry(seg, e);
    append_seal(seg);
    if (!write_durably(dir, segment_name(1), seg, err, sync))
        return false;

    if (sync && !fsync_dir(dir))
    {
        err = "cannot fsync " + dir + ": " + std::strerror(errno);
        return false;
    }
    return true;
}

bool recover(const std::string& dir, recovery& out, std::string& err)
{
    out = recovery{};
    if (!ensure_dir(dir, err))
        return false;
    listing ls;
    if (!list_dir(dir, ls, err))
        return false;

    // The directory is synced at the end only when something was taken from it: one a crash brings back goes again.
    bool removed = !ls.temporaries.empty();
    for (const std::string& t : ls.temporaries)
    {
        ::unlink((dir + "/" + t).c_str());
        out.notes.push_back("removed the unfinished " + t);
    }

    if (ls.segments.empty())
    {
        if (!ls.snapshots.empty())
        {
            err = dir + " holds snapshots but no log segment, so its votes and entries are gone";
            return false;
        }
        return true;
    }

    // The newest segment whose opening image is whole decides the snapshot; a newer, unsealed one is a rotation that never finished.
    size_t k = ls.segments.size();
    std::string newest;
    index_t base_index = 0;
    term_t  base_term  = 0;
    for (; k > 0; --k)
    {
        const std::string path = dir + "/" + segment_name(ls.segments[k - 1]);
        if (!socketley::read_whole_file(path, newest))
        {
            err = "cannot read " + path + ": " + std::strerror(errno);
            return false;
        }
        uint8_t type = 0;
        std::string_view payload;
        size_t next = 0;
        bool sealed = false;
        if (next_record(newest, 0, type, payload, next) && type == rec_base && payload.size() == 16)
        {
            base_index = bytes::load64(payload.data());
            base_term  = bytes::load64(payload.data() + 8);
            for (size_t off = next; next_record(newest, off, type, payload, next); off = next)
                if (type == rec_seal)
                {
                    sealed = true;
                    break;
                }
        }
        if (sealed)
            break;
        if (k != ls.segments.size())
        {
            err = path + " is not a whole segment though a newer one exists; refusing to guess what was acknowledged";
            return false;
        }
        ::unlink(path.c_str());
        removed = true;
        out.notes.push_back("discarded " + segment_name(ls.segments[k - 1]) + ", a rotation that did not finish");
    }
    if (k == 0)
    {
        err = dir + " holds no whole log segment";
        return false;
    }

    {
        std::string snap_bytes;
        const std::string snap_path = dir + "/" + snapshot_name(base_index, base_term);
        if (!socketley::read_whole_file(snap_path, snap_bytes) || !decode_snapshot_file(snap_bytes, out.state.snap)
            || out.state.snap.index != base_index || out.state.snap.term != base_term)
        {
            err = dir + "/" + segment_name(ls.segments[k - 1]) + " is based on " + snap_path + ", which is missing or corrupt";
            return false;
        }
    }

    // The segments up to it in order are the log's writes since the oldest one kept, entries the snapshot holds skipped.
    std::vector<std::pair<uint64_t, index_t>> live;
    for (size_t j = 0; j < k; ++j)
    {
        const uint64_t seq = ls.segments[j];
        const bool last = j + 1 == k;
        const std::string path = dir + "/" + segment_name(seq);
        std::string older;
        if (!last && !socketley::read_whole_file(path, older))
        {
            err = "cannot read " + path + ": " + std::strerror(errno);
            return false;
        }
        const std::string& bytes = last ? newest : older;
        const replay_result r = replay(bytes, out.state);
        // Where each entry the log kept was last written, for reading a released one back.
        out.offsets.resize(out.state.log.size());
        index_t max = 0;
        uint8_t type = 0;
        std::string_view payload;
        size_t next = 0;
        for (size_t off = 0; off < r.valid && next_record(bytes, off, type, payload, next); off = next)
        {
            if (type != static_cast<uint8_t>(record::entry) || payload.size() < 21)
                continue;
            const term_t t = bytes::load64(payload.data());
            const index_t i = bytes::load64(payload.data() + 8);
            max = std::max(max, i);
            if (i > out.state.snap.index && i - out.state.snap.index <= out.state.log.size()
                && out.state.log[i - out.state.snap.index - 1].term == t)
                out.offsets[i - out.state.snap.index - 1] = {seq, off};
        }
        // A whole record past the stop is no torn tail but damage inside what was synced, and acknowledged with it.
        if (!r.stopped.empty() && whole_record_after(bytes, r.valid))
        {
            err = path + " holds whole records after a damaged one (" + r.stopped + "), so what it acknowledged "
                  "cannot be told; this node does not start on it. Move its Raft directory away and let it rejoin";
            return false;
        }
        // An older segment's torn tail is a commit hint written unsynced after its last write, left as it is.
        if (!r.stopped.empty() && last)
        {
            // Nothing past an unsynced record was acknowledged, so the tail after the last whole record is dropped.
            const int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
            if (fd < 0 || ::ftruncate(fd, static_cast<off_t>(r.valid)) != 0 || ::fsync(fd) != 0)
            {
                if (fd >= 0)
                    ::close(fd);
                err = "cannot truncate the torn tail of " + path + ": " + std::strerror(errno);
                return false;
            }
            ::close(fd);
            out.notes.push_back("truncated " + segment_name(seq) + " at byte " + std::to_string(r.valid) + " of "
                                + std::to_string(bytes.size()) + " (" + r.stopped + ")");
        }
        if (last)
        {
            out.segment     = path;
            out.segment_seq = seq;
            out.segment_len = r.valid;
            out.segment_max = max;
        }
        else
            live.emplace_back(seq, max);
    }

    // The oldest segments whose every entry the snapshot holds are garbage, as are the other snapshots; only a prefix,
    // since a later segment's truncation may undo entries of an earlier one kept.
    size_t gone = 0;
    while (gone < live.size() && live[gone].second <= out.state.snap.index)
        ::unlink((dir + "/" + segment_name(live[gone++].first)).c_str());
    removed = removed || gone > 0;
    out.older.assign(live.begin() + static_cast<std::ptrdiff_t>(gone), live.end());
    for (const auto& [si, st] : ls.snapshots)
        if (si != base_index || st != base_term)
        {
            ::unlink((dir + "/" + snapshot_name(si, st)).c_str());
            removed = true;
        }
    if (removed && !fsync_dir(dir))
    {
        err = "cannot fsync " + dir + ": " + std::strerror(errno);
        return false;
    }
    return true;
}

// ─── the io_uring writer ───

wal::~wal()
{
    for (int* fd : {&m_fd, &m_dir_fd, &m_tmp_fd, &m_next_fd, &m_snap_fd})
    {
        if (*fd < 0)
            continue;
        if (m_loop)
            m_loop->close_fd(*fd);
        else
            ::close(*fd);
        *fd = -1;
    }
    for (old_segment& o : m_old)
    {
        if (m_loop)
            m_loop->close_fd(o.fd);
        else
            ::close(o.fd);
    }
}

bool wal::open(event_loop& loop, const std::string& dir, const recovery& rec, std::string& err)
{
    static std::atomic<uint64_t> instances{0};
    m_tmp_tag = std::to_string(::getpid()) + "-" + std::to_string(++instances);
    m_loop = &loop;
    m_dir  = dir;
    m_dir_fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (m_dir_fd < 0)
    {
        err = "cannot open " + dir + ": " + std::strerror(errno);
        return false;
    }
    m_fd = ::open(rec.segment.c_str(), O_RDWR | O_CLOEXEC);
    if (m_fd < 0)
    {
        err = "cannot open " + rec.segment + ": " + std::strerror(errno);
        return false;
    }
    m_seq = rec.segment_seq;
    m_off = rec.segment_len;
    m_max = rec.segment_max;
    for (const auto& [seq, max] : rec.older)
    {
        const std::string path = dir + "/" + segment_name(seq);
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0)
        {
            err = "cannot open " + path + ": " + std::strerror(errno);
            return false;
        }
        m_old.push_back(old_segment{seq, fd, max});
    }
    for (const auto& [seq, off] : rec.offsets)
        m_offsets.push_back(loc{seq, off});
    m_offsets_from = rec.state.snap.index + 1;
    // The log is read only at a recovery: written past the page cache where the filesystem takes it, else let go of
    // it once synced (finish).
    m_write_flags = page_cache::write_flags(m_fd);
    m_owner_token = loop.register_owner(this);
    return true;
}

bool wal::sync_initial(const recovery& rec, done_fn done)
{
    m_snap_fd = ::open((m_dir + "/" + snapshot_name(rec.state.snap.index, rec.state.snap.term)).c_str(),
                       O_RDONLY | O_CLOEXEC);
    if (m_snap_fd < 0 || !room(3))
        return false;
    m_used = 0;
    m_chain_ok = true;
    m_chain_err.clear();
    m_initial = true;
    m_loop->submit_fsync(m_snap_fd, true, chain_req(op_fsync), true);
    m_loop->submit_fsync(m_fd, true, chain_req(op_fsync), true);
    m_loop->submit_fsync(m_dir_fd, false, chain_req(op_fsync), false);
    m_inflight = 3;
    m_done = std::move(done);
    return true;
}

bool wal::room(unsigned n)
{
    return (!room_for_test || room_for_test(n)) && m_loop->reserve_sqes(n);
}

io_request* wal::chain_req(uint8_t kind)
{
    io_request* r = &m_reqs[m_used++];
    *r = io_request{};
    r->owner = this;
    r->type  = static_cast<op_type>(kind);
    return r;
}

bool wal::persist(const ready& r, const node& n, done_fn done)
{
    m_deferred = false;
    if (m_failed || busy() || !m_loop)
        return false;

    m_used     = 0;
    m_chain_ok = true;
    m_chain_err.clear();
    m_new_snap = 0;
    m_rotating = false;
    m_buf.clear();
    m_spans.clear();
    m_payloads.clear();
    m_mark = 0;
    m_closed_len = 0;
    m_new_offsets.clear();
    m_new_truncate = 0;

    if (!r.snap)
    {
        if (r.hard)
            append_hard(m_buf, *r.hard);
        if (r.truncate_from)
        {
            append_truncate(m_buf, r.truncate_from);
            m_new_truncate = r.truncate_from;
        }
        if (!add_entries(r.append, m_off))
            return false;
        // Riding on a write made anyway: a commit index alone is never worth its own sync.
        if (m_write_len > 0 && n.persists_commit() && n.commit_index() > m_commit_written)
        {
            append_commit(m_buf, n.commit_index());
            m_commit_written = n.commit_index();
        }
        close_pieces();
        if (m_write_len == 0)
            return false;
        // A ring without room this moment (its completions not yet reaped) is no failure: deferred, so the caller sends
        // nothing of `r` and asks again, rather than writing nothing and going on as though it were durable.
        if (!room(2))
        {
            m_deferred = true;
            return false;
        }
        m_loop->submit_file_writev(m_fd, m_iov.data(), static_cast<uint32_t>(m_iov.size()), m_off,
                                   chain_req(op_file_write), true, m_write_flags);
        m_loop->submit_fsync(m_fd, true, chain_req(op_fsync), false);
        m_inflight = 2;
        m_done     = std::move(done);
        m_bytes   += m_write_len;
        return true;
    }

    // A snapshot starts a new segment: snapshot file, then the ready's own records behind a base record, then the
    // directory; the log's older entries stay where they were written.
    const snapshot& s = *r.snap;
    m_snap_buf.clear();
    append_snapshot(m_snap_buf, s);
    m_snap_path = m_dir + "/" + snapshot_name(s.index, s.term);
    // A name of this WAL's own: a WAL stopped with its rotation on the ring and the directory opened again at once
    // leave two chains running, and with one name the old one's rename took the new one's temporary.
    m_tmp_path  = m_snap_path + ".tmp." + m_tmp_tag;
    m_next_seq  = m_seq + 1;

    append_base(m_buf, s.index, s.term);
    append_hard(m_buf, hard_state{n.term(), n.vote()});
    // A snapshot from the leader replaces the log: what the older segments hold past it is cut here.
    if (r.truncate_from)
    {
        append_truncate(m_buf, r.truncate_from);
        m_new_truncate = r.truncate_from;
    }
    if (!add_entries(r.append, 0))
        return false;
    if (n.persists_commit())
    {
        append_commit(m_buf, n.commit_index());
        m_commit_written = n.commit_index();
    }
    append_seal(m_buf);
    close_pieces();
    m_next_len = m_write_len;

    // The ring's room first, so a deferred rotation leaves no files begun.
    if (!room(6))
    {
        m_buf.clear();
        m_deferred = true;
        return false;
    }
    // Creating the two files is the one synchronous step: open(O_CREAT) touches only the cached directory.
    m_tmp_fd = ::open(m_tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    const std::string next_path = m_dir + "/" + segment_name(m_next_seq);
    m_next_fd = ::open(next_path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (m_tmp_fd < 0 || m_next_fd < 0)
    {
        m_failed = true;
        m_error  = "cannot start a WAL segment in " + m_dir + ": " + std::strerror(errno);
        return false;
    }

    m_snap_k = m_used;
    m_loop->submit_file_write(m_tmp_fd, m_snap_buf.data(), static_cast<uint32_t>(m_snap_buf.size()), 0,
                              chain_req(op_file_write), true, m_write_flags);
    m_loop->submit_fsync(m_tmp_fd, false, chain_req(op_fsync), true);
    m_loop->submit_renameat(m_dir_fd, m_tmp_path.c_str(), m_dir_fd, m_snap_path.c_str(), chain_req(op_rename), true);
    m_loop->submit_file_writev(m_next_fd, m_iov.data(), static_cast<uint32_t>(m_iov.size()), 0,
                               chain_req(op_file_write), true, m_write_flags);
    m_loop->submit_fsync(m_next_fd, false, chain_req(op_fsync), true);
    m_loop->submit_fsync(m_dir_fd, false, chain_req(op_fsync), false);
    m_inflight = 6;
    m_new_snap = s.index;
    m_rotating = true;
    m_done     = std::move(done);
    m_bytes   += m_snap_buf.size() + m_write_len;
    return true;
}

bool wal::add_entries(const std::vector<entry>& entries, uint64_t base)
{
    for (const entry& e : entries)
    {
        const entry* src = &e;
        // Only entries not yet durable are written, and the log lets go of an entry's bytes only once it is.
        if (e.data.away())
        {
            m_failed = true;
            m_error  = "entry " + std::to_string(e.index) + " to be written in " + m_dir + " holds no bytes";
            return false;
        }
        m_new_offsets.emplace_back(src->index, base + m_closed_len + (m_buf.size() - m_mark));
        entry_head(m_buf, *src);
        if (src->data.size() < piece_min || m_spans.size() + 3 > max_pieces)
        {
            m_buf += src->data.str();
            continue;
        }
        // The buffer so far is one piece and the payload the next, written where it lies.
        m_spans.emplace_back(m_mark, m_buf.size() - m_mark);
        m_closed_len += m_buf.size() - m_mark;
        m_payloads.push_back(src->data);
        m_spans.emplace_back(SIZE_MAX, m_payloads.size() - 1);
        m_closed_len += src->data.size();
        m_mark = m_buf.size();
    }
    return true;
}

void wal::close_pieces()
{
    if (m_buf.size() > m_mark)
        m_spans.emplace_back(m_mark, m_buf.size() - m_mark);
    m_iov.clear();
    m_write_len = 0;
    for (const auto& [at, len] : m_spans)
    {
        iovec v{};
        if (at == SIZE_MAX)
        {
            v.iov_base = const_cast<char*>(m_payloads[len].data());
            v.iov_len  = m_payloads[len].size();
        }
        else
        {
            v.iov_base = m_buf.data() + at;
            v.iov_len  = len;
        }
        if (v.iov_len == 0)
            continue;
        m_iov.push_back(v);
        m_write_len += v.iov_len;
    }
}

bool wal::load(index_t index, term_t term, std::string& out) const
{
    if (index < m_offsets_from || index - m_offsets_from >= m_offsets.size() || m_fd < 0)
        return false;
    const loc at = m_offsets[index - m_offsets_from];
    int fd = at.seq == m_seq ? m_fd : -1;
    for (const old_segment& o : m_old)
        if (o.seq == at.seq)
            fd = o.fd;
    if (fd < 0)
        return false;
    const uint64_t off = at.off;
    char head[record_header + 21];
    if (::pread(fd, head, sizeof head, static_cast<off_t>(off)) != static_cast<ssize_t>(sizeof head))
        return false;
    const uint32_t len = bytes::load32(head);
    if (len < 21 || len > max_record || static_cast<uint8_t>(head[8]) != static_cast<uint8_t>(record::entry)
        || bytes::load64(head + record_header) != term || bytes::load64(head + record_header + 8) != index
        || bytes::load32(head + record_header + 17) != len - 21)
        return false;
    std::string rec(record_header + len, '\0');
    size_t got = 0;
    while (got < rec.size())
    {
        const ssize_t n = ::pread(fd, rec.data() + got, rec.size() - got, static_cast<off_t>(off + got));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        got += static_cast<size_t>(n);
    }
    uint8_t type = 0;
    std::string_view p;
    size_t next = 0;
    if (!next_record(rec, 0, type, p, next))
        return false;
    out.assign(p.substr(21));
    return true;
}

void wal::note_commit(const node& n, bool last)
{
    if (!n.persists_commit() || n.commit_index() <= m_commit_written || m_failed || m_fd < 0)
        return;
    // A chain that does not land leaves a gap before the record, where recovery stops: the hint is lost, nothing more.
    const bool behind = busy() && last && !m_initial && !m_rotating && m_inflight > 0 && m_write_len > 0;
    if (busy() && !behind)
        return;
    const uint64_t at = behind ? m_off + m_write_len : m_off;
    std::string rec;
    append_commit(rec, n.commit_index());
    // A short or failed write is overwritten by the next chain, which starts at the same offset.
    if (::pwrite(m_fd, rec.data(), rec.size(), static_cast<off_t>(at)) != static_cast<ssize_t>(rec.size()))
        return;
    m_commit_written = n.commit_index();
    if (behind)
        return;
    m_off   += rec.size();
    m_bytes += rec.size();
}

void wal::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));

    for (auto it = m_unlinks.begin(); it != m_unlinks.end(); ++it)
        if (&(*it)->req == req)
        {
            m_unlinks.erase(it);
            return;
        }

    if (m_inflight == 0)
        return;
    --m_inflight;

    const size_t k = static_cast<size_t>(req - m_reqs);
    if (cqe->res < 0)
    {
        if (m_chain_ok)
            m_chain_err = std::string(io_op_name(req->type)) + " failed: " + std::strerror(-cqe->res);
        m_chain_ok = false;
    }
    else if (req->type == op_file_write)
    {
        const uint64_t want = (m_rotating && k == m_snap_k) ? m_snap_buf.size() : m_write_len;
        if (static_cast<uint64_t>(cqe->res) != want)
        {
            m_chain_ok  = false;
            m_chain_err = "short write of " + std::to_string(cqe->res) + " of " + std::to_string(want) + " bytes";
        }
    }
    else if (req->type == op_fsync)
    {
        ++m_fsyncs;
    }

    if (m_inflight == 0)
        finish();
}

void wal::finish()
{
    if (m_initial)
    {
        m_initial = false;
        m_loop->close_fd(m_snap_fd);
        m_snap_fd = -1;
        if (!m_chain_ok)
        {
            m_failed = true;
            m_error  = "the first sync of " + m_dir + " failed (" + m_chain_err + ")";
        }
        done_fn done = std::move(m_done);
        m_done = nullptr;
        if (done)
            done(m_chain_ok);
        return;
    }
    // Where the writes could not go past the page cache, what this chain synced is let go of it now: clean pages, so
    // the drop does not wait on the disk.
    if (m_chain_ok && m_write_flags == 0)
    {
        if (m_rotating)
        {
            page_cache::drop(m_tmp_fd, 0, 0, true);
            page_cache::drop(m_next_fd, 0, 0, true);
        }
        else
            page_cache::drop(m_fd, m_off, m_write_len, true);
    }
    if (m_rotating)
    {
        if (m_tmp_fd >= 0)
            m_loop->close_fd(m_tmp_fd);
        m_tmp_fd = -1;
        if (m_chain_ok)
        {
            // The segment left stays open for reading back what it holds past the snapshot.
            m_old.push_back(old_segment{m_seq, m_fd, m_max});
            m_fd      = m_next_fd;
            m_next_fd = -1;
            m_seq     = m_next_seq;
            m_off     = m_next_len;
            m_max     = 0;
            note_offsets(m_seq);
            // What the snapshot holds is never read back.
            while (!m_offsets.empty() && m_offsets_from <= m_new_snap)
            {
                m_offsets.pop_front();
                ++m_offsets_from;
            }
            if (m_offsets.empty())
                m_offsets_from = std::max(m_offsets_from, m_new_snap + 1);
        }
        else if (m_next_fd >= 0)
        {
            m_loop->close_fd(m_next_fd);
            m_next_fd = -1;
        }
    }
    else if (m_chain_ok)
    {
        m_off += m_write_len;
        note_offsets(m_seq);
    }
    // The payloads written where they lay are the log's again alone.
    m_payloads.clear();

    if (!m_chain_ok)
    {
        m_failed = true;
        m_error  = "WAL write in " + m_dir + " failed (" + m_chain_err + ")";
    }
    else if (m_rotating)
    {
        sweep_old(m_new_snap);
    }

    done_fn done = std::move(m_done);
    m_done = nullptr;
    if (done)
        done(m_chain_ok);
}

void wal::note_offsets(uint64_t seq)
{
    if (m_new_truncate >= m_offsets_from && m_new_truncate - m_offsets_from < m_offsets.size())
        m_offsets.resize(m_new_truncate - m_offsets_from);
    for (const auto& [i, o] : m_new_offsets)
    {
        m_max = std::max(m_max, i);
        if (m_offsets.empty())
            m_offsets_from = i;
        if (i < m_offsets_from)
            continue;
        // An entry written again cuts what followed it, as the log does.
        const size_t k = i - m_offsets_from;
        if (k > m_offsets.size())
        {
            m_offsets.clear();
            m_offsets_from = i;
        }
        else if (k < m_offsets.size())
            m_offsets.resize(k);
        m_offsets.push_back(loc{seq, o});
    }
}

void wal::sweep_old(index_t snap)
{
    // Only the oldest ones go, since a later segment's truncation may undo entries of an earlier one kept.
    while (!m_old.empty() && m_old.front().max <= snap)
    {
        m_loop->close_fd(m_old.front().fd);
        m_old.pop_front();
    }
    listing ls;
    std::string err;
    if (!list_dir(m_dir, ls, err))
        return;
    std::vector<std::string> doomed;
    for (uint64_t seq : ls.segments)
        if (seq < m_seq && std::none_of(m_old.begin(), m_old.end(), [seq](const old_segment& o) { return o.seq == seq; }))
            doomed.push_back(segment_name(seq));
    for (const auto& [i, t] : ls.snapshots)
        if (i != snap)
            doomed.push_back(snapshot_name(i, t));
    for (std::string& name : doomed)
    {
        auto op = std::make_unique<unlink_op>();
        op->path      = std::move(name);
        op->req.owner = this;
        op->req.type  = op_unlink;
        if (m_loop->submit_unlinkat(m_dir_fd, op->path.c_str(), &op->req))
            m_unlinks.push_back(std::move(op));
    }
}

uint32_t wal::retire()
{
    if (!m_loop)
        return 0;
    const uint32_t tok = m_owner_token;
    m_owner_token = 0;
    m_loop->deregister_owner(this);
    return tok;
}

}   // namespace socketley::raft::storage
