#include "sync_run.h"
#include "../../shared/util/string_fill.h"
#include "sync_instance.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <climits>
#include <cstdlib>
#include <linux/openat2.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>

#include <openssl/evp.h>
#include <shared_mutex>

#include "../../shared/util/logging.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/text_list.h"
#include "../../shared/persist/paths.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/storage/s3_client.h"
#include "../../shared/storage/s3_delta.h"
#include "../../shared/util/xxhash.h"
#include "../storage/s3_names.h"
#include "../storage/object_format.h"
#include "../../shared/http/url.h"
#include "../../shared/storage/storage_target.h"

namespace socketley::sync
{

namespace fs = std::filesystem;
using socketley::http_answer;
using socketley::http_peer;
using socketley::http_request;

namespace
{

// Directory entries looked at in one loop turn: enough that a large tree is walked quickly, few enough that a stop
// is answered within a turn.
constexpr int walk_slice_entries = 512;
// How long a target is given to answer one object.
constexpr int answer_secs = 120;
// A file larger than this goes in parts, since one request carries at most 5 GiB and a part lost costs only itself.
constexpr uint64_t multipart_above = 512ull << 20;
// A changed file of at least this much is sent as its difference from the storage's copy where the storage can.
constexpr uint64_t delta_min = 4ull << 20;
constexpr uint64_t part_size = 64ull << 20;
// A file up to this size goes in the request's own buffer: below it the copy costs less than sendfile's four syscalls.
constexpr uint64_t inline_body_max = 8u << 10;
// Exchanges in flight to one target at once: a small file costs a round trip and the far side's sync, which several
// at a time overlap; the AWS CLI's default is ten.
constexpr int lanes_per_target = 8;
// How long after a target stopped answering the directory is walked again for it.
constexpr int retry_secs = 30;
// A file is brought from the storage in ranges this large, so one that is cut off costs only its last range.
constexpr uint64_t fetch_range_bytes = 8ull << 20;
// How often the storage is listed when --every says nothing.
constexpr int default_pull_secs = 60;
// Where a file brought from the storage is written until it is whole, below --dir so the rename is atomic.
constexpr const char* temp_dir = ".socketley-sync";
// The most fetched files whose sync is in the ring at once.
constexpr size_t max_placing = 32;
// Folders synced at once at the end of a listing, each holding a descriptor and a kernel worker.
constexpr size_t max_folder_syncs = 16;
// The objects one listing of the storage may name, each kept until the pull is decided (SOCKETLEY_SYNC_MAX_LISTED).
constexpr int64_t max_listed_default = 4'000'000;

size_t listed_bound()
{
    static const size_t n = static_cast<size_t>(
        std::max<int64_t>(settings::number<int64_t>("SOCKETLEY_SYNC_MAX_LISTED").value_or(max_listed_default), 1));
    return n;
}
// One read of inotify takes this much: some hundred events, more than a burst of saves makes.
constexpr uint32_t watch_buf_size = 64 * 1024;
// A file is looked at once it is written and closed, moved in, touched or removed; one merely created is still being
// written, and is looked at when it is closed. Links are not followed, so a watch never leaves --dir.
constexpr uint32_t watch_mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_ATTRIB | IN_CREATE |
                                IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR | IN_DONT_FOLLOW | IN_EXCL_UNLINK;


// The text of the first <name> element of an S3 answer, empty when it has none.
std::string xml_text(std::string_view xml, std::string_view name)
{
    const std::string open = "<" + std::string(name) + ">", close = "</" + std::string(name) + ">";
    const size_t a = xml.find(open);
    if (a == std::string_view::npos)
        return {};
    const size_t from = a + open.size();
    const size_t b = xml.find(close, from);
    if (b == std::string_view::npos)
        return {};
    std::string out(xml.substr(from, b - from));
    // An ETag in XML has its quotes written as entities.
    for (size_t q; (q = out.find("&quot;")) != std::string::npos;)
        out.replace(q, 6, "\"");
    return out;
}

// Every <name> element of `xml` in order, its text as xml_text would give it.
std::vector<std::string_view> xml_blocks(std::string_view xml, std::string_view name)
{
    const std::string open = "<" + std::string(name) + ">", close = "</" + std::string(name) + ">";
    std::vector<std::string_view> out;
    for (size_t at = 0;;)
    {
        const size_t a = xml.find(open, at);
        if (a == std::string_view::npos)
            return out;
        const size_t b = xml.find(close, a + open.size());
        if (b == std::string_view::npos)
            return out;
        out.push_back(xml.substr(a + open.size(), b - a - open.size()));
        at = b + close.size();
    }
}

// The five entities XML escapes text with, written back as the characters they stand for.
std::string xml_unescape(std::string s)
{
    static constexpr std::pair<std::string_view, char> ents[] = {
        {"&lt;", '<'}, {"&gt;", '>'}, {"&quot;", '"'}, {"&apos;", '\''}, {"&amp;", '&'}};
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();)
    {
        bool hit = false;
        if (s[i] == '&')
            for (const auto& [e, c] : ents)
                if (std::string_view(s).substr(i, e.size()) == e)
                {
                    out += c;
                    i += e.size();
                    hit = true;
                    break;
                }
        if (!hit)
            out += s[i++];
    }
    return out;
}

// An ETag as its value, without the quotes one side writes and another may not.
std::string_view bare_etag(std::string_view e)
{
    while (!e.empty() && e.front() == '"')
        e.remove_prefix(1);
    while (!e.empty() && e.back() == '"')
        e.remove_suffix(1);
    return e;
}

int64_t mtime_of(const struct stat& st)
{
    return int64_t(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec;
}

// `rel` below the folder `root` names, resolved by the kernel so no link leads out of it: -1 with EXDEV where one would,
// and with ELOOP at any link at all when `links` is false.
int open_beneath(int root, const std::string& rel, int flags, bool links = true)
{
    struct open_how how{};
    how.flags = static_cast<uint64_t>(flags | O_CLOEXEC);
    how.resolve = RESOLVE_BENEATH | (links ? RESOLVE_NO_MAGICLINKS : RESOLVE_NO_SYMLINKS);
    const long r = ::syscall(__NR_openat2, root, rel.empty() ? "." : rel.c_str(), &how, sizeof how);
    return r < 0 ? -1 : static_cast<int>(r);
}

// `n` bytes of `fd` from its start appended to `out` when the page cache holds them all, else `out` left as it was.
bool append_cached(std::string& out, int fd, uint64_t n)
{
    if (n == 0)
        return true;
    const size_t at = out.size();
    bool whole = false;
    socketley::string_fill(out, at + n, [&](char* p, size_t len) {
        iovec v{p + at, n};
        whole = ::preadv2(fd, &v, 1, 0, RWF_NOWAIT) == static_cast<ssize_t>(n);
        return whole ? len : at;
    });
    return whole;
}

// The folder `rel` below `root`, each one missing on the way made inside the one before it when `make` says so.
int dir_beneath(int root, const std::string& rel, bool make)
{
    if (rel.empty())
        return open_beneath(root, rel, O_PATH | O_DIRECTORY);
    int dir = -1;
    for (size_t end = rel.find('/');; end = rel.find('/', end + 1))
    {
        const std::string upto = rel.substr(0, end);
        int fd = open_beneath(root, upto, O_PATH | O_DIRECTORY);
        if (fd < 0 && errno == ENOENT && make)
        {
            const size_t slash = upto.rfind('/');
            const std::string name = upto.substr(slash == std::string::npos ? 0 : slash + 1);
            if (::mkdirat(dir >= 0 ? dir : root, name.c_str(), 0777) == 0 || errno == EEXIST)
                fd = open_beneath(root, upto, O_PATH | O_DIRECTORY);
        }
        const int err = errno;
        if (dir >= 0)
            ::close(dir);
        if (fd < 0)
        {
            errno = err;
            return -1;
        }
        dir = fd;
        if (end == std::string::npos)
            return dir;
    }
}

// The folder part of `rel` and its last name.
std::pair<std::string, std::string> split_rel(const std::string& rel)
{
    const size_t slash = rel.rfind('/');
    if (slash == std::string::npos)
        return {std::string(), rel};
    return {rel.substr(0, slash), rel.substr(slash + 1)};
}

// Every segment of a key encoded as S3 signs it, the separators kept.
std::string encode_key(std::string_view key)
{
    std::string out;
    socketley::http::url_encode_to(out, key, true);
    return out;
}

}   // namespace

bool read_sync_credentials(const std::string& path, sync_credentials& out, std::string& why)
{
    // The one credentials file of a storage's clients (S18).
    return socketley::storage::read_storage_credentials(path, out, why);
}

sync_run::sync_run(sync_instance& rt, event_loop& loop)
    : m_rt(rt), m_loop(loop), m_io(loop, this), m_resolver(1)
{
}

sync_run::~sync_run()
{
    if (m_root_fd >= 0)
        ::close(m_root_fd);
}

bool sync_run::resolve_targets(std::string& why)
{
    sync_credentials cred;
    if (!read_sync_credentials(std::string(m_rt.get_credentials()), cred, why))
        return false;

    for (const auto& one : m_rt.storage_targets())
    {
        sync_target_spec spec;
        if (!parse_sync_target(one, spec, why))
            return false;
        target t;
        t.name = spec.name;
        t.bucket = spec.bucket;
        t.runtime = spec.runtime;
        t.cred = cred;
        // An address is parsed now, so a bad one is refused before the job starts; a runtime's port is in the
        // daemon's map, once that has arrived.
        if (!spec.url.empty())
        {
            if (!socketley::parse_http_url(spec.url, t.http, why))
                return false;
            t.addressed = true;
        }
        m_targets.push_back(std::move(t));
    }
    return !m_targets.empty();
}

bool sync_run::ensure_address(target& t)
{
    if (!t.lanes.empty())
        return true;
    if (!t.addressed)
    {
        runtime_manager* mgr = m_rt.get_runtime_manager();
        if (!mgr)
            return false;
        uint16_t port = 0;
        std::string type;
        {
            std::shared_lock lock(mgr->mutex);
            // The port the map carries, not effective_port(): a replica of another runtime is a generic object that
            // does not know its type's default, so asking for the effective one answers zero for every one of them.
            if (const runtime_instance* rt = mgr->get(t.runtime))
            {
                port = rt->get_port();
                type = type_to_string(rt->get_type());
            }
        }
        if (!type.empty() && type != "storage")
        {
            if (!t.told)
                note(t.runtime + " is a " + type + " runtime, not a storage");
            t.told = true;
            return false;
        }
        if (!port)
        {
            // The map has not come down yet, or the runtime is not there; the next turn asks again.
            if (!t.told)
                note(t.runtime + ": no storage runtime of that name is listening here" +
                     (t.runtime.find('.') != std::string::npos
                          ? "; a host is named by its URL, as in https://" + t.runtime + "/" + t.bucket
                          : std::string{}));
            t.told = true;
            return false;
        }
        std::string why;
        if (!socketley::parse_http_url("http://127.0.0.1:" + std::to_string(port), t.http, why))
            return false;
        t.told = false;
    }
    for (int i = 0; i < lanes_per_target; ++i)
    {
        auto l = std::make_unique<lane>();
        l->peer = std::make_unique<http_peer>(m_loop, m_io, m_resolver, t.http, std::string{},
                                              "sync " + std::string(m_rt.get_name()) + " -> " + t.name);
        t.lanes.push_back(std::move(l));
    }
    t.lanes.front()->peer->prime();
    return true;
}

bool sync_run::start(std::string& why)
{
    const fs::path index = sync_index_path(m_rt.get_name());
    std::error_code ec;
    fs::create_directories(index.parent_path(), ec);
    if (ec)
    {
        why = index.parent_path().string() + ": " + ec.message();
        return false;
    }
    char root[PATH_MAX];
    m_root_real = ::realpath(std::string(m_rt.get_dir()).c_str(), root) ? root : std::string(m_rt.get_dir());
    if (m_root_fd >= 0)
        ::close(m_root_fd);
    m_root_fd = ::open(std::string(m_rt.get_dir()).c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (m_root_fd < 0)
    {
        why = std::string(m_rt.get_dir()) + ": " + std::strerror(errno);
        return false;
    }
    // The directory and the prefix decide which object a path is, so an index kept for others is begun again.
    const std::string scope = std::string(m_rt.get_dir()) + "\n" + std::string(m_rt.get_prefix());
    // Its writes and syncs go through the ring, so a disk that takes seconds over one holds up nothing else of this
    // job: its exchanges, its inotify and the daemon's link to its worker go on meanwhile.
    m_index.attach(m_io, [this](const std::string& what) { note(what); });
    if (!m_index.open(index.string(), scope, why))
        return false;
    if (!resolve_targets(why))
        return false;
    // A target no longer named is no longer this job's to remove things from.
    std::vector<std::string> names;
    for (const auto& t : m_targets)
        names.push_back(t.name);
    m_index.retain(names);

    for (std::string_view ex = m_rt.get_exclude(); !ex.empty();)
    {
        std::string_view one = take_item(ex);
        // `*.tmp, *.md` is how a list is written by hand, and a pattern starting with a space matches nothing.
        while (!one.empty() && (one.front() == ' ' || one.front() == '\t'))
            one.remove_prefix(1);
        while (!one.empty() && (one.back() == ' ' || one.back() == '\t'))
            one.remove_suffix(1);
        if (!one.empty())
            m_exclude.add(one);
    }

    // What is being brought from the storage is no file of this side's until it is whole.
    if (pulls())
        m_exclude.add(temp_dir);

    m_stats.indexed = m_index.size();
    // A host given by name is resolved on the pool's thread, whose answers wake this loop only once it is attached.
    if (!m_resolver.attach(m_io))
        say("the resolver cannot be waited for, so a target named by a host is not reached");
    for (auto& t : m_targets)
        ensure_address(t);

    // Changes are seen as they happen; without inotify the walk on --every is what sees them.
    m_inotify = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (m_inotify < 0)
        say(std::string("inotify: ") + std::strerror(errno) + "; changes are seen at the walk --every asks for");
    else
        m_watch_buf = std::make_unique<char[]>(watch_buf_size);

    // Both ways, the storage is listed first: a file here the index does not know is then told from the storage's
    // copy of it before either is carried over the other.
    if (pulls())
        m_pull_due = true;
    else
        begin_walk();
    if (pushes())
        arm_watch();
    arm_tick(true);
    return true;
}

void sync_run::stop()
{
    m_stopped = true;
    for (auto& t : m_targets)
        for (auto& l : t.lanes)
        {
            l->peer->stop();
            if (l->get)
                fetch_end(t, *l, false);
        }
    m_iter.reset();
    m_walking = false;
    // What was brought or removed here is still recorded, once its folder is synced.
    settle_folders();
    m_index.flush();
    // Through the loop, which cancels the read standing on it; its completion still comes here, which is why a
    // stopped run is kept until drained().
    if (m_inotify >= 0)
        m_loop.close_fd(m_inotify);
    m_inotify = -1;
    m_watches.clear();
    if (m_tick_armed)
        m_loop.submit_timeout_remove(&m_tick_req);
    if (m_soon_armed)
        m_loop.submit_timeout_remove(&m_soon_req);
    // A resolve in progress is waited out here, which the system resolver's own timeout bounds.
    m_resolver.retire(m_loop);
}

bool sync_run::drained() const
{
    return m_loop.owner_drained(this);
}

void sync_run::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    // The tick only wakes the loop, whose turn calls on_loop_turn(); that is all it is for.
    if (req == &m_tick_req)
    {
        m_tick_armed = false;
        return;
    }
    if (req == &m_soon_req)
    {
        m_soon_armed = false;
        return;
    }
    m_io.on_cqe(cqe);
}

void sync_run::arm_tick(bool soon)
{
    if (m_stopped)
        return;
    // Soon while there is a walk to slice or work queued, else once a second: often enough for a stalled exchange,
    // a retry and --every, and an idle loop otherwise sleeps until something completes.
    if (soon)
    {
        if (m_soon_armed)
            return;
        m_soon_ts = __kernel_timespec{0, 1000000};
        m_soon_req = io_request{};
        m_soon_req.owner = this;
        m_soon_req.type = op_timeout;
        m_soon_armed = m_loop.submit_timeout(&m_soon_ts, &m_soon_req);
        return;
    }
    if (m_tick_armed)
        return;
    m_tick_ts = __kernel_timespec{1, 0};
    m_tick_req = io_request{};
    m_tick_req.owner = this;
    m_tick_req.type = op_timeout;
    m_tick_armed = m_loop.submit_timeout(&m_tick_ts, &m_tick_req);
}

size_t sync_run::open_connections() const
{
    size_t n = 0;
    for (const auto& t : m_targets)
        for (const auto& l : t.lanes)
            if (l->busy)
                ++n;
    return n;
}

bool sync_run::excluded(const std::string& rel, bool dir) const
{
    // Every folder on the way down is asked too, so a key the storage lists under an excluded folder is out as the
    // walk keeps it out; a pattern with no slash names an entry at any depth, as a .gitignore line does.
    return m_exclude.excluded(rel, dir);
}

std::string sync_run::key_of(const std::string& rel) const
{
    std::string prefix(m_rt.get_prefix());
    if (prefix.empty())
        return rel;
    if (prefix.back() != '/')
        prefix += '/';
    return prefix + rel;
}

void sync_run::say(const std::string& what)
{
    if (what == m_logged)
        return;
    // The worker's log already names the runtime.
    LOG_WARN(what.c_str());
    m_logged = what;
}

void sync_run::note(const std::string& what)
{
    m_stats.last_error = what;
    ++m_stats.failures;
    ++m_stats.failing;
    // Once per change of what is wrong, so a host that is down for a day is one line and not one per file.
    say(what);
}

void sync_run::begin_walk()
{
    if (m_stopped || m_walking || !pushes())
        return;
    m_rewalk = false;
    std::error_code ec;
    m_iter = std::make_unique<fs::recursive_directory_iterator>(
        fs::path(m_rt.get_dir()), fs::directory_options::skip_permission_denied, ec);
    if (ec)
    {
        note(std::string(m_rt.get_dir()) + ": " + ec.message());
        m_iter.reset();
        m_last_walk = std::chrono::steady_clock::now();
        owe_retry();
        return;
    }
    // Read again at every walk, so credentials put right or rotated are used without a restart.
    sync_credentials cred;
    std::string why;
    if (read_sync_credentials(std::string(m_rt.get_credentials()), cred, why))
    {
        for (auto& t : m_targets)
            t.cred = cred;
    }
    else
        note(why);
    watch_dir({});
    m_seen.clear();
    m_walking = true;
    m_walk_started = std::chrono::steady_clock::now();
}

bool sync_run::walk_slice()
{
    const fs::recursive_directory_iterator end;
    const std::string root(m_rt.get_dir());
    const std::string base = root.ends_with('/') ? root : root + "/";
    for (int n = 0; n < walk_slice_entries; ++n)
    {
        if (!m_iter || *m_iter == end)
            return true;
        std::error_code ec;
        const fs::directory_entry& de = **m_iter;
        std::string rel = de.path().string();
        // The path below --dir, which is what the index keys by and what the key is built from.
        if (rel.size() > base.size() && rel.compare(0, base.size(), base) == 0)
            rel.erase(0, base.size());
        const bool is_file = de.is_regular_file(ec) && !ec;
        if (!is_file && de.is_directory(ec) && !ec)
        {
            // An excluded directory is not walked at all, so `node_modules` or `.git` keeps its whole tree out.
            if (excluded(rel, true))
                m_iter->disable_recursion_pending();
            else if (!de.is_symlink(ec))
                watch_dir(rel);
            else
                m_iter->disable_recursion_pending();
        }
        if (is_file && !excluded(rel))
        {
            m_seen.push_back(rel);
            check_path(rel);
        }
        m_iter->increment(ec);
        if (ec)
        {
            // What follows the error was not seen, and is not gone for that.
            note("walking " + root + ": " + ec.message());
            return true;
        }
    }
    return false;
}

void sync_run::end_walk()
{
    m_walking = false;
    m_iter.reset();
    m_last_walk = std::chrono::steady_clock::now();
    // What the index holds and the walk did not see is gone from this side, so it is taken off the far side too --
    // but only what is provably gone: a walk that broke off, a directory it could not read and a file excluded
    // since all leave things unseen that are still here, and are left where they were carried.
    std::sort(m_seen.begin(), m_seen.end());
    std::vector<std::string> gone;
    for (const auto& entry : m_index.all())
        if (!std::binary_search(m_seen.begin(), m_seen.end(), entry.first.path))
            gone.push_back(entry.first.path);
    std::sort(gone.begin(), gone.end());
    gone.erase(std::unique(gone.begin(), gone.end()), gone.end());
    // A directory that is suddenly empty is far likelier a disk that is not mounted than a user who deleted every
    // file, and taking the whole bucket away on that guess cannot be undone.
    if (m_seen.empty() && !gone.empty())
    {
        note(std::string(m_rt.get_dir()) + " is empty, and " + std::to_string(gone.size()) +
             " files were carried from it: nothing is removed from the storage. Is it mounted? If the files were "
             "deleted on purpose, delete them from the storage by hand");
        gone.clear();
    }
    for (const auto& path : gone)
        if (provably_gone(path))
            for (auto& t : m_targets)
                if (m_index.find(t.name, path))
                    t.queue.push_back(job{'d', path, 0, 0});
    m_seen.clear();
    m_seen.shrink_to_fit();
    std::string why;
    if (!m_index.compact(why))
        note(why);
    m_index.flush();
}

bool sync_run::provably_gone(const std::string& rel) const
{
    struct stat st{};
    const std::string full = std::string(m_rt.get_dir()) + "/" + rel;
    if (::lstat(full.c_str(), &st) != 0)
        return errno == ENOENT || errno == ENOTDIR;
    // A link to nothing is a file this side no longer has, as much as a deleted one.
    return S_ISLNK(st.st_mode) && ::stat(full.c_str(), &st) != 0 && (errno == ENOENT || errno == ENOTDIR);
}

bool sync_run::inside(const std::string& full, std::string* real) const
{
    char buf[PATH_MAX];
    if (!::realpath(full.c_str(), buf))
        return false;
    const std::string_view r(buf);
    const bool in = r == m_root_real || (r.size() > m_root_real.size() && r.starts_with(m_root_real) &&
                                         (m_root_real == "/" || r[m_root_real.size()] == '/'));
    if (real)
        real->assign(r);
    return in;
}

int sync_run::lstat_beneath(const std::string& rel, struct stat& st) const
{
    const int fd = open_beneath(m_root_fd, rel, O_PATH | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    const int r = ::fstat(fd, &st);
    ::close(fd);
    return r;
}

void sync_run::check_path(const std::string& rel)
{
    // Looked at from the folder's descriptor, and as a link first: a plain file, nearly every one, takes one call.
    struct stat st{};
    const int at = m_root_fd >= 0 ? m_root_fd : AT_FDCWD;
    const std::string full = at == AT_FDCWD ? std::string(m_rt.get_dir()) + "/" + rel : std::string();
    const char* name = at == AT_FDCWD ? full.c_str() : rel.c_str();
    bool there = ::fstatat(at, name, &st, AT_SYMLINK_NOFOLLOW) == 0;
    const bool link = there && S_ISLNK(st.st_mode);
    if (link)
        there = ::fstatat(at, name, &st, 0) == 0;
    if (there)
    {
        if (!S_ISREG(st.st_mode))
            return;
        // A link is carried as what it names only when that is below --dir: one pointing out would send a file the
        // job was never given, which anyone who may write in --dir could choose.
        if (link && !inside(std::string(m_rt.get_dir()) + "/" + rel, nullptr))
        {
            say(rel + " is a link to a file outside " + std::string(m_rt.get_dir()) + ", which is not carried");
            return;
        }
        const int64_t mtime = mtime_of(st);
        for (auto& t : m_targets)
        {
            const index_entry* had = m_index.find(t.name, rel);
            // Size and time are what a local file is told to have changed by; the etag says the same of the far
            // side and is compared when `in` is carried.
            if (had && had->size == uint64_t(st.st_size) && had->mtime_ns == mtime)
                continue;
            t.queue.push_back(job{'p', rel, uint64_t(st.st_size), mtime});
        }
        return;
    }
    // Anything unreadable rather than gone stays where it was carried.
    if (!provably_gone(rel))
        return;
    for (auto& t : m_targets)
        if (m_index.find(t.name, rel))
            t.queue.push_back(job{'d', rel, 0, 0});
}

void sync_run::check_rename(const std::string& from, const std::string& to)
{
    struct stat st{}, lst{};
    const std::string full = std::string(m_rt.get_dir()) + "/" + to;
    const bool plain = ::lstat(full.c_str(), &lst) == 0 && S_ISREG(lst.st_mode) && ::stat(full.c_str(), &st) == 0;
    bool all = plain;
    for (auto& t : m_targets)
    {
        const index_entry* had = plain ? m_index.find(t.name, from) : nullptr;
        if (!had || had->size != uint64_t(st.st_size) || had->mtime_ns != mtime_of(st) || m_index.find(t.name, to))
        {
            all = false;
            continue;
        }
        t.queue.push_back(job{'m', to, uint64_t(st.st_size), mtime_of(st), from});
    }
    // A target that did not hold the old name as it is takes the new one and loses the old as any change does.
    if (!all)
    {
        check_path(from);
        check_path(to);
    }
}

void sync_run::watch_dir(const std::string& rel)
{
    if (m_inotify < 0 || m_watch_full)
        return;
    const std::string full = rel.empty() ? std::string(m_rt.get_dir()) : std::string(m_rt.get_dir()) + "/" + rel;
    const int wd = ::inotify_add_watch(m_inotify, full.c_str(), watch_mask);
    if (wd < 0)
    {
        if (errno == ENOSPC)
        {
            m_watch_full = true;
            say("inotify has no watch left (fs.inotify.max_user_watches): changes below " + full +
                 " and the directories after it are seen at the walk --every asks for");
        }
        return;
    }
    // The same directory reached again keeps its descriptor, under the path it now has.
    m_watches[wd] = rel;
    m_stats.watched = m_watches.size();
}

void sync_run::arm_watch()
{
    if (m_stopped || m_inotify < 0 || m_watch_armed)
        return;
    if (!m_io.pread(m_inotify, m_watch_buf.get(), watch_buf_size, file_io::at_stream,
                    [this](int64_t res) { on_watch(res); }))
    {
        say("inotify: the ring took no read; changes are seen at the walk --every asks for");
        return;
    }
    m_watch_armed = true;
}

void sync_run::on_watch(int64_t res)
{
    m_watch_armed = false;
    if (m_stopped || res == -ECANCELED)
        return;
    if (res < 0)
    {
        if (res != -EAGAIN && res != -EINTR)
        {
            say(std::string("inotify: ") + std::strerror(int(-res)) + "; changes are seen at the walk --every asks for");
            return;
        }
        arm_watch();
        return;
    }
    const char* p = m_watch_buf.get();
    const char* end = p + res;
    while (p + sizeof(struct inotify_event) <= end)
    {
        struct inotify_event ev;
        std::memcpy(&ev, p, sizeof ev);
        const char* name = p + sizeof(struct inotify_event);
        p += sizeof(struct inotify_event) + ev.len;
        if (p > end)
            break;
        if (ev.mask & IN_Q_OVERFLOW)
        {
            m_rewalk = true;
            continue;
        }
        if (ev.mask & IN_IGNORED)
        {
            m_watches.erase(ev.wd);
            m_stats.watched = m_watches.size();
            continue;
        }
        const auto w = m_watches.find(ev.wd);
        if (w == m_watches.end())
            continue;
        // The directory itself went, or the disk under it: what was below it is for a walk to find gone.
        if (ev.mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_UNMOUNT))
        {
            // One moved away keeps its watch, which would name its files under the path it no longer has; a walk
            // watches it again if it is still below --dir, and watches --dir itself again in any case.
            if (ev.mask & IN_MOVE_SELF)
            {
                ::inotify_rm_watch(m_inotify, ev.wd);
                m_watches.erase(w);
                m_stats.watched = m_watches.size();
            }
            m_rewalk = true;
            continue;
        }
        if (ev.len == 0)
            continue;
        const std::string leaf(name, ::strnlen(name, ev.len));
        const std::string rel = w->second.empty() ? leaf : w->second + "/" + leaf;
        if (excluded(rel, (ev.mask & IN_ISDIR) != 0))
            continue;
        if (ev.mask & IN_ISDIR)
        {
            // A directory that came brings files no event will name, and one that went takes files with it.
            m_rewalk = true;
            continue;
        }
        // Created and not yet closed is still being written; the close says when it is whole.
        if ((ev.mask & IN_CREATE) && !(ev.mask & ~(IN_CREATE | IN_ISDIR)))
            continue;
        // A rename's halves are paired by their cookie, so the storage renames rather than takes the bytes again.
        if ((ev.mask & IN_MOVED_FROM) && ev.cookie)
        {
            m_moved_from[ev.cookie] = rel;
            continue;
        }
        if ((ev.mask & IN_MOVED_TO) && ev.cookie)
            if (const auto mf = m_moved_from.find(ev.cookie); mf != m_moved_from.end())
            {
                m_renamed.emplace_back(std::move(mf->second), rel);
                m_moved_from.erase(mf);
                continue;
            }
        m_changed.insert(rel);
    }
    // An old name whose new one did not come with it moved out of --dir: it is gone here.
    for (auto& [cookie, from] : m_moved_from)
        m_changed.insert(std::move(from));
    m_moved_from.clear();
    arm_watch();
}

http_request sync_run::signed_request(const target& t, std::string_view method, const std::string& rel,
                                      std::string_view query, std::vector<std::pair<std::string, std::string>> extra,
                                      std::string body) const
{
    const std::string key = "/" + t.bucket + "/" + encode_key(key_of(rel));
    // The one signed head of a storage's clients (H11).
    http_request rq;
    rq.head = socketley::storage::signed_head(t.http, t.cred, method, key, std::string(query), std::move(extra), -1,
                                              "socketley-sync");
    rq.body = std::move(body);
    rq.answer_secs = answer_secs;
    return rq;
}

void sync_run::carry(target& t, lane& l, job j)
{
    // Opened by the path it resolves to, and only below --dir, so a link changed since it was looked at cannot
    // point the upload anywhere else -- and that path is walked again by the kernel beneath the folder's own
    // descriptor, because a second walk by name let a folder on the way be swapped for a link to anywhere between
    // the check and the open: whoever may write in --dir had the daemon upload a file of its choosing from outside.
    // A path with no link on it is that path already, so the walk by name is needed only where the kernel met one.
    int raw = open_beneath(m_root_fd, j.path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW, false);
    if (raw < 0 && errno == ELOOP)
    {
        std::string real;
        if (!inside(std::string(m_rt.get_dir()) + "/" + j.path, &real) || real.size() <= m_root_real.size())
        {
            l.busy = false;
            return;
        }
        const std::string below = real.substr(m_root_real == "/" ? 1 : m_root_real.size() + 1);
        raw = open_beneath(m_root_fd, below, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    }
    struct stat st{};
    if (raw < 0 || ::fstat(raw, &st) != 0 || !S_ISREG(st.st_mode))
    {
        const int err = raw < 0 ? errno : EINVAL;
        if (raw >= 0)
            ::close(raw);
        l.busy = false;
        // Gone since it was looked at is what a removal is for, and that is queued when it is seen gone.
        if (err != ENOENT)
            note(j.path + ": " + std::strerror(err));
        return;
    }
    // Closed through the loop, which holds it open while a splice the ring has not reported still names it; one
    // allocation, the descriptor aliased inside it.
    struct held
    {
        event_loop* loop;
        int fd;
        ~held() { loop->close_fd(fd); }
    };
    auto h = std::make_shared<held>(&m_loop, raw);
    std::shared_ptr<int> fd(h, &h->fd);
    // The file as it is now, not as the walk saw it: one written since is sent whole at its new length, and one
    // the index already holds at this size and time is not sent twice.
    job now = std::move(j);
    now.size = uint64_t(st.st_size);
    now.mtime_ns = mtime_of(st);
    std::string base;
    if (const index_entry* had = m_index.find(t.name, now.path))
    {
        if (had->size == now.size && had->mtime_ns == now.mtime_ns)
        {
            l.busy = false;
            return;
        }
        base = had->etag;
    }
    // A large file the storage has a copy of goes as its difference from that copy, where the storage can say it.
    if (now.size >= delta_min && !base.empty() && t.delta >= 0)
    {
        send_delta(t, l, now, fd, std::move(base));
        return;
    }
    send_whole(t, l, now, fd);
}

void sync_run::send_whole(target& t, lane& l, const job& j, std::shared_ptr<int> fd)
{
    const job& now = j;
    if (now.size > multipart_above)
    {
        begin_upload(t, l, now, fd);
        return;
    }
    std::vector<std::pair<std::string, std::string>> headers = {
        {"content-length", std::to_string(now.size)},
        // The time the file had here, so a job carried back out later knows it.
        {"x-amz-meta-mtime", storage::mtime_meta_value(now.mtime_ns)}};
    if (const auto c = condition(t, now.path); !c.first.empty())
        headers.push_back(c);
    http_request rq = signed_request(t, "PUT", now.path, {}, std::move(headers));
    // A small file read whole leaves with its head in one write, and its descriptor is closed now.
    if (now.size <= inline_body_max && append_cached(rq.head, *fd, now.size))
        fd.reset();
    else
        socketley::storage::body_from_file(rq, fd, 0, now.size, t.http.tls);
    l.peer->exchange(std::move(rq), [this, &t, &l, now, fd](http_answer a) {
        if (a.status / 100 == 2)
            carried(t, l, now, std::string(a.header("etag")));
        else
            refused(t, l, now, a);
    });
}

// The copy's signature asked for (which also says whether the target can give the copy's blocks); the file read
// a piece at a time and searched for those blocks, its MD5 beside; then one PUT of the literals and the blocks' numbers,
// which the storage rebuilds the file from and commits whole or not at all. Anything that does not go so -- a target
// without the extension, a copy that is not the one last carried, more literal than is worth it, a refused PUT --
// sends the file whole; a file written to while it was read goes again once it is written.
void sync_run::send_delta(target& t, lane& l, const job& j, std::shared_ptr<int> fd, std::string base)
{
    namespace delta = socketley::s3::delta;
    // Sums by XXH64 asked for; a storage from before answers MD5's, and the file's check is then its MD5 too.
    const std::string query = std::string(delta::query) + "=" + std::string(delta::xxh64_version);
    const auto whole = [this, &t, &l, j, fd]() { send_whole(t, l, j, fd); };
    // A signature fetched for this file before, on a try the file's writing cut short, is the copy's still: the
    // storage refuses the PUT (412) where the copy changed since.
    const std::string sig_key = t.name + '\0' + j.path;
    const auto go = [this, &t, &l, j, fd, base, whole, query, sig_key](std::shared_ptr<delta::signature> sig)
    {
        struct pass
        {
            std::shared_ptr<delta::signature> sig;
            std::unique_ptr<socketley::block_delta::matcher> search;
            delta::token_writer out;
            EVP_MD_CTX* md5{EVP_MD_CTX_new()};
            bool by_md5{true};
            socketley::xxhash::xxh64_state xxh{0};
            std::string buf;
            uint64_t off{0};
            bool too_much{false};
            ~pass() { EVP_MD_CTX_free(md5); }
        };
        auto p = std::make_shared<pass>();
        p->sig = sig;
        p->by_md5 = sig->kind == socketley::block_delta::sum_kind::md5;
        EVP_DigestInit_ex(p->md5, EVP_md5(), nullptr);
        pass* raw = p.get();
        const uint64_t budget = std::min<uint64_t>(delta::max_body, j.size / 2);
        p->search = std::make_unique<socketley::block_delta::matcher>(
            sig->sums, sig->layout.block, sig->layout.remainder, sig->seed, sig->strong, 1u << 20,
            [raw, budget](std::string_view bytes)
            {
                if (raw->too_much)
                    return;
                raw->out.literal(bytes);
                raw->too_much = raw->out.size() > budget;
            },
            [raw](uint32_t k)
            {
                if (!raw->too_much)
                    raw->out.block(k);
            },
            sig->kind);
        p->buf.resize(256u << 10);
        auto step = std::make_shared<std::function<void()>>();
        std::weak_ptr<std::function<void()>> w_step = step;
        *step = [this, &t, &l, j, fd, base, whole, query, p, w_step, sig_key]()
        {
            auto step = w_step.lock();
            if (!step)
                return;
            if (p->too_much)
            {
                whole();
                return;
            }
            if (p->off < j.size)
            {
                const auto n = static_cast<uint32_t>(std::min<uint64_t>(p->buf.size(), j.size - p->off));
                if (!m_io.pread(*fd, p->buf.data(), n, p->off, [p, step, whole](int64_t r)
                    {
                        if (r <= 0)
                        {
                            whole();
                            return;
                        }
                        const std::string_view got(p->buf.data(), static_cast<size_t>(r));
                        if (p->by_md5)
                            EVP_DigestUpdate(p->md5, got.data(), got.size());
                        else
                            p->xxh.update(got.data(), got.size());
                        p->search->feed(got);
                        p->off += static_cast<uint64_t>(r);
                        (*step)();
                    }))
                    whole();
                return;
            }
            p->search->finish();
            if (p->too_much)
            {
                m_delta_sigs.erase(sig_key);
                whole();
                return;
            }
            // Written to while it was read: neither its difference nor its whole is the file yet. It goes again once
            // it is written, as an upload in parts does.
            struct stat st{};
            if (::fstat(*fd, &st) != 0 || uint64_t(st.st_size) != j.size || mtime_of(st) != j.mtime_ns)
            {
                l.busy = false;
                note(j.path + ": changed while it was read; it is carried again once it is written");
                owe_retry();
                return;
            }
            static constexpr char digits[] = "0123456789abcdef";
            std::string check_hex;
            if (p->by_md5)
            {
                unsigned char md[EVP_MAX_MD_SIZE];
                unsigned int mdlen = 0;
                EVP_DigestFinal_ex(p->md5, md, &mdlen);
                for (unsigned int i = 0; i < mdlen; ++i)
                {
                    check_hex += digits[md[i] >> 4];
                    check_hex += digits[md[i] & 15];
                }
            }
            else
                for (uint64_t h = p->xxh.digest(), i = 0; i < 16; ++i)
                    check_hex += digits[(h >> (60 - 4 * i)) & 15];
            const uint64_t literal = p->out.literal_bytes();
            std::string body = p->out.finish();
            std::vector<std::pair<std::string, std::string>> headers = {
                {"content-length", std::to_string(body.size())},
                {std::string(delta::base_header), base},
                {std::string(delta::size_header), std::to_string(j.size)},
                {std::string(p->by_md5 ? delta::md5_header : delta::xxh64_header), check_hex},
                {"x-amz-meta-mtime", storage::mtime_meta_value(j.mtime_ns)}};
            m_delta_sigs.erase(sig_key);
            l.peer->exchange(signed_request(t, "PUT", j.path, query, std::move(headers), std::move(body)),
                             [this, &t, &l, j, whole, literal](http_answer a)
            {
                if (a.status / 100 == 2)
                {
                    ++m_stats.delta_carried;
                    m_stats.delta_literal_bytes += literal;
                    carried(t, l, j, std::string(a.header("etag")));
                    return;
                }
                // Changed on the storage since it was signed: what any upload is told when another changed it.
                if (a.status == 412)
                {
                    refused(t, l, j, a);
                    return;
                }
                whole();
            });
        };
        (*step)();
    };
    if (const auto it = m_delta_sigs.find(sig_key); it != m_delta_sigs.end() && it->second.first == base)
    {
        go(it->second.second);
        return;
    }
    // One byte asked for, which is all an S3 that ignores the query sends of the object; a socketley storage answers
    // the signature whole and says so.
    l.peer->exchange(signed_request(t, "GET", j.path, query, {{"range", "bytes=0-0"}}),
                     [this, &t, base, whole, go, sig_key](http_answer a)
    {
        // An answer about the object says whether the target speaks it; an error says neither.
        if (a.status / 100 == 2)
            t.delta = http_trim_ows(a.header(delta::able_header)) == "1" ? 1 : -1;
        auto sig = std::make_shared<delta::signature>();
        const std::string etag(http_trim_ows(a.header("etag")));
        // The copy the storage has must be the one this side last carried, or the PUT would replace another's change.
        if (a.status != 200 || http_trim_ows(a.header(delta::able_header)) != "1" ||
            (etag != base && etag != "\"" + base + "\"") || !delta::decode_signature(a.body, *sig))
        {
            whole();
            return;
        }
        m_delta_sigs[sig_key] = {base, sig};
        go(sig);
    });
}

void sync_run::begin_upload(target& t, lane& l, const job& j, std::shared_ptr<int> fd)
{
    socketley::storage::put_file_spec spec;
    spec.path = "/" + t.bucket + "/" + encode_key(key_of(j.path));
    spec.target = t.http;
    spec.cred = t.cred;
    spec.agent = "socketley-sync";
    spec.fd = fd;
    spec.size = j.size;
    spec.headers = {{"x-amz-meta-mtime", storage::mtime_meta_value(j.mtime_ns)}};
    if (const auto c = condition(t, j.path); !c.first.empty())
        spec.condition.push_back(c);
    spec.multipart_above = multipart_above;
    spec.part_size = part_size;
    spec.answer_secs = answer_secs;
    // A file that changed under the upload would be assembled from two versions of itself.
    spec.unchanged = [fd, j]()
    {
        struct stat st{};
        return ::fstat(*fd, &st) == 0 && uint64_t(st.st_size) == j.size && mtime_of(st) == j.mtime_ns;
    };
    l.put = socketley::storage::put_file(*l.peer, std::move(spec), [this, &t, &l, j](socketley::storage::put_file_result r)
    {
        l.put.reset();
        if (r.ok)
        {
            carried(t, l, j, std::move(r.etag));
            return;
        }
        if (!r.why.empty())
        {
            l.busy = false;
            note(j.path + ": " + r.why + "; it is carried again once it is written");
            owe_retry();
            return;
        }
        refused(t, l, j, r.last);
    });
}

void sync_run::move(target& t, lane& l, const job& j)
{
    std::string source = "/" + t.bucket + "/" + encode_key(key_of(j.from));
    std::vector<std::pair<std::string, std::string>> headers = {
        {"content-length", "0"},
        {"x-amz-copy-source", std::move(source)},
        {std::string(socketley::storage::move_header), "true"}};
    l.peer->exchange(signed_request(t, "PUT", j.path, {}, std::move(headers)), [this, &t, &l, j](http_answer a) {
        // S3 may answer a copy 200 and still say in the body that it failed.
        if (a.status / 100 != 2 || a.body.find("<Error>") != std::string::npos)
        {
            // Carried and removed as any change, which a target that cannot copy takes.
            l.busy = false;
            t.queue.push_back(job{'p', j.path, j.size, j.mtime_ns});
            t.queue.push_back(job{'d', j.from, 0, 0});
            return;
        }
        const bool moved = http_trim_ows(a.header(socketley::storage::moved_header)) == "true";
        carried(t, l, j, xml_text(a.body, "ETag"));
        if (moved)
        {
            std::string why;
            if (!m_index.gone(t.name, j.from, why))
                note(why);
            ++m_stats.moved;
            return;
        }
        // Another S3 copied it: the old key goes as a removal does.
        t.queue.push_front(job{'d', j.from, 0, 0});
    });
}

void sync_run::remove(target& t, lane& l, const job& j)
{
    std::vector<std::pair<std::string, std::string>> headers;
    if (const auto c = condition(t, j.path); c.first == "if-match")
        headers.push_back(c);
    l.peer->exchange(signed_request(t, "DELETE", j.path, {}, std::move(headers)), [this, &t, &l, j](http_answer a) {
        l.busy = false;
        std::string why;
        // A key the storage no longer has is the state this job wanted anyway.
        if (a.status == 404 || a.status / 100 == 2)
        {
            if (!m_index.gone(t.name, j.path, why))
                note(why);
            m_stats.failing = 0;
            ++m_stats.removed;
            m_stats.indexed = m_index.size();
            return;
        }
        refused(t, l, j, a);
    });
}

void sync_run::carried(target& t, lane& l, const job& j, std::string etag)
{
    l.busy = false;
    index_entry e;
    e.size = j.size;
    e.mtime_ns = j.mtime_ns;
    e.etag = std::move(etag);
    std::string why;
    if (!m_index.carried(t.name, j.path, e, why))
        note(why);
    m_stats.failing = 0;
    ++m_stats.carried;
    m_stats.bytes_carried += j.size;
    m_stats.indexed = m_index.size();
}

void sync_run::refused(target& t, lane& l, const job& j, const http_answer& a)
{
    l.busy = false;
    // Changed on the storage since this side last saw it: the listing owed now decides, and keeps both if need be.
    if (pulls() && a.status == 412)
    {
        m_pull_due = true;
        return;
    }
    if (a.status == 0)
    {
        note(t.name + ": " + (a.failure.empty() ? "no answer" : a.failure));
        // Nothing else is tried on a target that is not answering until a walk, owed in retry_secs whatever
        // --every says.
        t.queue.clear();
    }
    else
    {
        // The code S3 put in the body says more than the status: NoSuchBucket, SignatureDoesNotMatch, AccessDenied.
        const std::string code = xml_text(a.body, "Code");
        note(t.name + "/" + j.path + ": the storage answered " + std::to_string(a.status) +
             (code.empty() ? std::string{} : " " + code) + (j.kind == 'd' ? " to a removal" : ""));
    }
    owe_retry();
}

void sync_run::owe_retry()
{
    if (m_retry_at.time_since_epoch().count() == 0)
        m_retry_at = std::chrono::steady_clock::now() + std::chrono::seconds(retry_secs);
}

void sync_run::pump(target& t)
{
    if (m_stopped || t.queue.empty() || !ensure_address(t))
        return;
    for (auto& lp : t.lanes)
    {
        lane& l = *lp;
        while (!m_stopped && !l.busy && !l.peer->busy() && !t.queue.empty())
        {
            // A path already in flight on another lane waits for it, so a removal never overtakes the carrying
            // before it, nor the other way round.
            const std::string& next = t.queue.front().path;
            if (std::any_of(t.lanes.begin(), t.lanes.end(), [&](const auto& o) { return o->busy && o->path == next; }))
                return;
            job j = std::move(t.queue.front());
            t.queue.pop_front();
            // A removal queued twice finds the record already gone, and one for a file made again since finds it
            // here.
            if (j.kind == 'd' && (!m_index.find(t.name, j.path) || !provably_gone(j.path)))
                continue;
            l.busy = true;
            l.path = j.path;
            if (j.kind == 'p')
                carry(t, l, std::move(j));
            else if (j.kind == 'm')
                move(t, l, j);
            else
                remove(t, l, j);
        }
    }
}

void sync_run::on_loop_turn()
{
    if (m_stopped)
        return;
    turn();
    uint64_t pending = m_walking || m_rewalk || !m_changed.empty() || !m_fetches.empty() ? 1 : 0;
    for (const auto& t : m_targets)
        if (!t.queue.empty())
            for (const auto& l : t.lanes)
                if (!l->busy && !l->peer->busy())
                    ++pending;
    arm_tick(pending != 0);
}

void sync_run::turn()
{
    const auto now = std::chrono::steady_clock::now();
    if (now - m_last_tick >= std::chrono::milliseconds(200))
    {
        m_last_tick = now;
        for (auto& t : m_targets)
            for (auto& l : t.lanes)
                l->peer->tick(now);
    }
    if (m_walking && walk_slice())
        end_walk();

    // What inotify named is looked at once no walk is under way, since a walk ahead of it may yet see it too, and
    // no listing, which what it carried would race.
    if (!m_walking && !m_pulling)
    {
        if (m_rewalk)
        {
            m_changed.clear();
            m_renamed.clear();
            begin_walk();
        }
        else if (!m_changed.empty() || !m_renamed.empty())
        {
            for (const auto& [from, to] : m_renamed)
                check_rename(from, to);
            m_renamed.clear();
            for (const auto& rel : m_changed)
                check_path(rel);
            m_changed.clear();
        }
    }

    uint64_t waiting = 0;
    for (auto& t : m_targets)
    {
        if (m_pulling)
            pump_fetch(t);
        else
            pump(t);
        // A target with no address yet keeps nothing queued: the walk owed once it has one finds it all again, and
        // a queue that could not shrink held up every target's walks and grew by a whole walk each time.
        if (t.lanes.empty())
        {
            if (!t.queue.empty())
                owe_retry();
            t.queue.clear();
        }
        waiting += t.queue.size();
    }
    m_stats.waiting = waiting;
    m_stats.last_run_secs =
        m_last_walk.time_since_epoch().count()
            ? uint64_t(std::chrono::duration_cast<std::chrono::seconds>(now - m_last_walk).count())
            : 0;

    if (m_walking || waiting != 0 || m_pulling)
        return;
    // A target that stopped answering is tried again by a walk, which finds again what it was owed, after a listing
    // when the storage's side is carried too.
    if (m_retry_at.time_since_epoch().count() && now >= m_retry_at)
    {
        m_retry_at = {};
        if (pulls())
            m_pull_due = true;
        else
        {
            begin_walk();
            return;
        }
    }
    const uint32_t every = m_rt.get_every();
    if (pulls())
    {
        // The storage is listed when --every says so, and once a minute without it, since nothing tells this side
        // that it changed; the walk follows each listing.
        const auto pull_every = std::chrono::seconds(every ? every : default_pull_secs);
        if ((m_pull_due || now - m_last_pull >= pull_every) && !m_targets.empty() && idle(m_targets.front()))
            begin_pull();
        return;
    }
    // The whole of the directory is walked again when --every says so.
    if (every && m_last_walk.time_since_epoch().count() && now - m_last_walk >= std::chrono::seconds(every))
        begin_walk();
}

// ─── the storage's side ─────────────────────────────────────────────────────

bool sync_run::pushes() const
{
    return m_rt.get_mode() != sync_mode_in;
}

bool sync_run::pulls() const
{
    return m_rt.get_mode() != sync_mode_out;
}

std::pair<std::string, std::string> sync_run::condition(const target& t, const std::string& rel) const
{
    if (!pulls())
        return {};
    const index_entry* had = m_index.find(t.name, rel);
    if (!had)
        return {"if-none-match", "*"};
    if (had->etag.empty())
        return {};
    return {"if-match", "\"" + std::string(bare_etag(had->etag)) + "\""};
}

bool sync_run::idle(const target& t) const
{
    return std::none_of(t.lanes.begin(), t.lanes.end(), [](const auto& l) { return l->busy || l->peer->busy(); });
}

http_request sync_run::signed_bucket_request(const target& t, std::string_view query) const
{
    const std::string path = "/" + t.bucket;
    http_request rq;
    rq.head = socketley::storage::signed_head(t.http, t.cred, "GET", path, std::string(query), {}, -1, "socketley-sync");
    rq.answer_secs = answer_secs;
    return rq;
}

bool sync_run::rel_of_key(std::string_view key, std::string& rel) const
{
    const std::string prefix = key_of({});
    if (!key.starts_with(prefix))
        return false;
    key.remove_prefix(prefix.size());
    if (key.empty() || key.size() > sync_index::max_path || key.back() == '/' || key.front() == '/' ||
        key.find('\0') != std::string_view::npos)
        return false;
    // A key is a name the storage's user chose, so no segment of it may climb out of --dir or name nothing.
    for (size_t p = 0; p <= key.size();)
    {
        const size_t slash = std::min(key.find('/', p), key.size());
        const std::string_view seg = key.substr(p, slash - p);
        if (seg.empty() || seg == "." || seg == "..")
            return false;
        p = slash + 1;
    }
    rel.assign(key);
    return true;
}

std::string sync_run::conflict_name(const std::string& rel) const
{
    const size_t slash = rel.rfind('/');
    const size_t base = slash == std::string::npos ? 0 : slash + 1;
    size_t dot = rel.rfind('.');
    if (dot == std::string::npos || dot <= base)
        dot = rel.size();
    char when[32];
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
    localtime_r(&now, &tm);
    std::strftime(when, sizeof when, "%Y-%m-%d %H%M%S", &tm);
    const std::string dir(m_rt.get_dir());
    for (int n = 1;; ++n)
    {
        const std::string tag = " (conflict " + std::string(when) + (n > 1 ? " " + std::to_string(n) : "") + ")";
        std::string name = rel.substr(0, dot) + tag + rel.substr(dot);
        struct stat st{};
        if (::lstat((dir + "/" + name).c_str(), &st) != 0 || n > 99)
            return name;
    }
}

void sync_run::begin_pull()
{
    if (m_stopped || m_pulling || m_targets.empty())
        return;
    target& t = m_targets.front();
    if (!ensure_address(t))
    {
        owe_retry();
        return;
    }
    sync_credentials cred;
    std::string why;
    if (read_sync_credentials(std::string(m_rt.get_credentials()), cred, why))
        t.cred = cred;
    else
        note(why);
    m_pull_due = false;
    m_pulling = true;
    m_listing = true;
    m_remote.clear();
    m_list_token.clear();
    lane& l = *t.lanes.front();
    l.busy = true;
    l.path.clear();
    list_page(t, l);
}

void sync_run::list_page(target& t, lane& l)
{
    std::string query;
    if (!m_list_token.empty())
    {
        query = "continuation-token=";
        socketley::http::url_encode_to(query, m_list_token, false);
        query += "&";
    }
    query += "list-type=2&prefix=";
    socketley::http::url_encode_to(query, key_of({}), false);
    l.peer->exchange(signed_bucket_request(t, query), [this, &t, &l](http_answer a) {
        if (m_stopped)
            return;
        if (a.status != 200)
        {
            l.busy = false;
            m_pulling = false;
            m_listing = false;
            m_last_pull = std::chrono::steady_clock::now();
            m_remote.clear();
            const std::string code = xml_text(a.body, "Code");
            note(t.name + ": listing the storage " +
                 (a.status ? "was answered " + std::to_string(a.status) + (code.empty() ? "" : " " + code)
                           : std::string("failed: ") + (a.failure.empty() ? "no answer" : a.failure)));
            owe_retry();
            return;
        }
        for (const std::string_view c : xml_blocks(a.body, "Contents"))
        {
            std::string rel;
            if (!rel_of_key(xml_unescape(xml_text(c, "Key")), rel) || excluded(rel))
                continue;
            remote_obj o;
            o.etag = std::string(bare_etag(xml_text(c, "ETag")));
            o.size = std::strtoull(xml_text(c, "Size").c_str(), nullptr, 10);
            m_remote[rel] = std::move(o);
        }
        std::string next = xml_unescape(xml_text(a.body, "NextContinuationToken"));
        const bool truncated = xml_text(a.body, "IsTruncated") == "true";
        // A listing is held whole until the pull is decided, so one that names objects without end is given up on.
        const size_t max_listed = listed_bound();
        if (m_remote.size() > max_listed)
        {
            l.busy = false;
            m_pulling = false;
            m_listing = false;
            m_last_pull = std::chrono::steady_clock::now();
            m_remote.clear();
            note(t.name + ": the storage lists more than " + std::to_string(max_listed) +
                 " objects for this folder, more than a sync follows, so nothing is brought or removed");
            owe_retry();
            return;
        }
        // A listing that says it goes on, with no new token to go on from, is part of the bucket and not acted on.
        if (truncated && (next.empty() || next == m_list_token))
        {
            l.busy = false;
            m_pulling = false;
            m_listing = false;
            m_last_pull = std::chrono::steady_clock::now();
            m_remote.clear();
            note(t.name + ": the storage's listing says it goes on but gives no new token to go on from, so nothing "
                          "is brought or removed");
            owe_retry();
            return;
        }
        m_list_token = std::move(next);
        if (truncated)
        {
            list_page(t, l);
            return;
        }
        l.busy = false;
        m_listing = false;
        decide_pull(t);
    });
}

void sync_run::decide_pull(target& t)
{
    const bool both = pushes();
    std::string why;
    for (const auto& [rel, r] : m_remote)
    {
        const index_entry* had = m_index.find(t.name, rel);
        struct stat st{};
        const bool here = lstat_beneath(rel, st) == 0;
        // A folder on the way that leads out of --dir would have the storage's file judged against one elsewhere.
        if (!here && errno != ENOENT && errno != ENOTDIR)
        {
            say(rel + (errno == EXDEV || errno == ELOOP ? " is reached through a link out of the folder"
                                                        : ": " + std::string(std::strerror(errno))) +
                ", so the storage's is not brought");
            continue;
        }
        if (here && !S_ISREG(st.st_mode))
        {
            say(rel + " is no file here, so the storage's is not brought over it");
            continue;
        }
        const bool storage_changed = !had || bare_etag(had->etag) != r.etag;
        const bool here_changed = here && (!had || had->size != uint64_t(st.st_size) || had->mtime_ns != mtime_of(st));
        fetch f;
        f.rel = rel;
        f.key_rel = rel;
        f.etag = r.etag;
        f.size = r.size;
        f.here = here;
        f.here_size = here ? uint64_t(st.st_size) : 0;
        f.here_mtime = here ? mtime_of(st) : 0;
        if (!here)
        {
            // Deleted here since it was last the same: the walk takes it off the storage, unless the storage changed
            // it since, which is the newer word.
            if (had && !storage_changed && both)
                continue;
        }
        else if (!had)
        {
            // Met for the first time on both sides: the same length is taken as the same file, recorded and left;
            // a different one is both kept.
            if (uint64_t(st.st_size) == r.size)
            {
                if (!m_index.carried(t.name, rel, index_entry{uint64_t(st.st_size), mtime_of(st), r.etag}, why))
                    note(why);
                continue;
            }
            f.conflict = true;
        }
        else if (!storage_changed && !here_changed)
            continue;
        else if (!storage_changed)
        {
            // Changed here only: the walk carries it out; one way in, the storage's copy is put back and this side's
            // kept beside it.
            if (both)
                continue;
            f.conflict = true;
        }
        else if (here_changed)
            f.conflict = true;
        if (f.conflict)
            ++m_stats.conflicts;
        m_fetches.push_back(std::move(f));
    }

    // What the index holds and the storage no longer does was removed there, and goes here too unless it changed
    // here since; a listing with nothing in it is taken for a storage that lost its bucket, not for one emptied.
    std::vector<std::string> gone;
    for (const auto& [k, e] : m_index.all())
        if (k.target == t.name && !m_remote.contains(k.path) && !excluded(k.path))
            gone.push_back(k.path);
    if (m_remote.empty() && !gone.empty())
    {
        note(t.name + " lists nothing, and " + std::to_string(gone.size()) +
             " files were carried with it: nothing is removed here. If the files were deleted on purpose, delete them "
             "here by hand");
        gone.clear();
    }
    for (const std::string& rel : gone)
    {
        const index_entry* had = m_index.find(t.name, rel);
        // Carried out since the listing was asked for would be in it; a removal still queued for it is not news.
        if (!had)
            continue;
        // Removed in the folder the kernel opened below --dir, so a folder swapped for a link since cannot point
        // the removal anywhere else.
        const auto [folder, leaf] = split_rel(rel);
        const int at = dir_beneath(m_root_fd, folder, false);
        struct stat st{};
        bool unlinked = false;
        if (at >= 0 && ::fstatat(at, leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode) &&
            uint64_t(st.st_size) == had->size && mtime_of(st) == had->mtime_ns)
        {
            if (::unlinkat(at, leaf.c_str(), 0) == 0)
            {
                ++m_stats.removed_here;
                unlinked = true;
            }
            else
                note(rel + ": " + std::strerror(errno));
        }
        if (at >= 0)
            ::close(at);
        // Recorded gone once its folder is synced, at the end of the listing.
        if (unlinked)
        {
            m_unrecorded[folder].push_back(unrecorded{'d', t.name, rel, {}});
            continue;
        }
        // One changed here since is this side's now, and the walk carries it out again as a new file.
        if (!m_index.gone(t.name, rel, why))
            note(why);
    }
    m_stats.indexed = m_index.size();
    m_remote.clear();
    if (m_fetches.empty() && m_placing == 0)
        finish_pull();
}

void sync_run::settle_folders()
{
    // A few at a time, each folder once however many files of the listing it took or gave up.
    while (m_folder_syncs < max_folder_syncs && !m_unrecorded.empty())
    {
        auto node = m_unrecorded.extract(m_unrecorded.begin());
        const std::string folder = node.key();
        auto records = std::make_shared<std::vector<unrecorded>>(std::move(node.mapped()));
        // For reading, since a path's descriptor, which dir_beneath gives, takes no sync.
        const int fd = open_beneath(m_root_fd, folder, O_RDONLY | O_DIRECTORY);
        const int err = errno;
        ++m_folder_syncs;
        const auto done = [this, fd, folder, records](int64_t res) {
            if (fd >= 0)
                ::close(fd);
            --m_folder_syncs;
            // A folder that could not be synced may hold or lack the files after a crash as they were before: they are
            // not recorded, so the next listing meets them as new, and the walk's condition answers for the rest.
            if (res < 0)
                note((folder.empty() ? std::string(".") : folder) + ": syncing it here failed: " +
                     std::strerror(static_cast<int>(-res)));
            else
            {
                std::string why;
                for (const unrecorded& r : *records)
                    if (!(r.kind == 'p' ? m_index.carried(r.target, r.rel, r.e, why) : m_index.gone(r.target, r.rel, why)))
                        note(why);
                m_stats.indexed = m_index.size();
            }
            // A stop has synced the index already; the run is kept until this sync is done too.
            if (m_stopped)
                m_index.flush();
            settle_folders();
        };
        if (fd < 0)
            done(-err);
        else if (!m_io.fsync(fd, false, done))
            done(::fsync(fd) == 0 ? 0 : -errno);
    }
}

void sync_run::pump_fetch(target& t)
{
    if (m_stopped || !m_pulling || m_listing)
        return;
    for (auto& lp : t.lanes)
    {
        lane& l = *lp;
        if (m_fetches.empty())
            break;
        if (l.busy || l.peer->busy())
            continue;
        // Each file being synced holds a descriptor and a kernel worker, so no more are brought until some are in place.
        if (m_placing >= max_placing)
            break;
        l.get = std::make_unique<fetch>(std::move(m_fetches.front()));
        m_fetches.pop_front();
        l.busy = true;
        l.path = l.get->rel;
        const std::string dir = std::string(m_rt.get_dir()) + "/" + temp_dir;
        if (::mkdir(dir.c_str(), 0700) < 0 && errno != EEXIST)
        {
            note(dir + ": " + std::strerror(errno));
            fetch_end(t, l, false);
            continue;
        }
        char name[] = "/fetch-XXXXXX";
        std::string temp = dir + name;
        l.get->fd = ::mkostemp(temp.data(), O_CLOEXEC);
        if (l.get->fd < 0)
        {
            note(temp + ": " + std::strerror(errno));
            fetch_end(t, l, false);
            continue;
        }
        l.get->temp = std::move(temp);
        fetch_range(t, l);
    }
    // Every fetch is over once no lane holds one, none waits and none is being put in place.
    if (m_fetches.empty() && m_placing == 0 &&
        std::none_of(t.lanes.begin(), t.lanes.end(), [](const auto& l) { return l->get != nullptr; }))
        finish_pull();
}

void sync_run::fetch_range(target& t, lane& l)
{
    fetch& f = *l.get;
    // An empty object is asked for whole, so its head (its x-amz-meta-mtime) is read as any other's.
    const uint64_t last = f.size ? std::min(f.size, f.got + fetch_range_bytes) - 1 : 0;
    std::vector<std::pair<std::string, std::string>> headers = {
        // A file the storage changed during the fetch is not put together from two.
        {"if-match", "\"" + f.etag + "\""}};
    if (f.size)
        headers.push_back({"range", "bytes=" + std::to_string(f.got) + "-" + std::to_string(last)});
    http_request rq = signed_request(t, "GET", f.key_rel, {}, std::move(headers));
    // The range is the answer, so the client takes all of it, its head beside it, as the tierer's reads do.
    rq.max_answer = static_cast<size_t>(f.size ? last - f.got + 1 : 0) + (64 << 10);
    l.peer->exchange(std::move(rq), [this, &t, &l](http_answer a) {
        if (m_stopped || !l.get)
            return;
        fetch& f = *l.get;
        if (a.status == 412 || a.status == 404)
        {
            // Changed or removed on the storage since it was listed: the next listing sees what it is now.
            fetch_end(t, l, false);
            return;
        }
        if (f.size == 0 && a.status == 200 && a.body.empty())
        {
            if (int64_t ns = 0; storage::parse_mtime_meta(http_trim_ows(a.header("x-amz-meta-mtime")), ns))
                f.mtime_ns = ns;
            fetch_end(t, l, true);
            return;
        }
        if ((a.status != 206 && a.status != 200) || a.body.empty() || f.got + a.body.size() > f.size)
        {
            const std::string code = xml_text(a.body, "Code");
            note(t.name + "/" + f.key_rel + ": bringing it " +
                 (a.status ? "was answered " + std::to_string(a.status) + (code.empty() ? "" : " " + code)
                           : std::string("failed: ") + (a.failure.empty() ? "no answer" : a.failure)));
            fetch_end(t, l, false);
            owe_retry();
            return;
        }
        // A whole object for a range is the storage ignoring it, which is the same bytes from the start.
        if (a.status == 200 && f.got != 0)
        {
            fetch_end(t, l, false);
            return;
        }
        // The time the file was last written where it was made (rclone's and the drives' x-amz-meta-mtime), given it here.
        if (f.got == 0)
            if (int64_t ns = 0; storage::parse_mtime_meta(http_trim_ows(a.header("x-amz-meta-mtime")), ns))
                f.mtime_ns = ns;
        for (size_t off = 0; off < a.body.size();)
        {
            const ssize_t n = ::pwrite(f.fd, a.body.data() + off, a.body.size() - off, off_t(f.got + off));
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
            {
                note(f.rel + ": writing it here failed: " + std::strerror(n < 0 ? errno : ENOSPC));
                fetch_end(t, l, false);
                return;
            }
            off += size_t(n);
        }
        f.got += a.body.size();
        if (f.got < f.size)
            fetch_range(t, l);
        else
            fetch_end(t, l, true);
    });
}

void sync_run::fetch_end(target& t, lane& l, bool whole)
{
    std::unique_ptr<fetch> f = std::move(l.get);
    l.busy = false;
    if (!f)
        return;
    if (whole && f->fd >= 0 && f->mtime_ns >= 0)
    {
        const timespec times[2] = {{0, UTIME_OMIT}, {time_t(f->mtime_ns / 1000000000), long(f->mtime_ns % 1000000000)}};
        if (::futimens(f->fd, times) != 0)
            note(f->rel + ": giving it its time failed: " + std::strerror(errno));
    }
    // Synced through the ring, so the lane brings its next file while the disk takes this one.
    if (whole && f->fd >= 0 && !m_stopped)
    {
        std::shared_ptr<fetch> held(std::move(f));
        ++m_placing;
        if (m_io.fsync(held->fd, false, [this, held, name = t.name](int64_t res) {
                --m_placing;
                if (res < 0)
                {
                    note(held->rel + ": syncing it here failed: " + std::strerror(static_cast<int>(-res)));
                    owe_retry();
                }
                place_fetched(name, *held, res >= 0 && !m_stopped);
            }))
            return;
        --m_placing;
        f = std::make_unique<fetch>(std::move(*held));
        if (::fsync(f->fd) != 0)
        {
            note(f->rel + ": syncing it here failed: " + std::strerror(errno));
            owe_retry();
            whole = false;
        }
    }
    place_fetched(t.name, *f, whole && f->fd >= 0);
}

void sync_run::place_fetched(const std::string& target_name, fetch& fr, bool synced)
{
    fetch* f = &fr;
    bool placed = false;
    if (synced)
    {
        // The folder it goes in, opened and made by the kernel below --dir, so no link there before or swapped in
        // since has this side's file renamed, or the storage's put, anywhere else.
        const auto [folder, leaf] = split_rel(f->rel);
        const int at = dir_beneath(m_root_fd, folder, true);
        bool ok = at >= 0;
        std::string reason;
        if (!ok)
            reason = errno == EXDEV || errno == ELOOP ? "a link leads out of the folder" : std::strerror(errno);
        struct stat st{};
        const bool here = ok && ::fstatat(at, leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0;
        // This side's file as the decision saw it, or the storage's copy is kept beside whatever it became.
        if (ok && !f->conflict && (here != f->here || (here && (uint64_t(st.st_size) != f->here_size || mtime_of(st) != f->here_mtime))))
        {
            f->conflict = true;
            ++m_stats.conflicts;
        }
        // Both ways, the storage's copy goes beside this side's, which the walk then carries out; one way in, the
        // storage's goes at the name and this side's beside it, so the next listing does not find the conflict again.
        std::string name = f->rel;
        if (ok && f->conflict && pushes())
            name = conflict_name(f->rel);
        else if (ok && f->conflict && here &&
                 ::renameat2(at, leaf.c_str(), at, split_rel(conflict_name(f->rel)).second.c_str(),
                             RENAME_NOREPLACE) != 0)
        {
            reason = std::strerror(errno);
            ok = false;
        }
        const std::string name_leaf = split_rel(name).second;
        if (ok && ::renameat(AT_FDCWD, f->temp.c_str(), at, name_leaf.c_str()) == 0)
        {
            placed = true;
            ++m_stats.brought;
            m_stats.bytes_carried += f->size;
            m_stats.failing = 0;
            // The name as the storage has it is now the same on both sides; a conflict copy is new to both, and the
            // walk carries it out, as it does this side's file over the storage's, which it now knows the etag of.
            index_entry e{0, -1, f->etag};
            bool record = name != f->rel;
            if (!record && ::fstatat(at, name_leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0)
            {
                e.size = uint64_t(st.st_size);
                e.mtime_ns = mtime_of(st);
                record = true;
            }
            // Recorded once the rename is on the disk, which syncing the folder at the end of the listing makes it:
            // an index on another disk could otherwise keep a file brought that a crash took back, and the walk
            // would take the storage's copy away as one deleted here.
            if (record)
                m_unrecorded[folder].push_back(unrecorded{'p', target_name, f->rel, e});
        }
        else
            note(name + ": it could not be put in place: " + (!reason.empty() ? reason : std::string(std::strerror(errno))));
        if (at >= 0)
            ::close(at);
    }
    if (f->fd >= 0)
        ::close(f->fd);
    if (!placed && !f->temp.empty())
        ::unlink(f->temp.c_str());
}

void sync_run::finish_pull()
{
    if (!m_pulling)
        return;
    // What the listing brought and removed here is recorded once the folders it touched are synced; the next turn
    // after the last of those syncs ends the listing.
    if (!m_unrecorded.empty() || m_folder_syncs != 0)
    {
        settle_folders();
        return;
    }
    m_pulling = false;
    m_last_pull = std::chrono::steady_clock::now();
    m_stats.indexed = m_index.size();
    std::string why;
    if (!m_index.compact(why))
        note(why);
    // Begun in the ring and waited for by nothing: every record it holds is of a file already on the disk here.
    m_index.flush();
    ::rmdir((std::string(m_rt.get_dir()) + "/" + temp_dir).c_str());
    if (pushes())
        begin_walk();
    else
        m_last_walk = m_last_pull;
}

}   // namespace socketley::sync
