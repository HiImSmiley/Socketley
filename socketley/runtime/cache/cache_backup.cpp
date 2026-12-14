// BACKUP (Redis 8.10): a BASE of every key, an INCR journal of every write after it and a manifest naming both,
// pinned in `backupdirname` beside the dump until CLEANUP.  The files are this cache's own dump and journal, so the
// two copied beside a dump path restore the cache as it stood at SEAL.
#include "cache_instance.h"
#include "cache_ext_state.h"

#include <cerrno>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>
#include <vector>

namespace
{
std::string dir_of(const std::string& p)
{
    const size_t s = p.rfind('/');
    return s == std::string::npos ? "." : s == 0 ? "/" : p.substr(0, s);
}

std::string name_of(const std::string& p)
{
    const size_t s = p.rfind('/');
    return s == std::string::npos ? p : p.substr(s + 1);
}

std::string absolute(const std::string& p)
{
    if (!p.empty() && p[0] == '/') return p;
    char cwd[4096];
    return getcwd(cwd, sizeof cwd) ? std::string(cwd) + "/" + p : p;
}

// Every file in `d` removed, as Redis empties its backup directory; a shard's own subdirectory goes with them.
void remove_files(const std::string& d, bool and_dir)
{
    if (DIR* dp = ::opendir(d.c_str()))
    {
        std::vector<std::string> names;
        while (const dirent* e = ::readdir(dp))
            if (std::strcmp(e->d_name, ".") != 0 && std::strcmp(e->d_name, "..") != 0) names.emplace_back(e->d_name);
        ::closedir(dp);
        for (const auto& n : names) ::unlink((d + "/" + n).c_str());
    }
    if (and_dir) ::rmdir(d.c_str());
}

bool write_durably(const std::string& path, const std::string& text)
{
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    bool ok = ::write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
    ok = ::fsync(fd) == 0 && ok;
    return ::close(fd) == 0 && ok;
}

int64_t unix_s() { return static_cast<int64_t>(std::time(nullptr)); }
}   // namespace

std::string cache_instance::backup_dir(std::string_view name) const
{
    std::string d = dir_of(absolute(shard_dump_path(m_shard_i))) + "/";
    d.append(name);
    // Each shard keeps its own files, so one shard's START never finds a sibling's and calls the directory taken.
    if (m_shard_n > 1) d += "/shard" + std::to_string(m_shard_i);
    return d;
}

std::string cache_instance::backup_stem()
{
    const auto it = xs().config.find("appendfilename");
    return it != xs().config.end() && !it->second.empty() ? it->second : std::string("appendonly.aof");
}

bool cache_instance::backup_begin(const std::string& dir, std::string& err)
{
    ext_state& x = xs();
    // Redis's names for the three files, which clients check, around this cache's own dump and journal formats.
    const std::string base = dir + "/" + backup_stem() + ".1.base.rdb";
    const std::string head = dump_header();
    x.backup_start_s = unix_s();
    if (!m_store.save(base, head))
    {
        err = "failed to write the BASE snapshot";
        return false;
    }
    x.backup_base = base;
    // Opened in the same turn as the BASE was taken, so no write falls between the two.
    if (!m_backup_journal.open_append(dir + "/" + backup_stem() + ".1.incr.aof", head))
    {
        err = "failed to open the INCR journal";
        return false;
    }
    m_backup_on = true;
    x.backup_state = ext_state::backup_incrementing;
    return true;
}

void cache_instance::backup_defer(const std::string& dir)
{
    m_backup_pending = dir;
}

bool cache_instance::backup_seal(std::string& err)
{
    ext_state& x = xs();
    if (!m_backup_journal.flush() || !m_backup_journal.sync())
    {
        err = "failed to fsync incr file";
        return false;
    }
    m_backup_journal.close();
    m_backup_on = false;
    const std::string dir = dir_of(x.backup_base) + "/";
    x.backup_incr = dir + backup_stem() + ".1.incr.aof";
    const std::string manifest = dir + backup_stem() + ".manifest";
    const std::string text = "file " + name_of(x.backup_base) + " seq 1 type b\nfile " + name_of(x.backup_incr) +
                             " seq 1 type i\n";
    if (!write_durably(manifest, text))
    {
        err = "failed to write backup manifest";
        return false;
    }
    x.backup_manifest = manifest;
    x.backup_state = ext_state::backup_sealed;
    x.backup_end_s = unix_s();
    m_backup_sealed_s = x.backup_end_s;
    return true;
}

void cache_instance::backup_fail(std::string_view why)
{
    ext_state& x = xs();
    if (x.backup_state != ext_state::backup_pending && x.backup_state != ext_state::backup_incrementing) return;
    x.backup_state = ext_state::backup_failed;
    x.backup_error = std::string(why);
    m_backup_journal.close();
    m_backup_on = false;
    m_backup_pending.clear();
    remove_files(x.backup_dir, m_shard_n > 1);
    x.backup_base.clear();
    x.backup_incr.clear();
    x.backup_manifest.clear();
    x.backup_end_s = 0;
}

void cache_instance::backup_cleanup()
{
    ext_state& x = xs();
    if (!x.backup_dir.empty()) remove_files(x.backup_dir, m_shard_n > 1);
    x.backup_state = ext_state::backup_idle;
    x.backup_error.clear();
    x.backup_base.clear();
    x.backup_incr.clear();
    x.backup_manifest.clear();
    x.backup_start_s = 0;
    x.backup_end_s = 0;
    m_backup_sealed_s = 0;
}

// At the end of a turn: a START a transaction asked for is taken now that the transaction has run whole, and a sealed
// backup older than backup-sealed-ttl is cleaned up.
void cache_instance::backup_turn()
{
    if (!m_backup_pending.empty())
    {
        const std::string dir = std::move(m_backup_pending);
        m_backup_pending.clear();
        std::string err;
        if (xs().backup_state == ext_state::backup_pending && !backup_begin(dir, err)) backup_fail(err);
    }
    if (m_backup_sealed_s != 0)
    {
        ext_state& x = xs();
        const auto it = x.config.find("backup-sealed-ttl");
        const int64_t ttl = it == x.config.end() ? 0 : std::strtoll(it->second.c_str(), nullptr, 10);
        if (x.backup_state != ext_state::backup_sealed)
            m_backup_sealed_s = 0;
        else if (ttl > 0 && unix_s() - m_backup_sealed_s >= ttl)
            backup_cleanup();
    }
}
