#include "index_journal.h"

#include <algorithm>
#include <charconv>
#include <dirent.h>
#include <unistd.h>

#include "../persist/durable_journal.h"
#include "../persist/mutation_journal.h"
#include "../util/byte_codec.h"

namespace socketley::search
{

namespace
{

constexpr std::string_view owner = "socketley-search-journal";
constexpr uint8_t record_version = 1;

std::string file_of(const std::string& dir, uint64_t gen)
{
    return dir + "/journal." + std::to_string(gen);
}

// The generations whose files are in `dir`, ascending.
std::vector<uint64_t> generations(const std::string& dir)
{
    std::vector<uint64_t> out;
    if (DIR* d = ::opendir(dir.c_str()))
    {
        while (const dirent* e = ::readdir(d))
        {
            const std::string_view n = e->d_name;
            if (!n.starts_with("journal.") || n.size() == 8)
                continue;
            uint64_t g = 0;
            const auto [p, ec] = std::from_chars(n.data() + 8, n.data() + n.size(), g);
            if (ec == std::errc{} && p == n.data() + n.size())
                out.push_back(g);
        }
        ::closedir(d);
    }
    std::sort(out.begin(), out.end());
    return out;
}

}   // namespace

std::string encode_journal_batch(const journal_batch& b)
{
    socketley::bytes::writer w;
    w.u8(record_version);
    w.flag(b.pk.has_value());
    w.bytes(b.pk.value_or(std::string()));
    w.flag(b.force_pk);
    w.u32(static_cast<uint32_t>(b.ops.size()));
    for (const write_op& op : b.ops)
    {
        w.u8(static_cast<uint8_t>(op.k));
        w.flag(op.only_existing);
        if (op.k == write_op::kind::replace || op.k == write_op::kind::update)
        {
            std::string doc;
            write_json(doc, op.doc);
            w.bytes(doc);
        }
        else if (op.k == write_op::kind::remove)
            w.bytes(op.key);
        else
            w.bytes(op.filter_text);
    }
    return w.take();
}

bool decode_journal_batch(std::string_view in, journal_batch& out)
{
    socketley::bytes::reader r(in);
    uint8_t version = 0;
    bool has_pk = false;
    std::string pk;
    uint32_t n = 0;
    if (!r.u8(version) || version != record_version || !r.flag(has_pk) || !r.bytes(pk, 4096) || !r.flag(out.force_pk) ||
        !r.u32(n))
        return false;
    if (has_pk)
        out.pk = std::move(pk);
    out.ops.clear();
    for (uint32_t i = 0; i < n; ++i)
    {
        uint8_t k = 0;
        write_op op;
        std::string text;
        if (!r.u8(k) || k > static_cast<uint8_t>(write_op::kind::clear) || !r.flag(op.only_existing) ||
            !r.bytes(text, 64u << 20))
            return false;
        op.k = static_cast<write_op::kind>(k);
        if (op.k == write_op::kind::replace || op.k == write_op::kind::update)
        {
            if (!json::json_reader(text, json::json_policy{128, true, false, false}).document(op.doc))
                return false;
        }
        else if (op.k == write_op::kind::remove)
            op.key = std::move(text);
        else
            op.filter_text = std::move(text);
        out.ops.push_back(std::move(op));
    }
    return r.left() == 0;
}

index_journal::index_journal() = default;

void index_journal::set_lazy(bool lazy)
{
    m_lazy = lazy;
    if (m_cur)
        m_cur->set_lazy(lazy);
}

void index_journal::sync_soon()
{
    if (m_cur)
        m_cur->sync_soon();
}

bool index_journal::sync_now()
{
    return !m_cur || m_cur->sync_now();
}

index_journal::~index_journal()
{
    close();
}

bool index_journal::begin(uint64_t gen, std::string& why)
{
    auto j = std::make_shared<durable_journal>();
    j->configure(m_dir, "journal." + std::to_string(gen), "journal.snapshot", std::string(owner), 0, {});
    j->set_io(m_io, m_loop);
    j->set_lazy(m_lazy);
    if (!j->open(0, why))
        return false;
    m_cur = std::move(j);
    m_gen = gen;
    return true;
}

bool index_journal::open(const std::string& dir, uint64_t from, file_io* io, event_loop* loop,
                         const std::function<void(journal_batch&)>& replay, std::string& why)
{
    close();
    m_dir = dir;
    m_io = io;
    m_loop = loop;
    uint64_t next = from;
    for (const uint64_t g : generations(dir))
    {
        if (g < from)
        {
            ::unlink(file_of(dir, g).c_str());
            continue;
        }
        std::string who;
        const auto probe = mutation_journal::probe(file_of(dir, g), who);
        if (probe == mutation_journal::probe_result::has_records && who != owner)
        {
            why = file_of(dir, g) + " is not this index's journal";
            return false;
        }
        bool bad = false;
        mutation_journal::replay_stats st;
        if (probe == mutation_journal::probe_result::has_records)
            mutation_journal::replay(file_of(dir, g), [&](std::string_view rec) {
                journal_batch b;
                if (!decode_journal_batch(rec, b))
                {
                    bad = true;
                    return;
                }
                replay(b);
            }, st);
        if (bad)
        {
            why = file_of(dir, g) + " holds a record this build cannot read";
            return false;
        }
        next = g + 1;
    }
    return begin(next, why);
}

bool index_journal::append(const journal_batch& b, std::string& why)
{
    if (!m_cur)
    {
        why = "the index's journal is not open";
        return false;
    }
    return m_cur->commit_many({encode_journal_batch(b)}, nullptr, why);
}

void index_journal::when_durable(std::function<void(bool)> then)
{
    if (!m_cur)
    {
        then(false);
        return;
    }
    m_cur->when_durable(std::move(then));
}

bool index_journal::rotate(std::string& why)
{
    auto old = m_cur;
    if (!begin(m_gen + 1, why))
        return false;
    // The old generation closes once its last sync is in; its file stays until a manifest replays past it.
    if (old)
        old->when_durable([old](bool) mutable { old->close(); });
    return true;
}

void index_journal::drop_before(uint64_t gen)
{
    for (const uint64_t g : generations(m_dir))
        if (g < gen)
            ::unlink(file_of(m_dir, g).c_str());
}

void index_journal::close()
{
    if (m_cur)
        m_cur->close();
    m_cur.reset();
}

}   // namespace socketley::search
