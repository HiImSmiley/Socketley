#include "idp_accounts.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/util/settings.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <unordered_set>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>


#include "idp_logic.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/text_list.h"
#include "../../shared/util/transparent_string.h"

namespace socketley::idp
{

namespace
{

constexpr uint8_t op_put    = 1;
constexpr uint8_t op_remove = 2;
constexpr std::string_view journal_owner = "socketley-idp-accounts";
// The accounts' table grows no buckets at this load, which a compaction walking them a bucket at a time holds it to;
// finite, since the table multiplies its bucket count by it.
constexpr float held_load_factor = 1e6f;
// Past this many records the journal is folded into a snapshot, so a start replays a bounded tail.
uint64_t compact_after()
{
    static const uint64_t n = socketley::settings::number<uint64_t>("SOCKETLEY_IDP_COMPACT_AFTER").value_or(1000);
    return n;
}

std::string lower(std::string_view s)
{
    std::string out(s);
    for (char& c : out)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

}   // namespace

std::string_view account::field(std::string_view name) const
{
    const auto it = fields.find(name);
    return it == fields.end() ? std::string_view{} : std::string_view(it->second);
}

bool account::in_group(std::string_view group) const
{
    std::string_view g = field("groups");
    while (!g.empty())
    {
        std::string_view one = take_item(g);
        while (!one.empty() && one.front() == ' ')
            one.remove_prefix(1);
        while (!one.empty() && one.back() == ' ')
            one.remove_suffix(1);
        if (one == group)
            return true;
    }
    return false;
}

bool account_store::valid_field_name(std::string_view name)
{
    if (name.empty() || name.size() > 64)
        return false;
    return std::all_of(name.begin(), name.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ':';
    });
}

bool account_store::valid_username(std::string_view name)
{
    if (name.empty() || name.size() > 64)
        return false;
    return std::all_of(name.begin(), name.end(), [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' || c == '-' || c == '@' || c == '+';
    });
}

void account_store::index(const account& a)
{
    if (const std::string_view u = a.username(); !u.empty())
        m_names[lower(u)] = a.id;
    if (const std::string_view e = a.field("email"); !e.empty())
        m_emails.emplace(lower(e), a.id);
    for (auto it = a.fields.lower_bound(link_prefix); it != a.fields.end() && it->first.starts_with(link_prefix); ++it)
        if (const std::string key = link_key(it->first, it->second); !key.empty())
            m_links[key] = a.id;
}

void account_store::unindex(const account& a)
{
    if (const std::string_view u = a.username(); !u.empty())
        if (const auto it = m_names.find(lower(u)); it != m_names.end() && it->second == a.id)
            m_names.erase(it);
    if (const std::string_view e = a.field("email"); !e.empty())
        for (auto [it, end] = m_emails.equal_range(lower(e)); it != end; ++it)
            if (it->second == a.id)
            {
                m_emails.erase(it);
                break;
            }
    for (auto it = a.fields.lower_bound(link_prefix); it != a.fields.end() && it->first.starts_with(link_prefix); ++it)
        if (const auto l = m_links.find(link_key(it->first, it->second)); l != m_links.end() && l->second == a.id)
            m_links.erase(l);
}

bool account_store::apply(std::string_view record)
{
    ++m_changes;
    socketley::bytes::reader r(record);
    uint8_t op = 0;
    std::string id;
    if (!r.u8(op) || !r.bytes(id, 64) || id.empty())
        return false;
    if (op == op_remove)
    {
        if (const auto it = m_accounts.find(id); it != m_accounts.end())
        {
            unindex(it->second);
            m_accounts.erase(it);
            ++m_standing_changes;
            note_standing(id);
            if (m_on_changed)
                m_on_changed(id);
        }
        return true;
    }
    if (op != op_put)
        return false;
    uint32_t n = 0;
    if (!r.u32(n) || n > max_fields)
        return false;
    field_list fl;
    for (uint32_t i = 0; i < n; ++i)
    {
        std::string k, v;
        if (!r.bytes(k, 64) || !r.bytes(v, max_value))
            return false;
        fl.emplace_back(std::move(k), std::move(v));
    }
    const auto [it, made] = m_accounts.try_emplace(id);
    account& a = it->second;
    a.id = id;
    unindex(a);
    if (made || std::any_of(fl.begin(), fl.end(), [](const auto& kv) { return shapes_standing(kv.first); }))
    {
        ++m_standing_changes;
        note_standing(id);
    }
    for (auto& [k, v] : fl)
    {
        if (v.empty())
            a.fields.erase(k);
        else
            a.fields[k] = std::move(v);
    }
    index(a);
    if (m_on_changed)
        m_on_changed(id);
    return true;
}

bool account_store::read_snapshot(const std::string& path, std::string& why)
{
    // Accounts read again are a standing to be made again.
    ++m_standing_changes;
    m_standing_all = true;
    m_standing_dirty.clear();
    if (m_on_reloaded)
        m_on_reloaded();
    std::ifstream f(path);
    if (!f)
        return true;   // no snapshot yet: everything is in the journal
    using socketley::json::json_reader;
    using socketley::json::jvalue;
    std::string line;
    size_t line_no = 0;
    bool header = false;
    while (std::getline(f, line))
    {
        ++line_no;
        if (line.empty())
            continue;
        jvalue v;
        if (!json_reader(line).document(v))
        {
            why = path + " line " + std::to_string(line_no) + " is not JSON";
            return false;
        }
        if (!header)
        {
            std::string format;
            uint64_t version = 0;
            for (const auto& [k, m] : v.members)
            {
                if (k == "format" && m.k == jvalue::kind::string)
                    format = m.s;
                else if (k == "version" && m.k == jvalue::kind::number)
                    version = std::strtoull(m.s.c_str(), nullptr, 10);
            }
            if (format != journal_owner)
            {
                why = path + " is not an accounts snapshot";
                return false;
            }
            // A newer build's snapshot is left alone rather than read in part and written back without the rest.
            if (version > format_version)
            {
                why = path + " is version " + std::to_string(version) + ", newer than this build reads (" +
                      std::to_string(format_version) + "); start the build that wrote it";
                return false;
            }
            header = true;
            continue;
        }
        account a;
        for (const auto& [k, m] : v.members)
        {
            if (k == "id" && m.k == jvalue::kind::string)
                a.id = m.s;
            else if (k == "fields" && m.k == jvalue::kind::object)
                for (const auto& [fk, fv] : m.members)
                    if (fv.k == jvalue::kind::string && !fv.s.empty())
                        a.fields[fk] = fv.s;
        }
        if (a.id.empty())
        {
            why = path + " line " + std::to_string(line_no) + " has no id";
            return false;
        }
        index(a);
        m_accounts[a.id] = std::move(a);
    }
    return true;
}

namespace
{

std::string snapshot_header()
{
    return "{\"format\":" + socketley::json::quote(journal_owner) + ",\"version\":" +
           std::to_string(account_store::format_version) + "}\n";
}

void append_snapshot_line(std::string& out, const account& a)
{
    out += "{\"id\":";
    socketley::json::quote_into(out, a.id);
    out += ",\"fields\":{";
    bool first = true;
    for (const auto& [k, v] : a.fields)
    {
        if (!first)
            out += ',';
        first = false;
        socketley::json::quote_into(out, k);
        out += ':';
        socketley::json::quote_into(out, v);
    }
    out += "}}\n";
}

}   // namespace

bool account_store::open(const std::string& dir, std::string& why)
{
    close();
    m_dir = dir;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (!std::filesystem::is_directory(dir, ec))
    {
        why = "the accounts directory " + dir + " cannot be made";
        return false;
    }
    if (::chmod(dir.c_str(), 0700) != 0) {}
    if (!read_snapshot(dir + "/accounts.snapshot", why))
        return false;
    const std::string jpath = dir + "/accounts.journal";
    std::string owner;
    const auto probe = mutation_journal::probe(jpath, owner);
    if (probe == mutation_journal::probe_result::not_a_journal ||
        probe == mutation_journal::probe_result::unreadable ||
        (probe == mutation_journal::probe_result::has_records && owner != journal_owner))
    {
        why = jpath + " is not this provider's journal";
        return false;
    }
    if (probe == mutation_journal::probe_result::has_records)
    {
        mutation_journal::replay_stats st;
        bool bad = false;
        mutation_journal::replay(jpath, [&](std::string_view rec) {
            if (!apply(rec))
                bad = true;
            ++m_journal_records;
        }, st);
        if (st.damaged)
        {
            why = mutation_journal::damage_text(jpath, st.damaged_at);
            return false;
        }
        if (bad)
        {
            why = jpath + " holds a record this build cannot read";
            return false;
        }
    }
    configure_journal();
    return m_journal.open(m_journal_records, why);
}

void account_store::configure_journal()
{
    // The snapshot walked a bucket at a time, the table held from rehashing meanwhile so each account is written
    // once and none there when it began is passed over; the tail replayed over it leaves each as it is.
    durable_journal::snapshot_source src;
    src.header = snapshot_header();
    src.begin = [this] {
        m_accounts.max_load_factor(held_load_factor);
        m_walk_bucket = 0;
        m_walk_buckets = m_accounts.bucket_count();
    };
    src.next = [this](std::string& out) {
        for (; m_walk_bucket < m_walk_buckets && out.size() < (32u << 10); ++m_walk_bucket)
            for (auto it = m_accounts.cbegin(m_walk_bucket); it != m_accounts.cend(m_walk_bucket); ++it)
                append_snapshot_line(out, it->second);
        return m_walk_bucket < m_walk_buckets;
    };
    src.intact = [this] { return m_accounts.bucket_count() == m_walk_buckets; };
    src.end = [this] { m_accounts.max_load_factor(1.0f); };
    src.whole = [this] { return snapshot_text(); };
    m_journal.configure(m_dir, "accounts.journal", "accounts.snapshot", std::string(journal_owner), compact_after(),
                        std::move(src));
}

bool account_store::follow_open(const std::string& dir, std::string& why)
{
    close();
    m_dir = dir;
    m_following = true;
    const std::string jpath = dir + "/accounts.journal";
    // The journal before the snapshot, so a compaction between the two leaves records the snapshot holds already,
    // which change nothing read again, rather than records neither holds.
    m_follow_fd = ::open(jpath.c_str(), O_RDONLY | O_CLOEXEC);
    if (!read_snapshot(dir + "/accounts.snapshot", why))
        return false;
    struct stat st{};
    // A journal the writer has made and not yet begun is one it has written nothing to.
    if (m_follow_fd >= 0 && ::fstat(m_follow_fd, &st) == 0 && st.st_size == 0)
    {
        ::close(m_follow_fd);
        m_follow_fd = -1;
    }
    if (m_follow_fd < 0)
        return true;   // the writer has written nothing yet
    std::string owner;
    if (::fstat(m_follow_fd, &st) != 0 ||
        !mutation_journal::replay_fd(m_follow_fd, owner, [this](std::string_view rec) {
            if (apply(rec))
                ++m_journal_records;
        }, m_follow_off) ||
        owner != journal_owner)
    {
        why = jpath + " is not this provider's journal";
        return false;
    }
    m_follow_id = static_cast<uint64_t>(st.st_ino);
    return true;
}

bool account_store::follow(uint64_t journal, uint64_t end)
{
    if (!m_following || journal == 0)
        return true;
    if (journal != m_follow_id)
        return false;
    if (end > m_follow_off)
        m_follow_off = mutation_journal::tail(m_follow_fd, m_follow_off, end, [this](std::string_view rec) {
            if (apply(rec))
                ++m_journal_records;
        });
    return true;
}

void account_store::take_followed(account_store& fresh)
{
    m_accounts.swap(fresh.m_accounts);
    m_names.swap(fresh.m_names);
    m_emails.swap(fresh.m_emails);
    m_links.swap(fresh.m_links);
    std::swap(m_follow_fd, fresh.m_follow_fd);
    std::swap(m_follow_off, fresh.m_follow_off);
    std::swap(m_follow_id, fresh.m_follow_id);
    std::swap(m_journal_records, fresh.m_journal_records);
    m_dir = fresh.m_dir;
    m_following = true;
    // Accounts read again are a standing to be made again, as read_snapshot() says of its own store.
    ++m_changes;
    ++m_standing_changes;
    m_standing_all = true;
    m_standing_dirty.clear();
    if (m_on_reloaded)
        m_on_reloaded();
}

account_store::~account_store()
{
    if (m_follow_fd >= 0)
        ::close(m_follow_fd);
}

void account_store::close()
{
    m_journal.close();
    m_accounts.max_load_factor(1.0f);
    if (m_follow_fd >= 0)
        ::close(m_follow_fd);
    m_follow_fd = -1;
    m_follow_off = 0;
    m_following = false;
    m_accounts.clear();
    m_names.clear();
    m_emails.clear();
    m_links.clear();
    m_journal_records = 0;
    m_follow_id = 0;
}

bool account_store::commit(const std::string& record, std::string& why)
{
    return commit_many({record}, why);
}

bool account_store::commit_many(const std::vector<std::string>& records, std::string& why)
{
    if (m_following)
    {
        why = "the accounts are written by shard 0";
        return false;
    }
    if (!m_journal.is_open())
    {
        why = "the accounts are not open";
        return false;
    }
    if (m_journal.broken())
    {
        why = "the accounts' disk refused a change, so the store takes none until it is restarted";
        return false;
    }
    return m_journal.commit_many(records, [this, &records] {
        for (const auto& r : records)
            apply(r);
    }, why);
}

void account_store::when_durable(std::function<void(bool)> then)
{
    m_journal.when_durable(std::move(then));
}


std::string account_store::snapshot_text() const
{
    std::string out = snapshot_header();
    for (const auto& [id, a] : m_accounts)
        append_snapshot_line(out, a);
    return out;
}

bool account_store::compact(std::string& why)
{
    return m_journal.compact(why);
}

const account* account_store::by_id(std::string_view id) const
{
    const auto it = m_accounts.find(std::string(id));
    return it == m_accounts.end() ? nullptr : &it->second;
}

const account* account_store::by_name(std::string_view username) const
{
    const auto it = m_names.find(lower(username));
    return it == m_names.end() ? nullptr : by_id(it->second);
}

std::vector<const account*> account_store::all() const
{
    // Each key lower-cased once, not once a comparison.
    std::vector<std::pair<std::string, const account*>> keyed;
    keyed.reserve(m_accounts.size());
    for (const auto& [id, a] : m_accounts)
        keyed.emplace_back(lower(a.username()), &a);
    std::sort(keyed.begin(), keyed.end(), [](const auto& x, const auto& y) { return x.first < y.first; });
    std::vector<const account*> out;
    out.reserve(keyed.size());
    for (const auto& [k, a] : keyed)
        out.push_back(a);
    return out;
}

void account_store::note_standing(const std::string& id)
{
    // A shard that only follows the journal makes no standing, and past one an account the whole is made again.
    if (m_following || m_standing_all)
        return;
    if (m_standing_dirty.size() >= m_accounts.size())
    {
        m_standing_all = true;
        m_standing_dirty.clear();
        return;
    }
    m_standing_dirty.push_back(id);
}

bool account_store::take_standing_dirty(std::vector<std::string>& ids)
{
    const bool all = m_standing_all;
    m_standing_all = false;
    ids.swap(m_standing_dirty);
    m_standing_dirty.clear();
    return all;
}

std::string link_key(std::string_view field, std::string_view value)
{
    if (!field.starts_with(link_prefix) || field.size() == link_prefix.size())
        return {};
    const std::string_view sub = value.substr(0, value.find('\t'));
    if (sub.empty())
        return {};
    std::string key(field.substr(link_prefix.size()));
    key += '\n';
    key += sub;
    return key;
}

const account* account_store::by_link(std::string_view provider, std::string_view sub) const
{
    std::string key(provider);
    key += '\n';
    key += sub;
    const auto it = m_links.find(key);
    return it == m_links.end() ? nullptr : by_id(it->second);
}

std::vector<const account*> account_store::by_email(std::string_view email) const
{
    std::vector<const account*> out;
    for (auto [it, end] = m_emails.equal_range(lower(email)); it != end; ++it)
        if (const account* a = by_id(it->second))
            out.push_back(a);
    std::sort(out.begin(), out.end(), [](const account* x, const account* y) {
        return lower(x->username()) < lower(y->username());
    });
    return out;
}

namespace
{

bool fields_ok(const field_list& fields, std::string& why)
{
    if (fields.size() > account_store::max_fields)
    {
        why = "too many fields at once";
        return false;
    }
    for (const auto& [k, v] : fields)
    {
        if (!account_store::valid_field_name(k))
        {
            why = "the field name \"" + k + "\" may hold only a-z, 0-9 and . _ - :, at most 64";
            return false;
        }
        if (v.size() > account_store::max_value)
        {
            why = "the field \"" + k + "\" is longer than 64 KiB; keep large things in a storage and their address here";
            return false;
        }
    }
    return true;
}

std::string put_record(std::string_view id, const field_list& fields)
{
    socketley::bytes::writer w;
    w.u8(op_put);
    w.bytes(id);
    w.u32(static_cast<uint32_t>(fields.size()));
    for (const auto& [k, v] : fields)
    {
        w.bytes(k);
        w.bytes(v);
    }
    return w.take();
}

}   // namespace

bool account_store::create(const field_list& fields, std::string& id, std::string& why)
{
    if (!fields_ok(fields, why))
        return false;
    std::string_view username;
    for (const auto& [k, v] : fields)
        if (k == "username")
            username = v;
    if (!valid_username(username))
    {
        why = "a username is 1 to 64 letters, digits and . _ - @ +";
        return false;
    }
    if (by_name(username))
    {
        why = "the username \"" + std::string(username) + "\" is taken";
        return false;
    }
    id = random_b64url(16);
    if (id.empty() || m_accounts.contains(id))
    {
        why = "no randomness for an id";
        return false;
    }
    return commit(put_record(id, fields), why);
}

size_t account_store::create_many(const std::vector<field_list>& accounts, std::string& why)
{
    std::vector<std::string> records;
    std::unordered_set<std::string, string_hash, string_equal> names;
    for (const auto& fields : accounts)
    {
        std::string one;
        std::string_view username;
        for (const auto& [k, v] : fields)
            if (k == "username")
                username = v;
        const std::string lname = lower(username);
        if (!fields_ok(fields, one) || !valid_username(username))
            why += std::string(username) + ": " + (one.empty() ? "a username is 1 to 64 letters, digits and . _ - @ +" : one) + "\n";
        else if (by_name(username) || names.contains(lname))
            why += std::string(username) + ": the username is taken\n";
        else
        {
            const std::string id = random_b64url(16);
            if (id.empty())
            {
                why += std::string(username) + ": no randomness for an id\n";
                continue;
            }
            names.insert(lname);
            records.push_back(put_record(id, fields));
        }
    }
    if (records.empty())
        return 0;
    std::string err;
    if (!commit_many(records, err))
    {
        why += err + "\n";
        return 0;
    }
    return records.size();
}

bool account_store::update(std::string_view id, const field_list& fields, std::string& why)
{
    const account* a = by_id(id);
    if (!a)
    {
        why = "no such account";
        return false;
    }
    if (!fields_ok(fields, why))
        return false;
    for (const auto& [k, v] : fields)
        if (k == "username")
        {
            if (!valid_username(v))
            {
                why = "a username is 1 to 64 letters, digits and . _ - @ +";
                return false;
            }
            if (const account* other = by_name(v); other && other->id != a->id)
            {
                why = "the username \"" + v + "\" is taken";
                return false;
            }
        }
    return commit(put_record(id, fields), why);
}

bool account_store::remove(std::string_view id, std::string& why)
{
    if (!by_id(id))
    {
        why = "no such account";
        return false;
    }
    socketley::bytes::writer w;
    w.u8(op_remove);
    w.bytes(id);
    return commit(w.take(), why);
}

}   // namespace socketley::idp
