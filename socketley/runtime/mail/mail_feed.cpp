#include "mail_feed.h"

#include <algorithm>
#include <charconv>

#include "imap_store.h"
#include "mail_instance.h"
#include "mail_mime.h"
#include "mail_run.h"
#include "mail_search.h"
#include "mail_text.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"

namespace socketley::mail
{

namespace
{

constexpr size_t most_text = 64 * 1024;
constexpr size_t users_a_turn = 20;

std::string hex16(uint64_t h)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 15; i >= 0; --i, h >>= 4)
        out[static_cast<size_t>(i)] = digits[h & 15];
    return out;
}

uint64_t fnv(std::string_view s)
{
    uint64_t h = 1469598103934665603ull;
    for (const unsigned char c : s)
        h = (h ^ c) * 1099511628211ull;
    return h;
}

// At most `n` bytes of `s`, cut where a UTF-8 sequence begins.
std::string_view clipped(std::string_view s, size_t n)
{
    if (s.size() <= n)
        return s;
    while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xC0) == 0x80)
        --n;
    return s.substr(0, n);
}

// The fields of the document an application is shown of `msg`, as JSON members (no braces).
std::string message_fields(std::string_view msg)
{
    const mime::part root = mime::parse(msg);
    const kept_fields k = kept_of(msg, &root);
    std::string out;
    for (const std::string_view name : {"subject", "from", "to", "cc", "date"})
    {
        std::vector<std::string> v;
        header_texts(k.head, name, v);
        // A header's value as an application shows it: without the space after the colon, or a fold's.
        std::string joined;
        for (const std::string& x : v)
        {
            std::string_view t = x;
            while (!t.empty() && (t.front() == ' ' || t.front() == '\t' || t.front() == '\r' || t.front() == '\n'))
                t.remove_prefix(1);
            while (!t.empty() && (t.back() == ' ' || t.back() == '\t' || t.back() == '\r' || t.back() == '\n'))
                t.remove_suffix(1);
            if (t.empty())
                continue;
            if (!joined.empty())
                joined += ", ";
            joined += t;
        }
        out += ",\"";
        out += name;
        out += "\":";
        json::quote_into(out, clipped(joined, 4096));
    }
    std::string body(clipped(k.body, most_text));
    std::replace(body.begin(), body.end(), '\0', '\n');
    out += ",\"body\":";
    json::quote_into(out, body);
    return out;
}

}   // namespace

mail_feed::mail_feed(imap_store& store, mail_run& run, uint64_t first)
    : m_store(store), m_run(run), m_mail(run.owner().get_name()), m_shard(run.shard()),
      m_shards(std::max<uint32_t>(1, run.owner().get_shards())), m_seq(first), m_from(first + 1)
{
}

bool mail_feed::writes(const std::string& name) const
{
    return writer_of(name, m_shards) == m_shard;
}

std::string mail_feed::doc_id(const std::string& user, uint64_t hash) const
{
    return std::to_string(m_shard) + "-" + hex16(fnv(user)) + "-" + hex16(hash);
}

bool mail_feed::look(const std::string& name, seen_user& u)
{
    const bool was_held = m_store.holds_user(name);
    const auto folders = m_store.known_unused(name);
    // The folders' state in one number first, which every message gained, lost or moved changes, and a rename too.
    uint64_t stamp = 1469598103934665603ull;
    for (const auto& f : folders)
        for (const uint64_t x : {fnv(f->name), uint64_t{f->uidvalidity}, f->highestmodseq, uint64_t{f->msgs.size()}})
            stamp = (stamp ^ x) * 1099511628211ull;
    std::map<uint64_t, seen_message> now;
    if (stamp != u.stamp)
        for (const auto& f : folders)
            for (const auto& m : f->msgs)
            {
                seen_message& s = now[imap_store::email_hash(m.key)];
                if (s.key.empty())
                {
                    s.key = m.key;
                    s.size = m.size;
                }
                if (std::find(s.folders.begin(), s.folders.end(), f->name) == s.folders.end())
                    s.folders.push_back(f->name);
            }
    if (!was_held)
        m_store.let_go(name);
    if (stamp == u.stamp)
        return false;
    for (auto& [hash, s] : now)
        std::sort(s.folders.begin(), s.folders.end());
    const auto note = [&](uint64_t hash) {
        m_history.push_back({++m_seq, name, hash});
        if (m_history.size() > history_cap)
        {
            m_history.pop_front();
            m_from = m_history.front().seq;
        }
    };
    for (const auto& [hash, s] : now)
        if (const auto it = u.msgs.find(hash); it == u.msgs.end() || it->second.folders != s.folders)
            note(hash);
    for (const auto& [hash, s] : u.msgs)
        if (!now.count(hash))
            note(hash);
    u.msgs = std::move(now);
    u.stamp = stamp;
    return true;
}

void mail_feed::tick(int64_t now_ms)
{
    size_t looked = 0;
    for (const std::string& name : m_store.held_users())
        if (writes(name))
        {
            seen_user& u = m_users[name];
            if (now_ms - u.checked_ms < 1000)
                continue;
            u.checked_ms = now_ms;
            look(name, u);
            if (++looked >= users_a_turn)
                return;
        }
    if (m_backlog.empty() && now_ms - m_backlog_ms >= 60000)
    {
        m_backlog_ms = now_ms;
        for (auto& [name, file] : journal_users(m_store.list_path("")))
            if (writes(name))
                m_backlog.push_back(std::move(name));
    }
    while (!m_backlog.empty() && looked < users_a_turn)
    {
        const std::string name = std::move(m_backlog.back());
        m_backlog.pop_back();
        seen_user& u = m_users[name];
        u.checked_ms = now_ms;
        look(name, u);
        ++looked;
    }
    // Every user this shard writes was read once: a copy from here holds them all.
    if (m_backlog.empty() && m_backlog_ms != 0)
        m_ready = true;
}

std::vector<std::string> mail_feed::tokens_of(const std::string& who)
{
    std::vector<std::string> out{"m:" + m_mail + "/" + who};
    for (const auto& [owner, folder] : m_store.shared_with(who, 'r'))
        out.push_back("f:" + m_mail + "/" + owner + "/" + folder);
    return out;
}

void mail_feed::answer(std::string_view call, std::function<void(std::string)> reply)
{
    ++m_calls;
    json::jvalue req;
    const json::jvalue* q = nullptr;
    if (!json::json_reader(call, json::json_policy{16, true, false, false}).document(req) || !(q = json::member(req, "cdc")))
        return reply("{\"status\":400,\"body\":{\"code\":\"bad_call\",\"message\":\"a mail runtime answers {\\\"cdc\\\":{...}} here\"}}");
    if (json::string_of(*q, "collection") != "messages")
        return reply("{\"status\":404,\"body\":{\"code\":\"not_found\",\"message\":\"a mail runtime's one collection is messages\"}}");
    if (!m_ready)
        return reply("{\"status\":503,\"body\":{\"code\":\"unavailable\",\"message\":\"the mailboxes are still being read\"}}");
    // A message is read from the bucket for each document, so a page is smaller than a db's.
    const size_t limit = static_cast<size_t>(std::clamp<int64_t>(json::int_of(*q, "limit", 100), 1, 100));
    const json::jvalue* since_v = json::member(*q, "since");
    const json::jvalue* after = json::member(*q, "after");
    uint64_t since = 0;
    const bool has_since = since_v && since_v->k == json::jvalue::kind::string &&
                           std::from_chars(since_v->s.data(), since_v->s.data() + since_v->s.size(), since).ec == std::errc();
    // What the page sends, in order: each a put of a message read, a delete, or one of the copy's markers.
    struct item
    {
        uint64_t at{0};
        std::string name;   // put, delete, reset, synced
        std::string user;
        uint64_t hash{0};
        seen_message msg;
        std::string fields;
    };
    auto items = std::make_shared<std::vector<item>>();
    std::string next;
    const auto add = [&](uint64_t at, const std::string& user, uint64_t hash) {
        item it;
        it.at = at;
        it.user = user;
        it.hash = hash;
        it.name = "delete";
        if (const auto u = m_users.find(user); u != m_users.end())
            if (const auto m = u->second.msgs.find(hash); m != u->second.msgs.end())
            {
                it.name = "put";
                it.msg = m->second;
            }
        items->push_back(std::move(it));
    };
    if (!after && has_since && since <= m_seq && since + 1 >= m_from)
    {
        auto it = std::partition_point(m_history.begin(), m_history.end(), [&](const change& h) { return h.seq <= since; });
        uint64_t last = since;
        for (size_t n = 0; it != m_history.end() && n < limit; ++it, ++n)
        {
            last = it->seq;
            add(it->seq, it->user, it->hash);
        }
        if (last > since)
            items->push_back({last, "synced", {}, 0, {}, {}});
        next = "{\"since\":\"" + std::to_string(last) + "\"" + (it != m_history.end() ? ",\"more\":true" : "") + "}";
    }
    else
    {
        // A copy at the number it began at, every user's messages in turn by user and hash.
        uint64_t at = m_seq;
        std::string from_user;
        uint64_t from_hash = 0;
        if (after)
        {
            if (const json::jvalue* at_v = json::member(*q, "at"))
                std::from_chars(at_v->s.data(), at_v->s.data() + at_v->s.size(), at);
            const size_t sep = after->s.rfind('\x1f');
            from_user = after->s.substr(0, sep);
            if (sep != std::string::npos)
                std::from_chars(after->s.data() + sep + 1, after->s.data() + after->s.size(), from_hash, 16);
        }
        else
            items->push_back({at, "reset", {}, 0, {}, {}});
        size_t n = 0;
        std::string last_user;
        uint64_t last_hash = 0;
        bool more = false;
        for (auto u = after ? m_users.lower_bound(from_user) : m_users.begin(); u != m_users.end() && !more; ++u)
            for (auto m = after && u->first == from_user ? u->second.msgs.upper_bound(from_hash) : u->second.msgs.begin();
                 m != u->second.msgs.end(); ++m)
            {
                if (n == limit)
                {
                    more = true;
                    break;
                }
                add(at, u->first, m->first);
                last_user = u->first;
                last_hash = m->first;
                ++n;
            }
        if (!more)
        {
            items->push_back({at, "synced", {}, 0, {}, {}});
            next = "{\"since\":\"" + std::to_string(at) + "\"}";
        }
        else
        {
            next = "{\"after\":";
            json::quote_into(next, last_user + '\x1f' + hex16(last_hash));
            next += ",\"at\":" + std::to_string(at) + "}";
        }
    }
    // Each message to send read from the bucket and made a document on the pool; the page answered once all are.
    const auto finish = [this, items, next, reply = std::move(reply)] {
        std::string events = "[";
        for (const item& it : *items)
        {
            if (events.size() > 1)
                events += ',';
            events += "{\"id\":\"" + std::to_string(it.at) + "\",\"event\":\"" + it.name + "\",\"data\":";
            if (it.name == "reset" || it.name == "synced")
            {
                events += "{}}";
                continue;
            }
            const std::string id = doc_id(it.user, it.hash);
            std::string d = "{\"collection\":\"messages\",\"id\":";
            json::quote_into(d, id);
            if (it.name == "delete")
            {
                events += d + ",\"deleted\":true}}";
                continue;
            }
            d += ",\"version\":0,\"doc\":{\"id\":";
            json::quote_into(d, id);
            d += ",\"user\":";
            json::quote_into(d, it.user);
            d += ",\"folders\":[";
            std::string acl = "[";
            json::quote_into(acl, "m:" + m_mail + "/" + it.user);
            for (size_t i = 0; i < it.msg.folders.size(); ++i)
            {
                if (i)
                    d += ',';
                json::quote_into(d, it.msg.folders[i]);
                acl += ',';
                json::quote_into(acl, "f:" + m_mail + "/" + it.user + "/" + it.msg.folders[i]);
            }
            d += "],\"size\":" + std::to_string(it.msg.size) + it.fields + ",\"_acl\":" + acl + "]}}";
            events += d + "}";
        }
        reply("{\"status\":200,\"body\":{\"shards\":" + std::to_string(m_shards) + ",\"events\":" + events +
              "],\"next\":" + next + "}}");
    };
    auto left = std::make_shared<size_t>(1);
    auto done_one = [left, finish, alive = m_alive] {
        if (*alive && --*left == 0)
            finish();
    };
    for (size_t i = 0; i < items->size(); ++i)
    {
        if ((*items)[i].name != "put")
            continue;
        ++*left;
        const seen_message& msg = (*items)[i].msg;
        m_store.body(
            msg.key, msg.size,
            [this, items, i, done_one, alive = m_alive](std::shared_ptr<const std::string> bytes) {
                if (!*alive)
                    return;
                // A message that cannot be read is sent with its folders and no text, so it is found by its user.
                if (!bytes || bytes->empty())
                    return done_one();
                m_run.pool().submit(
                    m_run.cpu_lane(), [items, i, bytes] { (*items)[i].fields = message_fields(*bytes); }, done_one);
            },
            false, false);
    }
    done_one();
}

}   // namespace socketley::mail
