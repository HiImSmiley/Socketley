#include "dav_store.h"


#include <algorithm>

#include "mail_mailbox.h"
#include "../../shared/storage/storage_rpc.h"

namespace socketley::mail
{

namespace rpc = socketley::storage_rpc;

namespace
{

// A collection holds this many entries at most, ten pages of a listing.
constexpr size_t max_entries = 10000;

// An etag as the storage gave it, without the quotes HTTP puts around it, which the DAV answer adds once.
std::string bare(std::string_view e)
{
    if (e.size() >= 2 && e.front() == '"' && e.back() == '"')
        e = e.substr(1, e.size() - 2);
    return std::string(e);
}

}   // namespace

bool dav_store::collection_ok(std::string_view name)
{
    if (name.empty() || name.size() > 64 || name.front() == '.')
        return false;
    return std::all_of(name.begin(), name.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
               c == '-';
    });
}

bool dav_store::entry_ok(std::string_view name)
{
    if (name.empty() || name.size() > 255 || name.front() == '.')
        return false;
    return std::all_of(name.begin(), name.end(), [](char c) {
        const auto u = static_cast<unsigned char>(c);
        return u > 0x20 && u != 0x7F && c != '/' && c != '\\';
    });
}

std::string dav_store::key_of(const std::string& user, const std::string& kind, const std::string& coll,
                              const std::string& name) const
{
    return ".dav/" + user + "/" + kind + "/" + coll + "/" + name;
}

void dav_store::list_page(std::string prefix, std::string after, std::shared_ptr<std::vector<entry>> got,
                          std::shared_ptr<std::vector<std::string>> prefixes, bool folders, std::function<void(bool)> done)
{
    rpc::request rq;
    rq.kind = rpc::op::list;
    rq.bucket = m_boxes.bucket();
    rq.prefix = prefix;
    rq.delimiter = "/";
    rq.start_after = after;
    m_boxes.ask(m_boxes.storage(), rpc::encode(rq),
                [this, prefix, got, prefixes, folders, done, alive = m_alive](request_status st, std::string_view bytes) {
                    if (!*alive)
                        return;
                    rpc::reply r;
                    // A bucket not made yet holds nothing.
                    if (st != request_status::ok || !rpc::decode(bytes, rpc::op::list, r))
                        return done(false);
                    if (!r.ok)
                        return done(r.code == "NoSuchBucket");
                    std::string last;
                    for (auto& o : r.objects)
                    {
                        last = o.key;
                        std::string name = o.key.substr(prefix.size());
                        if (!folders && !name.empty() && name.front() != '.')
                            got->push_back({std::move(name), bare(o.etag), o.size, o.mtime_ms});
                    }
                    for (const auto& p : r.prefixes)
                    {
                        last = std::max(last, p);
                        std::string name = p.substr(prefix.size());
                        if (!name.empty() && name.back() == '/')
                            name.pop_back();
                        if (folders && collection_ok(name))
                            prefixes->push_back(std::move(name));
                    }
                    if (r.truncated && !last.empty() && got->size() < max_entries && prefixes->size() < 1000)
                        return list_page(prefix, last, got, prefixes, folders, done);
                    done(true);
                });
}

void dav_store::collections(const std::string& user, const std::string& kind,
                            std::function<void(bool, std::vector<std::string>)> done)
{
    auto got = std::make_shared<std::vector<entry>>();
    auto names = std::make_shared<std::vector<std::string>>();
    list_page(".dav/" + user + "/" + kind + "/", {}, got, names, true, [kind, names, done](bool ok) {
        std::vector<std::string> out{std::string(default_of(kind))};
        for (auto& n : *names)
            if (n != out.front())
                out.push_back(std::move(n));
        done(ok, std::move(out));
    });
}

void dav_store::entries(const std::string& user, const std::string& kind, const std::string& coll,
                        std::function<void(bool, std::vector<entry>)> done)
{
    auto got = std::make_shared<std::vector<entry>>();
    auto names = std::make_shared<std::vector<std::string>>();
    list_page(key_of(user, kind, coll, ""), {}, got, names, false, [got, done](bool ok) { done(ok, std::move(*got)); });
}

void dav_store::get(const std::string& user, const std::string& kind, const std::string& coll, const std::string& name,
                    std::function<void(bool, bool, std::string, std::string)> done)
{
    rpc::request rq;
    rq.kind = rpc::op::get;
    rq.bucket = m_boxes.bucket();
    rq.key = key_of(user, kind, coll, name);
    m_boxes.ask(m_boxes.storage(), rpc::encode(rq), [done, alive = m_alive](request_status st, std::string_view bytes) {
        if (!*alive)
            return;
        rpc::reply r;
        if (st != request_status::ok || !rpc::decode(bytes, rpc::op::get, r))
            return done(false, false, {}, {});
        if (!r.ok)
            return done(r.code == "NoSuchKey" || r.code == "NoSuchBucket", false, {}, {});
        done(true, true, std::move(r.data), bare(r.info.etag));
    });
}

void dav_store::head(const std::string& user, const std::string& kind, const std::string& coll, const std::string& name,
                     std::function<void(bool, std::string)> done)
{
    rpc::request rq;
    rq.kind = rpc::op::head;
    rq.bucket = m_boxes.bucket();
    rq.key = key_of(user, kind, coll, name);
    m_boxes.ask(m_boxes.storage(), rpc::encode(rq), [done, alive = m_alive](request_status st, std::string_view bytes) {
        if (!*alive)
            return;
        rpc::reply r;
        if (st != request_status::ok || !rpc::decode(bytes, rpc::op::head, r))
            return done(false, {});
        if (!r.ok)
            return done(r.code == "NoSuchKey" || r.code == "NoSuchBucket" || r.code == "NotFound", {});
        done(true, bare(r.info.etag));
    });
}

void dav_store::put(const std::string& user, const std::string& kind, const std::string& coll, const std::string& name,
                    std::string data, std::string type, std::string expect,
                    std::function<void(int, std::string)> done)
{
    m_boxes.make_bucket([this, user, kind, coll, name, data = std::move(data), type = std::move(type),
                         expect = std::move(expect), done, alive = m_alive](bool made) mutable {
        if (!*alive)
            return;
        if (!made)
            return done(503, {});
        rpc::request rq;
        rq.kind = rpc::op::put;
        rq.bucket = m_boxes.bucket();
        rq.key = key_of(user, kind, coll, name);
        rq.data = std::move(data);
        rq.content_type = std::move(type);
        if (expect == "-")
            rq.if_none_match = "*";
        else if (!expect.empty())
            rq.if_match = "\"" + expect + "\"";
        m_boxes.ask(m_boxes.storage(), rpc::encode(rq),
                    [this, user, kind, coll, name, done, alive](request_status st, std::string_view bytes) {
                        if (!*alive)
                            return;
                        rpc::reply r;
                        if (st != request_status::ok || !rpc::decode(bytes, rpc::op::put, r))
                            return done(503, {});
                        if (!r.ok)
                            return done(r.code == "PreconditionFailed" || r.code == "NoSuchKey" ? 412 : 503, {});
                        done(0, r.info.etag.empty() ? std::string("0") : bare(r.info.etag));
                    });
    });
}

void dav_store::remove(const std::string& user, const std::string& kind, const std::string& coll,
                       const std::string& name, std::string expect, std::function<void(int)> done)
{
    rpc::request rq;
    rq.kind = rpc::op::del;
    rq.bucket = m_boxes.bucket();
    rq.key = key_of(user, kind, coll, name);
    if (!expect.empty())
        rq.if_match = "\"" + expect + "\"";
    m_boxes.ask(m_boxes.storage(), rpc::encode(rq),
                [this, user, kind, coll, name, done, alive = m_alive](request_status st, std::string_view bytes) {
                    if (!*alive)
                        return;
                    rpc::reply r;
                    if (st != request_status::ok || !rpc::decode(bytes, rpc::op::del, r))
                        return done(503);
                    if (!r.ok)
                        return done(r.code == "PreconditionFailed" ? 412 : 503);
                    done(0);
                });
}

void dav_store::remove_collection(const std::string& user, const std::string& kind, const std::string& coll,
                                  std::function<void(bool)> done)
{
    entries(user, kind, coll, [this, user, kind, coll, done, alive = m_alive](bool ok, std::vector<entry> all) {
        if (!*alive)
            return;
        if (!ok)
            return done(false);
        auto names = std::make_shared<std::vector<std::string>>();
        for (auto& e : all)
            names->push_back(std::move(e.name));
        // A listing that stopped at its cap leaves more behind, so the collection is listed again before .props goes.
        if (all.size() < max_entries)
        {
            names->push_back(".props");
            return remove_each(user, kind, coll, names, 0, true, done);
        }
        remove_each(user, kind, coll, names, 0, true, [this, user, kind, coll, done, alive](bool removed) {
            if (!*alive)
                return;
            if (!removed)
                return done(false);
            remove_collection(user, kind, coll, done);
        });
    });
}

void dav_store::remove_each(const std::string& user, const std::string& kind, const std::string& coll,
                            std::shared_ptr<std::vector<std::string>> names, size_t i, bool all_ok,
                            std::function<void(bool)> done)
{
    if (i == names->size())
        return done(all_ok);
    const std::string name = (*names)[i];
    remove(user, kind, coll, name, {}, [this, user, kind, coll, names, i, all_ok, done](int status) {
        remove_each(user, kind, coll, names, i + 1, all_ok && status == 0, done);
    });
}

void dav_store::props(const std::string& user, const std::string& kind, const std::string& coll,
                      std::function<void(bool, bool, std::vector<std::pair<std::string, std::string>>)> done)
{
    get(user, kind, coll, ".props", [done](bool ok, bool found, std::string data, std::string) {
        std::vector<std::pair<std::string, std::string>> out;
        for (std::string_view rest = data; !rest.empty();)
        {
            const size_t nl = rest.find('\n');
            const std::string_view line = rest.substr(0, nl);
            rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
            const size_t tab = line.find('\t');
            if (tab != std::string_view::npos)
                out.emplace_back(std::string(line.substr(0, tab)), std::string(line.substr(tab + 1)));
        }
        done(ok, found, std::move(out));
    });
}

void dav_store::set_props(const std::string& user, const std::string& kind, const std::string& coll,
                          const std::vector<std::pair<std::string, std::string>>& props, std::function<void(bool)> done)
{
    std::string text;
    for (const auto& [k, v] : props)
    {
        std::string value = v;
        std::replace(value.begin(), value.end(), '\n', ' ');
        std::replace(value.begin(), value.end(), '\r', ' ');
        text += k + "\t" + value + "\n";
    }
    put(user, kind, coll, ".props", std::move(text), "text/plain", {},
        [done](int status, std::string) { done(status == 0); });
}

void dav_store::token(const std::string& user, const std::string& kind, const std::string& coll,
                      std::function<void(bool, std::string)> done)
{
    rpc::request rq;
    rq.kind = rpc::op::changes_since;
    rq.bucket = m_boxes.bucket();
    rq.prefix = key_of(user, kind, coll, {});
    m_boxes.ask(m_boxes.storage(), rpc::encode(rq), [done, alive = m_alive](request_status st, std::string_view bytes) {
        if (!*alive)
            return;
        rpc::reply r;
        if (st != request_status::ok || !rpc::decode(bytes, rpc::op::changes_since, r))
            return done(false, {});
        // A bucket not made yet holds nothing, which a later token tells apart from what it then holds.
        if (!r.ok)
            return r.code == "NoSuchBucket" ? done(true, std::string(empty_token)) : done(false, {});
        done(true, r.next);
    });
}

void dav_store::changes_since(const std::string& user, const std::string& kind, const std::string& coll,
                              std::string since, changes_done done)
{
    auto got = std::make_shared<std::vector<std::pair<std::string, bool>>>();
    changes_page(key_of(user, kind, coll, {}), std::move(since), got, 0, std::move(done));
}

void dav_store::changes_page(std::string prefix, std::string since,
                             std::shared_ptr<std::vector<std::pair<std::string, bool>>> got, size_t pages,
                             changes_done done)
{
    rpc::request rq;
    rq.kind = rpc::op::changes_since;
    rq.bucket = m_boxes.bucket();
    rq.prefix = prefix;
    rq.start_after = since == empty_token ? std::string() : since;
    const bool was_empty = since == empty_token;
    m_boxes.ask(m_boxes.storage(), rpc::encode(rq),
                [this, prefix, got, pages, done, was_empty, alive = m_alive](request_status st, std::string_view bytes) {
                    if (!*alive)
                        return;
                    rpc::reply r;
                    if (st != request_status::ok || !rpc::decode(bytes, rpc::op::changes_since, r))
                        return done(false, false, {}, {});
                    if (!r.ok && r.code == "NoSuchBucket" && was_empty)
                        return done(true, false, {}, std::string(empty_token));
                    if (!r.ok)
                        return done(r.code == "ExpiredToken", r.code == "ExpiredToken", {}, {});
                    // A token from before the bucket was made is answered with where things stand: listed again.
                    if (was_empty)
                        return done(true, true, {}, {});
                    for (const auto& o : r.objects)
                    {
                        std::string name = o.key.substr(prefix.size());
                        if (name.empty() || name.front() == '.' || name.find('/') != std::string::npos)
                            continue;
                        bool removed = false;
                        for (const auto& [k, v] : o.metadata)
                            removed = removed || (k == "removed" && v == "1");
                        auto it = std::find_if(got->begin(), got->end(), [&](const auto& c) { return c.first == name; });
                        if (it == got->end())
                            got->emplace_back(std::move(name), removed);
                        else
                            it->second = removed;
                    }
                    // So many changes the client is better off listing the collection again.
                    if (r.truncated && (pages + 1 >= max_change_pages || got->size() >= max_entries))
                        return done(true, true, {}, {});
                    if (r.truncated)
                        return changes_page(prefix, r.next, got, pages + 1, done);
                    done(true, false, std::move(*got), r.next);
                });
}

}   // namespace socketley::mail
