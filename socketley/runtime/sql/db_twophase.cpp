#include "db_twophase.h"

#include <algorithm>

#include "../../shared/util/byte_codec.h"
#include "db_keys.h"
#include "db_storage.h"

namespace socketley::sql::db
{

namespace
{

constexpr uint8_t record_version = 1;

std::string kind_prefix(int64_t kind)
{
    std::string k;
    keys::put_int(k, kind);
    return k;
}

bool take(std::string_view in, size_t& at, uint64_t& v) { return socketley::bytes::load_uvarint(in.data(), in.size(), at, v); }

bool take(std::string_view in, size_t& at, std::string& s)
{
    uint64_t n = 0;
    if (!take(in, at, n) || n > in.size() - at)
        return false;
    s.assign(in.substr(at, n));
    at += n;
    return true;
}

void put(std::string& out, std::string_view s)
{
    socketley::bytes::append_uvarint(out, s.size());
    out += s;
}

}   // namespace

// Kind 0 sorts before the catalog's first kind (schema = 1), where its reader begins.
std::string prepared_key(std::string_view gid) { return kind_prefix(0).append(gid); }

std::string prepared_end() { return kind_prefix(1); }

bool is_prepared_key(std::string_view key)
{
    static const std::string p = kind_prefix(0);
    return key.starts_with(p);
}

std::string_view gid_of(std::string_view key) { return key.substr(kind_prefix(0).size()); }

std::string encode_prepared(const prepared_record& r)
{
    std::string out(1, static_cast<char>(record_version));
    put(out, r.gid);
    socketley::bytes::append_uvarint(out, r.txid);
    socketley::bytes::append_uvarint(out, socketley::bytes::zigzag(r.at_us));
    put(out, r.owner);
    out += static_cast<char>(r.schema);
    socketley::bytes::append_uvarint(out, r.locks.size());
    for (const prepared_lock& l : r.locks)
    {
        out += static_cast<char>(l.kind);
        socketley::bytes::append_uvarint(out, l.tree);
        put(out, l.key);
        out += static_cast<char>(l.mode);
    }
    std::vector<commit> one{r.c};
    put(out, write_bundle(one));
    return out;
}

bool decode_prepared(std::string_view in, prepared_record& out)
{
    if (in.empty() || static_cast<uint8_t>(in[0]) != record_version)
        return false;
    size_t at = 1;
    uint64_t txid = 0, at_us = 0, n = 0;
    if (!take(in, at, out.gid) || !take(in, at, txid) || !take(in, at, at_us) || !take(in, at, out.owner) ||
        at >= in.size())
        return false;
    out.txid = txid;
    out.at_us = socketley::bytes::unzigzag(at_us);
    out.schema = in[at++] != 0;
    if (!take(in, at, n) || n > in.size())
        return false;
    out.locks.resize(n);
    for (prepared_lock& l : out.locks)
    {
        uint64_t tree = 0;
        if (at >= in.size())
            return false;
        l.kind = static_cast<lock_kind>(in[at++]);
        if (!take(in, at, tree) || !take(in, at, l.key) || at >= in.size() || l.kind > lock_kind::advisory)
            return false;
        l.tree = static_cast<uint32_t>(tree);
        l.mode = static_cast<uint8_t>(in[at++]);
    }
    std::string bundle;
    std::vector<commit> cs;
    if (!take(in, at, bundle) || at != in.size() || !read_bundle(bundle, cs) || cs.size() != 1)
        return false;
    out.c = std::move(cs[0]);
    out.c.statistics_only = !out.schema;
    return true;
}

}   // namespace socketley::sql::db
