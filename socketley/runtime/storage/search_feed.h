#pragma once
// A shard's change stream of its objects' names, which a search runtime follows (`--search <runtime>` here,
// `source=storage://<storage>/<bucket>` in its --schema): the `cdc` call a db answers, one bucket a collection, asked
// of each shard by its own name, as each shard keeps only the keys it owns.
//
// A change is numbered as it is made, from this start's microsecond on, so a follower that stood at a number of an
// earlier run is sent a copy, as a db sends one where its history no longer reaches; the history is the keys
// changed, at most `history_cap`.  A change is sent as the key is when asked: ten writes of one key between two asks
// are one document.
//
// A document is the object's key, its name and folder, its type (as the web interface's facet), size and time, under
// an id of the shard and the key's digest -- a key holds bytes no document id may -- so a copy's end removes only what
// this shard no longer holds.  Each carries `_acl: ["b:<storage>/<bucket>"]`, the token a search runtime gives an
// account the storage lets list the bucket; what an object's own rules refuse is checked again per answer.
#include <cstdint>
#include <deque>
#include <string>
#include <string_view>
#include <utility>

namespace socketley::storage
{

class object_store;

// The document id of `key` kept by `shard`: the shard, '-', and 32 hex digits of the key's SHA-256.
std::string feed_doc_id(uint32_t shard, std::string_view key);

class search_feed
{
public:
    static constexpr size_t history_cap = 200000;

    search_feed(std::string storage, uint32_t shard, uint32_t shards, uint64_t first)
        : m_storage(std::move(storage)), m_shard(shard), m_shards(shards), m_seq(first), m_from(first + 1)
    {
    }

    // A key whose latest version this shard put in place or took away.
    void changed(const std::string& bucket, const std::string& key);
    // A bucket let go of, or anything else no history reaches past: every follower is sent a copy.
    void reload();

    // The answer to `{"cdc":{...}}`, as a db gives it, with the shard count beside the events.
    std::string answer(const object_store& store, std::string_view call);

    uint64_t seq() const { return m_seq; }
    uint64_t calls() const { return m_calls; }

private:
    std::string m_storage;
    uint32_t m_shard, m_shards;
    uint64_t m_seq;
    uint64_t m_from;
    struct change
    {
        uint64_t seq;
        std::string bucket, key;
    };
    std::deque<change> m_history;
    uint64_t m_calls{0};
};

}   // namespace socketley::storage
