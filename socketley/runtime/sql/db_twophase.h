#pragma once
// PREPARE TRANSACTION's record (plan sqldb_P61 P3): a prepared transaction's commit, role and locks, kept as a row of
// the catalog tree under a key that sorts before every catalog kind, so the catalog never reads it while the log, a
// checkpoint, a Raft group and a backup carry it as they carry any row.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "db_locks.h"
#include "db_store.h"

namespace socketley::sql::db
{

struct prepared_lock
{
    lock_kind kind{lock_kind::row};
    uint32_t tree{0};
    std::string key;
    uint8_t mode{0};
};

struct prepared_record
{
    std::string gid;
    uint64_t txid{0};
    int64_t at_us{0};
    std::string owner;
    bool schema{false};
    std::vector<prepared_lock> locks;
    commit c;
};

// The catalog tree's key of the record of `gid`; the records of every gid lie from prepared_key({}) up to
// prepared_end().
std::string prepared_key(std::string_view gid);
std::string prepared_end();
bool is_prepared_key(std::string_view key);
std::string_view gid_of(std::string_view key);

std::string encode_prepared(const prepared_record& r);
bool decode_prepared(std::string_view bytes, prepared_record& out);

}   // namespace socketley::sql::db
