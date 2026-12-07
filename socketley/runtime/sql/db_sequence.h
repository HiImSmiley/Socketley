#pragma once
// Sequences and the row ids of tables without a primary key (plan sqldb_P61 6.4): values given out from blocks, each
// block reserved by a commit of its own before any value of it is handed out, so a crash leaves a gap and never gives
// a value twice.  Not transactional, as Postgres' sequences are not: a rolled back nextval keeps its value used.
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "db_catalog.h"
#include "db_store.h"
#include "db_txn.h"

namespace socketley::sql::db
{

// The row a sequence's (or a table's row ids') state tree holds under the empty key: the next value no block has
// taken yet.  ALTER SEQUENCE RESTART and TRUNCATE ... RESTART IDENTITY write it with the value to start from.
std::string sequence_state(int64_t next);
bool read_sequence_state(std::string_view row, int64_t& next);

class block_allocator
{
public:
    enum class answer : uint8_t { ok, wait, error };

    explicit block_allocator(store& s) : m_store(s) {}

    // The sequence's next value; `wait` while its next block is reserved, `ready` called then; 2200H past its bound
    // without CYCLE.  `name` for the message.
    answer next(tree_id state, const sequence_desc& d, std::string_view name, int64_t& out, db_error& err,
                std::function<void()> ready);
    // A table's next row id (from 1, without end).
    answer next_row_id(tree_id state, int64_t& out, db_error& err, std::function<void()> ready);
    // setval: the next value given is `v` (+ increment when `is_called`); written at once, the block forgotten.
    answer set(tree_id state, const sequence_desc& d, std::string_view name, int64_t v, bool is_called, db_error& err,
               std::function<void()> ready);
    // The value nextval would give next, taking none: the block in hand, else the newest committed state.
    answer peek(tree_id state, const sequence_desc& d, int64_t& next, db_error& err, std::function<void()> ready);
    // A state written by a transaction (RESTART, TRUNCATE): the block in memory is dropped, the next value read anew.
    void forget(tree_id state);
    // ALTER SEQUENCE without RESTART committed: the value after the last one given is taken at the new increment and
    // within the new bounds, as Postgres keeps last_value; the block in hand, reserved under the old ones, is dropped.
    void rebase(tree_id state, const sequence_desc& d, std::string name, int64_t old_increment);
    // A sequence (or a table's row ids) whose state tree `t` created and has not committed: the values are handed
    // from the state in `t`'s own writes, which commit with the tree or go with it.
    static bool next_in(txn& t, tree_id state, const sequence_desc& d, std::string_view name, int64_t& out,
                        db_error& err);
    static bool set_in(txn& t, tree_id state, const sequence_desc& d, std::string_view name, int64_t v, bool is_called,
                       db_error& err);
    static bool peek_in(txn& t, tree_id state, const sequence_desc& d, int64_t& next, db_error& err);
    static sequence_desc row_ids();

private:
    struct slot
    {
        int64_t next{0};        // the next value of the block in hand
        int64_t left{0};        // how many of it are left
        bool reserving{false};
        bool row_ids{false};
        uint8_t blocks{0};      // blocks reserved in a row, each twice the last, so a load commits a few
        std::chrono::steady_clock::time_point reserved_at{};   // when the block in hand was asked for
        std::vector<std::function<void()>> waiters;
        db_error failed;        // the reservation's error, handed to the next caller once
        int64_t shift{0};       // added to the stored state by the next reservation: an increment changed since
    };
    void reserve(tree_id state, sequence_desc d, std::string name);
    void finish(tree_id state, db_error err, int64_t first, int64_t count);
    // The store's refusal of a block's commit, read inside its answer.
    db_error refusal() const;

    store& m_store;
    std::map<tree_id, slot> m_slots;
};

// What a session remembers of its sequences for currval and lastval.
struct session_sequences
{
    std::map<uint32_t, int64_t> last;   // by the sequence's OID
    uint32_t last_used{0};
    void used(uint32_t seq, int64_t v)
    {
        last[seq] = v;
        last_used = seq;
    }
};

}   // namespace socketley::sql::db
