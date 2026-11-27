#pragma once
// An index's batches before the segment that holds them is on the disk: a journal file a generation
// (`journal.<gen>`), each record one batch's changes, made durable by a group sync through the ring (durable_journal,
// mesh L2), so a batch is answered once its record is synced and its segment kept in memory.  A flush begins the next
// generation, which batches go to while the segment is written; once the manifest names it, the older files go.  A
// start replays every generation from the one the manifest names, in order.
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "index.h"

class event_loop;

namespace socketley
{
class durable_journal;
class file_io;
}

namespace socketley::search
{

struct journal_batch
{
    std::optional<std::string> pk;
    bool force_pk{false};
    // A deletion by filter keeps its filter's text (write_op::filter_text), which the replay reads again.
    std::vector<write_op> ops;
    // The task that made the batch, where its writer names one (a write whose rerun would not give the same): a start
    // that finds the record knows the task is done.  0 for none.
    uint64_t task{0};
    // A batch that is the documents of tasks its writer keeps elsewhere, named here and not written twice: the replay
    // is given no ops and makes them from the tasks.
    std::vector<uint64_t> tasks;
};

// What a record may hold, which the reader checks and the writer keeps to, so no record written is one a start refuses.
inline constexpr size_t journal_max_pk = 4096;
inline constexpr size_t journal_max_text = 64u << 20;
std::string encode_journal_batch(const journal_batch& b);
// The record into `out`, false with `why` where it holds a primary key or a document past the reader's bounds.
bool encode_journal_batch(const journal_batch& b, std::string& out, std::string& why);
// The same of ops the caller holds, so a batch is encoded without a copy of its documents.
bool encode_journal_ops(const std::optional<std::string>& pk, bool force_pk, const std::vector<write_op>& ops,
                        std::string& out, std::string& why, uint64_t task = 0);
// A record that names the tasks whose documents the batch is.
std::string encode_journal_tasks(const std::optional<std::string>& pk, bool force_pk, const std::vector<uint64_t>& tasks);
bool decode_journal_batch(std::string_view in, journal_batch& out);

class index_journal
{
public:
    index_journal();
    ~index_journal();
    index_journal(const index_journal&) = delete;
    index_journal& operator=(const index_journal&) = delete;

    // The batches of every generation from `from` on handed to `replay` in order, then a generation begun for what
    // comes next; false with `why` where a file is not this journal's.
    bool open(const std::string& dir, uint64_t from, file_io* io, event_loop* loop,
              const std::function<void(journal_batch&)>& replay, std::string& why);
    // False with `why`; `too_large` says the batch was refused for a record past the reader's bounds, not the disk.
    bool append(const journal_batch& b, std::string& why, bool* too_large = nullptr);
    // A record encode_journal_ops made.
    bool append_record(std::string record, std::string& why);
    // `then` once every batch appended so far is durable; false where the disk refused one.
    void when_durable(std::function<void(bool)> then);
    uint64_t generation() const { return m_gen; }
    // The next generation begun, which appends go to from now on; the one before stays until its syncs are done.
    bool rotate(std::string& why);
    // The files of the generations before `gen`, which a manifest now replays from, taken away.
    void drop_before(uint64_t gen);
    // Appends that begin no sync of their own (--fsync interval or never), put on the disk by sync_soon or sync_now.
    void set_lazy(bool lazy);
    void sync_soon();
    bool sync_now();
    void close();

private:
    bool begin(uint64_t gen, std::string& why);
    std::string m_dir;
    file_io* m_io{nullptr};
    event_loop* m_loop{nullptr};
    uint64_t m_gen{0};
    bool m_lazy{false};
    std::shared_ptr<durable_journal> m_cur;
    // The generation rotate() let go of while its last syncs are still to come: when_durable and sync_now wait for it.
    std::weak_ptr<durable_journal> m_prev;
};

}   // namespace socketley::search
