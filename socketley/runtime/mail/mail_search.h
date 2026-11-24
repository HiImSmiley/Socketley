#pragma once
// Each user's messages in a search index of their own beside the user's IMAP index (`<user>.search/`), so a search
// judges the messages it holds without reading them from the bucket: a substring by the trigrams the index keeps and
// then the text it keeps, FUZZY by its words with typos.  One shard writes a user's index, the one the name hashes to,
// as for push; it brings the index up to the user's folders, adding what they gained and dropping what they lost,
// which covers delivery, APPEND, import, expunge, MOVE and COPY alike and fills in the mailboxes made before it.  The
// other shards read the index as that one writes it.  A message the index does not hold yet is searched as before.
#include <cstdint>
#include <deque>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "mail_text.h"
#include "../../shared/search/index.h"

namespace socketley::mail
{

class imap_store;
struct imap_folder;
class mail_run;

// The shard of `shards` that writes what is kept of user `name`: the one the name hashes to, as for push.
uint32_t writer_of(std::string_view name, uint32_t shards);
// The users whose journal is in `dir` (<name>.log, each byte past the safe ones as %XX), each with its file's name
// without the .log.
std::vector<std::pair<std::string, std::string>> journal_users(const std::string& dir);

class mail_search
{
public:
    // A user's index at one moment, with its messages by the hash their EMAILID spells.
    struct held
    {
        std::shared_ptr<const search::view> v;
        std::unordered_map<uint64_t, search::ordinal> by_hash;
        // A folder's messages in this index, made once per change of the folder for every session of the shard: by
        // UID ascending with its ordinal (UINT32_MAX where the index does not hold it), and by ordinal ascending.
        struct folder_map
        {
            const void* folder{nullptr};
            uint32_t uidvalidity{0};
            uint64_t version{0};
            std::vector<std::pair<uint32_t, search::ordinal>> by_uid;
            std::vector<std::pair<search::ordinal, uint32_t>> by_ord;
        };
        const folder_map& map_of(const imap_folder& f) const;
        mutable std::unordered_map<const void*, folder_map> folders;
    };

    mail_search(imap_store& store, mail_run& run);
    ~mail_search();
    mail_search(const mail_search&) = delete;
    mail_search& operator=(const mail_search&) = delete;

    // The user's index as far as this shard has it, null where it has none yet; asking opens it, or brings it up to
    // what the writing shard wrote, on the pool for a later search.
    std::shared_ptr<const held> of(const std::string& user);
    // The writing shard's work: the users it holds brought up to their folders, then the others in turn.
    void tick(int64_t now_ms);

    // Whether this runtime keeps the indexes (--search-builtin, and not kept off by the test aid).
    bool on() const;
    // Every user this shard writes, or `only`, indexed again from their folders: each index taken away once nothing
    // of it is out on the pool, then filled anew; how many users.
    size_t reindex(const std::string& only);
    uint64_t indexed() const { return m_indexed; }
    uint64_t judged() const { return m_judged; }
    void note_judged(uint64_t n = 1) { m_judged += n; }

private:
    struct user
    {
        std::unique_ptr<search::index> ix;
        bool busy{false};       // the index is out on the pool
        bool missing{false};    // a reader found no index there yet
        bool broken{false};     // the writer could not open it
        int64_t checked_ms{0};
        std::shared_ptr<const held> now;
        int64_t used_ms{0}, refreshed_ms{0};
        // The writer's: the folders as last brought in, what is still to add, and what could not be read.
        uint64_t stamp{0};
        std::deque<std::pair<std::string, uint64_t>> todo;
        std::unordered_set<uint64_t> unreadable;
        std::vector<search::write_op> batch;
        size_t reading{0};
        bool reconciling{false};
        // The batch holds a message past the size read alone, so it is written before anything joins it.
        bool batch_big{false};
        // The trigram filters of the user's messages taken away, once the index held every one.
        bool filters_gone{false};
    };
    bool writes(const std::string& name) const;
    // The users whose journal is under the store's directory and whose index this shard writes.
    std::vector<std::string> listed_users() const;
    // The users reindex() named whose index is still to be taken away.
    std::unordered_set<std::string> m_rebuild;
    void take_away(int64_t now_ms);
    std::string dir_of(const std::string& name) const;
    // The user's journal file as it is now, in one number.
    uint64_t log_stamp(const std::string& name) const;
    void open(const std::string& name, user& u);
    void refresh(const std::string& name, user& u);
    // The writer's pass over one user; false where nothing was due.
    bool reconcile(const std::string& name, user& u);
    void read_more(const std::string& name);
    void commit(const std::string& name, user& u);
    static std::shared_ptr<const held> hold(std::shared_ptr<const search::view> v);
    // The next user whose journal the turn of backfill looks at, and the names it lists them from.
    std::vector<std::string> m_backlog;
    int64_t m_backlog_ms{0};
    // Each user's journal as its index was last brought up to it.
    std::unordered_map<std::string, uint64_t> m_log_stamps;

    imap_store& m_store;
    mail_run& m_run;
    std::unordered_map<std::string, user> m_users;
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
    uint64_t m_indexed{0}, m_judged{0};
};

}   // namespace socketley::mail
