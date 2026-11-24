#pragma once
// A shard's change stream of the messages of the users it writes, which a search runtime follows (`--search <runtime>`
// here, `source=mail://<mail>` in its --schema): the `cdc` call a db answers, the one collection `messages`, asked of
// each shard by its own name.  The mail runtime keeps no index of its own then; IMAP SEARCH reads the messages as
// without one, since it asks for substrings a search runtime's words cannot answer.
//
// Each user's folders are compared, as their journal changes, with what was last seen of them: a message gained, lost,
// or moved between folders is a change, numbered from this start's microsecond on, so a follower of an earlier run is
// sent a copy.  A message is one document however many of the user's folders hold it, its id the shard, the user's and
// the message's hashes; it is read from the bucket when asked for, as it is then.
//
// A document is what an application shows of a message: user, folders, subject, from, to, cc, date, size and its text
// parts decoded (64 KiB at most).  It carries `_acl` with `m:<mail>/<user>` and `f:<mail>/<user>/<folder>` for each
// folder that holds it; a search runtime gives an account of the idp `m:` for its own mailbox and `f:` for each folder
// another user shares with it to read, asked of the mail runtime, so a change of an ACL sends nothing again.
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::mail
{

class imap_store;
class mail_run;

class mail_feed
{
public:
    static constexpr size_t history_cap = 200000;

    mail_feed(imap_store& store, mail_run& run, uint64_t first);

    // One user brought up to its folders a turn, those held here first, then every user this shard writes in turn.
    void tick(int64_t now_ms);
    // The answer to `{"cdc":{...}}`, as a db gives it, once the messages it sends are read.
    void answer(std::string_view call, std::function<void(std::string)> reply);
    // The `_acl` tokens of user `who`: its own mailbox, and each folder another shares with it to read.
    std::vector<std::string> tokens_of(const std::string& who);

    uint64_t seq() const { return m_seq; }
    uint64_t calls() const { return m_calls; }
    // Whether every user this shard writes has been read once, before which a copy would miss some.
    bool ready() const { return m_ready; }

private:
    struct seen_message
    {
        std::string key;
        uint64_t size{0};
        std::vector<std::string> folders;
    };
    struct seen_user
    {
        uint64_t stamp{0};
        int64_t checked_ms{0};
        std::map<uint64_t, seen_message> msgs;   // by the hash its EMAILID spells
    };
    struct change
    {
        uint64_t seq;
        std::string user;
        uint64_t hash;
    };
    // Compares the user's folders with what was seen of them, the differences into the history; false when unchanged.
    bool look(const std::string& name, seen_user& u);
    bool writes(const std::string& name) const;
    std::string doc_id(const std::string& user, uint64_t hash) const;

    imap_store& m_store;
    mail_run& m_run;
    std::string m_mail;
    uint32_t m_shard{0}, m_shards{1};
    uint64_t m_seq, m_from;
    std::deque<change> m_history;
    std::map<std::string, seen_user> m_users;
    std::vector<std::string> m_backlog;
    int64_t m_backlog_ms{0};
    bool m_ready{false};
    uint64_t m_calls{0};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::mail
