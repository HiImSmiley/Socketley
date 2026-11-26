#pragma once
// A mail runtime's spool shared through its storage runtime (--spool-shared): every message the spool takes is also
// an object of the bucket <mailbox bucket>-spool, <runtime>/<shard>/<id>, its envelope ahead of the message, written
// before its sender is told 250 and deleted when its delivery is over.  A mail runtime that starts adopts every
// object it does not hold, so a fleet that starts the runtime on another node (the storage a cluster of its own)
// delivers what the first node had taken; what it holds whose object is gone was delivered there, and is dropped.
//
// What became of each recipient stays on the node that tried it: a message adopted is tried for all its recipients,
// so one delivered just before its node was lost may arrive twice, as SMTP allows, and never not at all.
#include <cstdint>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include "mail_spool.h"

namespace socketley::mail
{

class mail_run;

class shared_spool
{
public:
    explicit shared_spool(mail_run& run) : m_run(run) {}
    ~shared_spool();

    // --spool-shared read; false with `why` where there is no --storage to share it through.
    bool configure(const std::string& state_dir, std::string& why);
    bool enabled() const { return m_enabled; }
    // Every object of the bucket has been looked at since the start, so nothing another node took waits unseen.
    bool caught_up() const { return !m_enabled || m_caught_up; }

    // The spool's two hooks.
    void written(const entry_ptr& e, std::function<void(bool)> done);
    void removed(const std::string& id);
    // The adoption begun, and begun again after a store that did not answer; deletes the store did not take, again.
    void tick(int64_t now_ms);

    uint64_t copies() const { return m_copies; }
    uint64_t copy_failures() const { return m_copy_failures; }
    uint64_t adopted() const { return m_adopted; }
    uint64_t dropped() const { return m_dropped; }

private:
    struct putting;
    std::string key_of(const std::string& id) const;
    void put_next(const std::shared_ptr<putting>& p);
    void put_piece(const std::shared_ptr<putting>& p);
    void list_on(std::string after);
    void adopt_next();
    void fetch(const std::string& id, uint64_t size);
    void take(const std::string& id, const std::string& object);
    void settle();
    void failed(const char* what);
    void note(char sign, const std::string& id);
    void del(const std::string& id);

    mail_run&   m_run;
    bool        m_enabled{false};
    std::string m_storage, m_bucket, m_prefix;
    // The ids whose copy this node made or adopted, appended to a file as they come and go: what tells a message
    // delivered elsewhere (known here, its object gone) from one taken before the spool was shared.
    std::string m_ids_path;
    int         m_ids_fd{-1};
    std::set<std::string> m_known;
    // Those copied since this start, which a listing begun before them does not name.
    std::set<std::string> m_fresh;
    // The adoption: the objects listed, those still to fetch, and whether it runs or is over.
    std::set<std::string> m_listed;
    std::vector<std::pair<std::string, uint64_t>> m_to_fetch;
    std::set<std::string> m_adopting;
    bool        m_running{false}, m_caught_up{false}, m_bucket_made{false};
    int64_t     m_next_try_ms{0};
    std::set<std::string> m_deletes;
    uint64_t    m_copies{0}, m_copy_failures{0}, m_adopted{0}, m_dropped{0};
    std::shared_ptr<bool> m_alive{std::make_shared<bool>(true)};
};

}   // namespace socketley::mail
