#pragma once
// People search (`GET /users?q=`): the idp's accounts in a search index of the search library, kept in memory and
// brought up to the account store's changes before each search, so typing `@an` finds `anna` and `Andrea Müller`
// from the first character on, with typos as Meilisearch forgives them: an exact username first, then the usernames
// it begins, then typos, then display names.  A signed-in account sees the username, display name and picture of
// the accounts that show themselves; an admin also their e-mail, and the hidden and disabled ones.
// Group search (`GET /groups?q=`): the groups the accounts are in, each with how many hold it, in a second index
// made from the same accounts; a signed-in account finds the groups an account it could find is in, an admin all.
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>

#include "idp_accounts.h"
#include "../../shared/search/index.h"

namespace socketley::idp
{

class people_directory
{
public:
    explicit people_directory(const account_store& store) : m_store(store) {}

    // An account written or removed; the next search takes it up.
    void changed(std::string_view id) { m_dirty.insert(std::string(id)); }
    // The store read whole again (a snapshot, a follower's catch-up): every account is taken up.
    void reload() { m_all = true; }

    // `{"users":[...]}` for `q` (at most `limit`, up to 50), as `admin` or not sees them; false with `why` where the
    // index could not be made.
    bool find(std::string_view q, size_t limit, bool admin, std::string& out, std::string& why);
    // `{"groups":[{"name":..},...]}` for `q`, the same way; an admin also sees each group's `members`.
    bool find_groups(std::string_view q, size_t limit, bool admin, std::string& out, std::string& why);
    // Whether `sub` may search again now: 60 searches a minute an account, so no one walks the directory by asking.
    bool may_search(const std::string& sub, int64_t now_ms);

    uint64_t searches() const { return m_searches; }
    uint64_t indexed() const { return m_indexed; }

private:
    bool catch_up(std::string& why);
    bool catch_up_groups(std::string& why);
    static json::jvalue doc_of(const account& a);

    const account_store& m_store;
    std::unique_ptr<search::index> m_ix;
    std::set<std::string> m_dirty;
    bool m_all{true};
    // Groups: a group's name -> (accounts in it, of them the ones a non-admin may find), as last indexed.
    std::unique_ptr<search::index> m_gix;
    std::map<std::string, std::pair<uint32_t, uint32_t>, std::less<>> m_groups;
    bool m_groups_stale{true};
    std::unordered_map<std::string, std::pair<int64_t, uint32_t>> m_budget;
    uint64_t m_searches{0}, m_indexed{0};
};

}   // namespace socketley::idp
