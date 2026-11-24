#pragma once
// The accounts' change stream a search runtime follows (`--search <runtime>` here, `source=idp://<idp>/users` in its
// --schema): the same `cdc` call a db answers, so the search runtime follows an idp as it follows a db collection.
//
// A change is numbered as it is made; the numbers of a run start above any an earlier run gave (the wall clock's
// microsecond at the start), so a follower that stood at a number of before is sent a copy of every account, as a
// db sends one where its history no longer reaches.  The history is the ids changed, at most `history_cap` of them:
// a follower further behind gets a copy too.  A change is sent as the account is when asked, so ten writes of one
// account between two asks are one document.
//
// What a follower is sent is what the provider shows a signed-in account: id, username, display name and picture,
// with `hidden`, `disabled` and `online` (whether it holds a session signed in this run, not signed out nor expired,
// a live field a follower declares with live=online: a change of it is a `live` event, and a call with "live":true
// begins with every account's, all offline and then each online one); an account that hid itself or is disabled carries `_acl: ["g:admins"]`, which only
// an admin's token holds at the search runtime.  The e-mail is not sent: a search runtime keeps no rights per field,
// and the provider shows it to admins alone.
#include <cstdint>
#include <deque>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "idp_accounts.h"

namespace socketley::idp
{

class account_feed
{
public:
    static constexpr size_t history_cap = 100000;

    // `online` says whether an account holds a session now (its `online` live field).
    account_feed(const account_store& store, uint64_t first, std::function<bool(std::string_view)> online)
        : m_store(store), m_online(std::move(online)), m_seq(first), m_from(first + 1)
    {
    }

    // An account written or removed.
    void changed(std::string_view id);
    // An account that came online or went offline: a live event, its text not sent again.
    void presence(std::string_view id, bool online);
    // The store read whole again: no history reaches before it.
    void reload();

    // The answer to `{"cdc":{...}}` (the body after the marker), as a db gives it: `{"status":..,"body":..}`.
    std::string answer(std::string_view call);

    uint64_t seq() const { return m_seq; }
    uint64_t calls() const { return m_calls; }

private:
    std::string doc_of(const account& a) const;

    const account_store& m_store;
    std::function<bool(std::string_view)> m_online;
    uint64_t m_seq;
    // The first change the history holds.
    uint64_t m_from;
    struct change
    {
        uint64_t seq;
        std::string id;
        int8_t live{-1};   // -1 the account written or removed; 0 or 1 offline or online
    };
    std::deque<change> m_history;
    // The ids of a copy in order, made when it begins and read page by page by `after`.
    std::vector<std::string> m_order;
    uint64_t m_order_at{0};
    uint64_t m_calls{0};
};

}   // namespace socketley::idp
