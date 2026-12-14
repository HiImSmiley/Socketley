#pragma once
// SSH user authentication (RFC 4252, RFC 4256) as a server takes it, over a transport and a backing that knows the
// users: publickey with a user's own keys or a user certificate of a trusted authority (its principal the user, its
// time, its source-address, not revoked by the KRL); password; keyboard-interactive, which asks a second factor
// (a TOTP code) of a user the backing says has one. At most six failures, then the connection ends.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <sys/socket.h>

#include "ssh_transport.h"

namespace socketley::ssh
{

class auth_backing
{
public:
    virtual ~auth_backing() = default;
    // Whether `key_blob` is one of the user's own keys.
    virtual bool user_key(std::string_view user, std::string_view key_blob) = 0;
    // The authorities whose user certificates are taken (their key blobs), and the KRL that revokes some (empty for
    // none).
    virtual std::vector<std::string> user_cas() { return {}; }
    virtual std::string krl() { return {}; }
    // Whether passwords are taken at all, and a user's checked, answered once.
    virtual bool passwords() { return true; }
    virtual void check_password(std::string_view user, std::string_view password, std::function<void(bool)> cb) = 0;
    // Whether keyboard-interactive asks this user a code beside the password, and both checked together.
    virtual bool wants_code(std::string_view user) { (void)user; return false; }
    virtual void check_password_code(std::string_view user, std::string_view password, std::string_view code,
                                     std::function<void(bool)> cb)
    {
        (void)user, (void)password, (void)code;
        cb(false);
    }
    // A password or a keyboard-interactive answer refused, from `peer`, for a count of failures across connections.
    virtual void password_refused(const sockaddr_storage& peer) { (void)peer; }
};

class userauth
{
public:
    // `peer` the client's address (a certificate's source-address is checked against it).
    userauth(transport& t, auth_backing& b, const sockaddr_storage& peer);
    ~userauth();
    userauth(const userauth&) = delete;
    userauth& operator=(const userauth&) = delete;

    // A message of 50 to 79; false when the connection is to end. A check that is not answered at once leaves it
    // busy() until it is, and `ready` is told then.
    bool take(std::string_view payload, int64_t now_sec);
    void set_ready(std::function<void()> fn) { m_ready = std::move(fn); }
    bool busy() const { return m_busy; }
    bool done() const { return !m_user.empty() && m_done; }
    const std::string& user() const { return m_user; }
    // How the user signed in: "publickey", "certificate", "password", "keyboard-interactive".
    const std::string& method() const { return m_method; }

private:
    bool publickey(std::string_view user, std::string_view rest, int64_t now_sec, bool hostbound);
    bool key_allowed(std::string_view user, std::string_view algo, std::string_view blob, int64_t now_sec,
                     std::string& sign_blob, bool& certified);
    void failure(bool partial = false);
    void success(std::string_view user, std::string_view method);
    bool failed_once();
    // A check answered: success or a counted failure, and `ready` told when it came on a later turn.
    void answered(bool ok, std::string user, std::string method);
    std::string methods() const;

    transport& m_t;
    auth_backing& m_b;
    sockaddr_storage m_peer;
    std::shared_ptr<bool> m_alive;
    std::function<void()> m_ready;
    bool m_busy{false};
    bool m_in_take{false};
    bool m_done{false};
    std::string m_user;
    std::string m_method;
    unsigned m_failures{0};
    // keyboard-interactive under way: the user it is for, and whether a code was asked beside the password.
    std::string m_kbd_user;
    bool m_kbd_code{false};
};

}   // namespace socketley::ssh
