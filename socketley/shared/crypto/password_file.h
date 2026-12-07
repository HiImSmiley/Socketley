#pragma once
// The users of a runtime that keeps its own, a name and a scrypt hash a line as `socketley mqtt-passwd` writes them,
// followed by the SCRAM credentials of the same password and, for sql's MySQL clients, its mysql_native_password
// hash; read by the --users of mqtt, mail, stream and sql.
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include "../util/transparent_string.h"

namespace socketley
{

class user_table
{
public:
    bool parse(std::string_view text, std::string& why);
    // The hash kept for `user`, null when there is no such user.
    const std::string* hash_of(std::string_view user) const;
    // The scram-sha-256= or scram-sha-512= field of `user`, null when the line has none.
    const std::string* scram_of(std::string_view user, bool sha512) const;
    // The mysql-native= field of `user`, SHA1(SHA1(password)) as 20 bytes, null when the line has none.
    const std::string* mysql_native_of(std::string_view user) const;
    // The ed25519= field of `user`, MariaDB's client_ed25519 public key as 32 bytes, null when the line has none.
    const std::string* ed25519_of(std::string_view user) const;
    size_t size() const { return m_hashes.size(); }
    // Whether the line of `user` ends in `admin`: an account that may administer the runtime (a stream's).
    bool is_admin(std::string_view user) const;
    // `f(name, admin)` for every user, in no order.
    template <class F>
    void each(F&& f) const
    {
        for (const auto& [name, hash] : m_hashes)
            f(name, m_admins.contains(name));
    }

private:
    std::unordered_map<std::string, std::string, string_hash, string_equal> m_hashes;
    std::unordered_map<std::string, std::string, string_hash, string_equal> m_scram256, m_scram512, m_native, m_ed25519;
    std::unordered_set<std::string> m_admins;
};

}   // namespace socketley
