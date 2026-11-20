#pragma once
// The SCRAM credentials AlterUserScramCredentials gives, which shard 0 keeps in <state>/stream/<name>/meta/scram beside
// the --users file: `<user> scram-sha-256=<salt,stored_key,server_key,iterations> [scram-sha-512=...]` a line, the
// fields in the form kafka-configs.sh prints them and the --users file holds them, the name percent-escaped.
#include <map>
#include <string>
#include <string_view>

namespace socketley::stream
{

class scram_store
{
public:
    // False with `why` naming the line that does not read; the credentials kept as they were.
    bool load(std::string_view text, std::string& why);
    std::string save() const;

    // The field of `user` for SHA-256 or SHA-512, null when there is none.
    const std::string* of(std::string_view user, bool sha512) const;
    void set(const std::string& user, bool sha512, std::string field);
    // False when there was nothing to remove.
    bool erase(const std::string& user, bool sha512);
    bool empty() const { return m_users.empty(); }
    struct entry
    {
        std::string sha256, sha512;
    };
    const std::map<std::string, entry>& all() const { return m_users; }

private:
    std::map<std::string, entry> m_users;
};

}   // namespace socketley::stream
