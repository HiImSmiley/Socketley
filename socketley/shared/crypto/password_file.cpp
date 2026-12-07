#include "password_file.h"

#include "../util/base64.h"

#include "../util/hex.h"
#include "../util/text_list.h"

namespace socketley
{

namespace
{

std::string_view trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
        s.remove_suffix(1);
    return s;
}

}   // namespace

bool user_table::parse(std::string_view text, std::string& why)
{
    m_hashes.clear();
    m_scram256.clear();
    m_scram512.clear();
    m_native.clear();
    m_admins.clear();
    size_t n = 0;
    while (!text.empty())
    {
        ++n;
        const std::string_view line = trim(socketley::take_item(text, '\n'));
        if (line.empty() || line.front() == '#')
            continue;
        const size_t colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0 || colon + 1 == line.size())
        {
            why = "line " + std::to_string(n) + " is not <user>:<hash>";
            return false;
        }
        // The hash, and after it the fields of the same password for SCRAM, which a reader that wants none passes over.
        std::string_view rest = line.substr(colon + 1);
        const size_t gap = rest.find_first_of(" \t");
        const std::string_view hash = rest.substr(0, gap);
        const std::string name(line.substr(0, colon));
        if (!hash.starts_with("$scrypt$"))
        {
            why = "line " + std::to_string(n) + ": the password of " + name + " is not a hash `socketley mqtt-passwd` writes";
            return false;
        }
        rest = gap == std::string_view::npos ? std::string_view() : trim(rest.substr(gap));
        while (!rest.empty())
        {
            const size_t sp = rest.find_first_of(" \t");
            const std::string_view f = rest.substr(0, sp);
            if (f.starts_with("scram-sha-256="))
                m_scram256.insert_or_assign(name, std::string(f.substr(14)));
            else if (f.starts_with("scram-sha-512="))
                m_scram512.insert_or_assign(name, std::string(f.substr(14)));
            else if (f.starts_with("mysql-native="))
            {
                // Forty hex digits, with the * MySQL writes before them or without.
                std::string_view h = f.substr(13);
                if (h.starts_with('*'))
                    h.remove_prefix(1);
                std::string bin;
                if (h.size() != 40 || !hex_decode(h, bin))
                {
                    why = "line " + std::to_string(n) + ": mysql-native= of " + name + " is not forty hex digits";
                    return false;
                }
                m_native.insert_or_assign(name, std::move(bin));
            }
            else if (f.starts_with("ed25519="))
            {
                // Base64 of the 32-byte key, without the padding as MariaDB's authentication_string has it or with.
                std::string b64(f.substr(8)), key;
                if (b64.size() == 43)
                    b64 += '=';
                if (!base64::decode(b64, key) || key.size() != 32)
                {
                    why = "line " + std::to_string(n) + ": ed25519= of " + name + " is not a 32-byte key in base64";
                    return false;
                }
                m_ed25519.insert_or_assign(name, std::move(key));
            }
            else if (f == "admin")
                m_admins.insert(name);
            else
            {
                why = "line " + std::to_string(n) + ": " + std::string(f.substr(0, f.find('='))) + " is no field of a "
                      "user's line; scram-sha-256=, scram-sha-512=, mysql-native=, ed25519= and admin are";
                return false;
            }
            rest = sp == std::string_view::npos ? std::string_view() : trim(rest.substr(sp));
        }
        m_hashes.insert_or_assign(name, std::string(hash));
    }
    return true;
}

bool user_table::is_admin(std::string_view user) const
{
    return m_admins.contains(std::string(user));
}

const std::string* user_table::ed25519_of(std::string_view user) const
{
    const auto it = m_ed25519.find(user);
    return it == m_ed25519.end() ? nullptr : &it->second;
}

const std::string* user_table::scram_of(std::string_view user, bool sha512) const
{
    const auto& m = sha512 ? m_scram512 : m_scram256;
    const auto it = m.find(std::string(user));
    return it == m.end() ? nullptr : &it->second;
}

const std::string* user_table::mysql_native_of(std::string_view user) const
{
    const auto it = m_native.find(std::string(user));
    return it == m_native.end() ? nullptr : &it->second;
}

const std::string* user_table::hash_of(std::string_view user) const
{
    const auto it = m_hashes.find(std::string(user));
    return it == m_hashes.end() ? nullptr : &it->second;
}

}   // namespace socketley
