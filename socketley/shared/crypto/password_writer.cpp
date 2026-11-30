#include "password_writer.h"

#include <sstream>

#include "password_hash.h"
#include "sasl.h"
#include "../persist/read_file.h"
#include "../persist/replaced_file.h"
#include "../util/hex.h"
#include "../util/random_id.h"
#include "mac.h"

namespace socketley
{

std::string user_name_refusal(std::string_view user)
{
    if (user.empty() || user.find_first_of(": \t\r\n#") != std::string_view::npos)
        return "a user name may not be empty or hold ':', '#' or whitespace";
    return {};
}

std::string user_line(std::string_view user, std::string_view password, std::string& why, bool mysql_native)
{
    const std::string hash = socketley::crypto::password_hash(std::string(password));
    std::string salt256(16, '\0'), salt512(16, '\0');
    if (hash.empty() || !socketley::random_bytes(salt256.data(), salt256.size()) ||
        !socketley::random_bytes(salt512.data(), salt512.size()))
    {
        why = "no random salt could be drawn";
        return {};
    }
    const std::string pw(password);
    return std::string(user) + ":" + hash + " scram-sha-256=" +
           sasl::scram_text(sasl::scram_make(sasl::scram_hash::sha256, pw, salt256)) + " scram-sha-512=" +
           sasl::scram_text(sasl::scram_make(sasl::scram_hash::sha512, pw, salt512)) +
           (mysql_native ? " mysql-native=" + hex_encode(crypto::digest(EVP_sha1(), crypto::digest(EVP_sha1(), pw)), true)
                         : std::string());
}

bool set_user_line(const std::string& path, std::string_view user, std::string_view line, bool make_admin,
                   std::string& why)
{
    std::string text;
    if (!socketley::read_file(path, text, {.missing_ok = true, .max_bytes = 64u << 20}, &why))
        return false;
    const bool remove = line.empty();
    std::string out;
    bool found = false;
    std::istringstream in(text);
    for (std::string l; std::getline(in, l);)
    {
        const size_t colon = l.find(':');
        if (colon != std::string::npos && std::string_view(l).substr(0, colon) == user && !l.starts_with('#'))
        {
            found = true;
            const bool was_admin = (" " + l + " ").find(" admin ") != std::string::npos;
            if (!remove)
                out += std::string(line) + (make_admin || was_admin ? " admin" : "") + "\n";
            continue;
        }
        out += l + "\n";
    }
    if (remove && !found)
    {
        why = "no user " + std::string(user) + " in " + path;
        return false;
    }
    if (!found)
        out += std::string(line) + (make_admin ? " admin" : "") + "\n";
    return socketley::replace_file(path, out, socketley::durability::data_and_dir, &why, 0600);
}

}   // namespace socketley
