#include "stream_scram.h"

#include "../../shared/crypto/sasl.h"

namespace socketley::stream
{

namespace
{
std::string escape(std::string_view s)
{
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    for (const char ch : s)
    {
        const auto u = static_cast<unsigned char>(ch);
        if (u <= ' ' || u == '%' || u == '#' || u >= 0x7f)
        {
            out += '%';
            out += hex[u >> 4];
            out += hex[u & 15];
        }
        else
            out += ch;
    }
    return out;
}

int hexval(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10 : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

bool unescape(std::string_view s, std::string& out)
{
    out.clear();
    for (size_t i = 0; i < s.size(); ++i)
    {
        if (s[i] != '%')
        {
            out += s[i];
            continue;
        }
        if (i + 2 >= s.size() || hexval(s[i + 1]) < 0 || hexval(s[i + 2]) < 0)
            return false;
        out += static_cast<char>(hexval(s[i + 1]) * 16 + hexval(s[i + 2]));
        i += 2;
    }
    return !out.empty();
}
}   // namespace

bool scram_store::load(std::string_view text, std::string& why)
{
    std::map<std::string, entry> fresh;
    size_t n = 0;
    while (!text.empty())
    {
        ++n;
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        if (const size_t h = line.find('#'); h != std::string_view::npos)
            line = line.substr(0, h);
        std::string_view words[3];
        size_t count = 0;
        bool too_many = false;
        for (size_t i = 0; i < line.size();)
        {
            while (i < line.size() && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r'))
                ++i;
            size_t e = i;
            while (e < line.size() && line[e] != ' ' && line[e] != '\t' && line[e] != '\r')
                ++e;
            if (e > i)
            {
                if (count == 3)
                    too_many = true;
                else
                    words[count++] = line.substr(i, e - i);
            }
            i = e;
        }
        if (count == 0)
            continue;
        std::string user;
        entry got;
        bool ok = !too_many && count >= 2 && unescape(words[0], user) && !fresh.contains(user);
        for (size_t i = 1; ok && i < count; ++i)
        {
            const bool is512 = words[i].starts_with("scram-sha-512=");
            if (!is512 && !words[i].starts_with("scram-sha-256="))
            {
                ok = false;
                break;
            }
            std::string& field = is512 ? got.sha512 : got.sha256;
            socketley::sasl::scram_credential c;
            if (!field.empty() || !socketley::sasl::scram_parse(words[i].substr(14), c))
                ok = false;
            else
                field = std::string(words[i].substr(14));
        }
        if (!ok)
        {
            why = "line " + std::to_string(n) + ": a line is <user> scram-sha-256=... and/or scram-sha-512=..., each "
                  "salt=,stored_key=,server_key=,iterations=, a user once";
            return false;
        }
        fresh.emplace(std::move(user), std::move(got));
    }
    m_users = std::move(fresh);
    return true;
}

std::string scram_store::save() const
{
    std::string out = "# socketley stream SCRAM credentials: written by the broker from AlterUserScramCredentials\n";
    for (const auto& [user, e] : m_users)
    {
        out += escape(user);
        if (!e.sha256.empty())
            out += " scram-sha-256=" + e.sha256;
        if (!e.sha512.empty())
            out += " scram-sha-512=" + e.sha512;
        out += '\n';
    }
    return out;
}

const std::string* scram_store::of(std::string_view user, bool sha512) const
{
    auto it = m_users.find(std::string(user));
    if (it == m_users.end())
        return nullptr;
    const std::string& f = sha512 ? it->second.sha512 : it->second.sha256;
    return f.empty() ? nullptr : &f;
}

void scram_store::set(const std::string& user, bool sha512, std::string field)
{
    (sha512 ? m_users[user].sha512 : m_users[user].sha256) = std::move(field);
}

bool scram_store::erase(const std::string& user, bool sha512)
{
    auto it = m_users.find(user);
    if (it == m_users.end())
        return false;
    std::string& f = sha512 ? it->second.sha512 : it->second.sha256;
    if (f.empty())
        return false;
    f.clear();
    if (it->second.sha256.empty() && it->second.sha512.empty())
        m_users.erase(it);
    return true;
}

}   // namespace socketley::stream
