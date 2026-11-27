#include "mesh_join.h"

#include <cstring>

#include <openssl/evp.h>

#include "mesh_registry.h"
#include "../../shared/crypto/key_file.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/ascii.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/text_list.h"

namespace socketley::mesh
{

namespace
{

EVP_PKEY* make_x25519()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
}

}   // namespace

bool load_pair(const std::string& path, std::string_view what, noise::keypair& out, std::string& why)
{
    EVP_PKEY* k = key_file::load_or_make(path, what, make_x25519, why);
    size_t n = out.priv.size(), m = out.pub.size();
    const bool ok = k && EVP_PKEY_get_raw_private_key(k, out.priv.data(), &n) == 1 && n == out.priv.size() &&
                    EVP_PKEY_get_raw_public_key(k, out.pub.data(), &m) == 1 && m == out.pub.size();
    EVP_PKEY_free(k);
    if (!ok && why.empty())
        why = std::string(what) + " in " + path + " is not an X25519 key";
    return ok;
}

bool load_pin(const std::string& dir, std::string_view join, std::string_view to, pin& out, std::string& why)
{
    out = pin{};
    std::string text;
    if (read_file(dir + "/control", text, {.missing_ok = true}, nullptr) && !text.empty())
    {
        std::string_view rest = text;
        while (!rest.empty())
        {
            const size_t nl = rest.find('\n');
            const std::string_view line = rest.substr(0, nl);
            rest.remove_prefix(nl == std::string_view::npos ? rest.size() : nl + 1);
            if (line.starts_with("to "))
                out.to = std::string(line.substr(3));
            else if (line.starts_with("key ") && !key_of_text(line.substr(4), out.control))
            {
                why = dir + "/control holds no key that is one";
                return false;
            }
            else if (line.starts_with("spent "))
                out.spent = std::string(line.substr(6));
            else if (line.starts_with("name "))
                out.name = std::string(line.substr(5));
            else if (line.starts_with("tags "))
                out.tags = std::string(line.substr(5));
        }
    }
    const std::string_view cred_id = join.substr(0, join.find('.'));
    // A control file from before it named the spent credential was written by the join with the --join there is now.
    if (!out.to.empty() && out.spent.empty())
        out.spent = std::string(cred_id);
    // A machine that joined takes a --join again only if it is another credential than the one it spent.
    if (out.to.empty() || (!join.empty() && cred_id != out.spent))
    {
        const size_t last = join.rfind('.');
        std::string raw;
        if (last == std::string_view::npos || !base64url::decode(join.substr(last + 1), raw) || raw.size() != 32)
        {
            why = "--join is not a credential a mesh coordination gave: <id>.<secret>.<key>";
            return false;
        }
        noise::key named{};
        std::memcpy(named.data(), raw.data(), raw.size());
        if (!out.to.empty() && named != out.control)
        {
            why = "--join names another coordination than the one this machine joined; it joins one network";
            return false;
        }
        if (out.to.empty())
            out.to = std::string(to);
        out.control = named;
        out.credential = std::string(join);
    }
    return true;
}

bool save_pin(const std::string& dir, const pin& p, std::string& why)
{
    return replace_file(dir + "/control",
                        "to " + p.to + "\nkey " + key_text(p.control) + "\n" + (p.spent.empty() ? "" : "spent " + p.spent + "\n") +
                            "name " + p.name + "\ntags " + p.tags + "\n",
                        durability::data_and_dir, &why, 0600);
}

void http_answer(http::server_conn& c, int status, std::string_view type, std::string_view body, std::string_view headers)
{
    const char* reason = status == 200   ? " OK"
                         : status == 401 ? " Unauthorized"
                         : status == 403 ? " Forbidden"
                         : status == 404 ? " Not Found"
                         : status == 409 ? " Conflict"
                         : status == 426 ? " Upgrade Required"
                         : status == 429 ? " Too Many Requests"
                         : status == 503 ? " Service Unavailable"
                         : status == 500 ? " Internal Server Error"
                                         : " Bad Request";
    c.out += "HTTP/1.1 " + std::to_string(status) + reason + "\r\nContent-Type: " + std::string(type) +
             "\r\nCache-Control: no-store\r\n" + std::string(headers) + "Content-Length: " + std::to_string(body.size()) +
             "\r\nConnection: close\r\n\r\n" + std::string(body);
    c.keep_alive = false;
    c.in.clear();
}

std::string_view header_of(std::string_view head, std::string_view name)
{
    size_t at = head.find("\r\n");
    while (at != std::string_view::npos && at + 2 < head.size())
    {
        const size_t start = at + 2;
        const size_t end = head.find("\r\n", start);
        const std::string_view line = head.substr(start, end == std::string_view::npos ? end : end - start);
        const size_t colon = line.find(':');
        if (colon == name.size() && ascii::iequals(line.substr(0, colon), name))
            return trim_blanks(line.substr(colon + 1));
        at = end;
    }
    return {};
}

}   // namespace socketley::mesh
