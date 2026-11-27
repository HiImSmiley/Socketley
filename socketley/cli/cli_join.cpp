#include "cli_join.h"
#include "cli.h"

#include <filesystem>
#include <iostream>

#include "../shared/http/https_client.h"
#include "../shared/json/json_doc.h"
#include "../shared/net/peer_address.h"
#include "../shared/net/public_suffix.h"
#include "../shared/persist/paths.h"
#include "../shared/util/ascii.h"

namespace socketley::cli_join
{

bool parse(std::string address, http_target& out, std::string& url, std::string_view plain_refusal, std::string& err)
{
    if (!address.starts_with("https://") && !address.starts_with("http://"))
        address = "https://" + address;
    while (address.size() > 8 && address.back() == '/')
        address.pop_back();
    std::string why;
    if (!parse_http_url(address, out, why))
    {
        err = why;
        return false;
    }
    if (!out.tls && !socketley::authority_is_this_machine(out.authority()))
    {
        err = std::string(plain_refusal);
        return false;
    }
    url = address;
    return true;
}

bool name_taken(const std::string& name)
{
    const socketley_paths paths = socketley_paths::resolve();
    std::error_code ec;
    if (!std::filesystem::exists(paths.state_dir / (name + ".json"), ec) &&
        !(paths.system_mode &&
          std::filesystem::exists(std::filesystem::path("/var/lib/socketley/runtimes") / (name + ".json"), ec)))
        return false;
    std::cout << "a runtime named " << name << " is here already; socketley remove " << name
              << " first, or join with --name\n";
    return true;
}

bool beside(std::string_view host, std::string_view issuer)
{
    std::string_view h = issuer.substr(issuer.find("://") == std::string_view::npos ? 0 : issuer.find("://") + 3);
    h = h.substr(0, h.find('/'));
    if (h.starts_with('['))
        h = h.substr(1, h.find(']') == std::string_view::npos ? h.size() - 1 : h.find(']') - 1);
    else if (const size_t colon = h.rfind(':'); colon != std::string_view::npos)
        h = h.substr(0, colon);
    if (h == host)
        return true;
    // One registrable domain and not one parent label, which made evil.duckdns.org beside home.duckdns.org.
    return socketley::public_suffix::list_in_force().same_owner(h, host);
}

int idp_of(const std::string& url, const http_target& t, std::string_view info_path, std::string_view what,
           std::string_view none_said, std::string& idp, std::string& err)
{
    if (!idp.empty())
        return 0;
    https_client::client h;
    if (!h.init(err))
        return 2;
    https_client::reply r;
    if (!h.request("GET", url + std::string(info_path), {}, {}, r, err, 15, 64 * 1024))
    {
        err = url + ": " + err;
        return 2;
    }
    std::string named = r.body;
    while (!named.empty() && (named.back() == '\n' || named.back() == '\r'))
        named.pop_back();
    if (named.starts_with('{'))
    {
        socketley::json::jvalue doc;
        const socketley::json::jvalue* issuer = nullptr;
        if (r.status != 200 || !socketley::json::json_reader(named).document(doc) ||
            !(issuer = socketley::json::member(doc, "issuer")))
        {
            err = url + " is not what it was taken for: " + std::to_string(r.status);
            return 2;
        }
        named = issuer->s;
    }
    if (r.status != 200 || named.empty())
    {
        err = std::string(none_said) + (named.empty() ? std::string() : ": " + socketley::ascii::printable(named));
        return 1;
    }
    if (!beside(t.host, named))
    {
        const std::string shown = socketley::ascii::printable(named);
        err = std::string(what) + " names " + shown + " as its idp, which is not beside " + t.host + "; give --idp " +
              shown + " to sign in there anyway";
        return 1;
    }
    idp = named;
    return 0;
}

int sign_in(const std::string& idp, std::string& token)
{
    std::string err;
    // A sign-in kept here is used; else one for this join alone, kept nowhere, since an admin's would outlive it.
    if (cli_access_token(idp, token, err))
        return 0;
    return cli_sign_in_once(idp, token);
}

int run(std::vector<std::string> words)
{
    std::vector<char*> argv;
    for (auto& w : words)
        argv.push_back(w.data());
    argv.push_back(nullptr);
    return cli_dispatch(static_cast<int>(words.size()), argv.data());
}

}   // namespace socketley::cli_join
