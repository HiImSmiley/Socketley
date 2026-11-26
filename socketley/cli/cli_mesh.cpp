// `socketley mesh join`: this machine made a node of a mesh, its person signed in at the coordination's idp or a
// pre-auth key given, and the node runtime created with the credential the coordination answers.
#include "cli.h"

#include <cctype>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#include <unistd.h>

#include "../shared/http/https_client.h"
#include "../shared/json/json_doc.h"
#include "../shared/net/peer_address.h"
#include "../shared/net/public_suffix.h"
#include "../shared/persist/paths.h"
#include "../shared/persist/read_file.h"
#include "../shared/util/ascii.h"

namespace
{

constexpr const char* plain_refusal =
    "a coordination is reached over http:// only on this machine, as the sign-in and the coordination's key go in "
    "clear; use https://";

// The coordination's address without its scheme and path, host[:port].
std::string authority_of(const std::string& url)
{
    std::string rest = url.substr(url.find("://") + 3);
    return rest.substr(0, rest.find('/'));
}

std::string host_of(const std::string& authority)
{
    if (authority.starts_with('['))
        return authority.substr(1, authority.find(']') - 1);
    return authority.substr(0, authority.rfind(':') == std::string::npos ? authority.size() : authority.rfind(':'));
}

// Whether the idp a coordination names is beside it, auth.example.com for mesh.example.com, or the same host.
bool beside(const std::string& coordination_host, std::string_view issuer)
{
    std::string_view h = issuer.substr(issuer.find("://") == std::string_view::npos ? 0 : issuer.find("://") + 3);
    h = h.substr(0, h.find('/'));
    if (const size_t colon = h.rfind(':'); colon != std::string_view::npos && h.find(']') == std::string_view::npos)
        h = h.substr(0, colon);
    return h == coordination_host || socketley::public_suffix::list_in_force().same_owner(h, coordination_host);
}

// The credential a person's sign-in at the coordination's idp gets: its /.mesh/info names the idp, which must be
// beside it unless `idp` names one; 0, or the exit code with what went wrong said.
int sign_in_for_join(const std::string& to, const std::string& authority, std::string idp, std::string& credential)
{
    {
        https_client::client h;
        std::string err;
        if (!h.init(err))
        {
            std::cout << err << "\n";
            return 2;
        }
        https_client::reply r;
        if (!h.request("GET", to + "/.mesh/info", {}, {}, r, err, 15, 64 * 1024))
        {
            std::cout << to << ": " << err << "\n";
            return 2;
        }
        socketley::json::jvalue doc;
        const socketley::json::jvalue* issuer = nullptr;
        if (r.status != 200 || !socketley::json::json_reader(r.body).document(doc) ||
            !(issuer = socketley::json::member(doc, "issuer")))
        {
            std::cout << to << " is not a mesh coordination: " << r.status << "\n";
            return 2;
        }
        if (idp.empty())
        {
            idp = issuer->s;
            if (idp.empty())
            {
                std::cout << "the coordination takes no sign-in; join with --key, a key `socketley <mesh> key create` "
                             "printed on it\n";
                return 1;
            }
            // A sign-in kept here goes only to an idp beside the coordination, since a coordination could name any.
            if (!beside(host_of(authority), idp))
            {
                const std::string named = socketley::ascii::printable(idp);
                std::cout << "the coordination names " << named << " as its idp, which is not beside "
                          << host_of(authority) << "; give --idp " << named << " to sign in there anyway\n";
                return 1;
            }
        }
        std::string token;
        // A sign-in kept here is used; else one for this join alone, kept nowhere.
        if (!cli_access_token(idp, token, err))
            if (const int rc = cli_sign_in_once(idp, token); rc != 0)
                return rc;
        r = https_client::reply{};
        if (!h.request("POST", to + "/.mesh/join", "text/plain", {}, r, err, 15, 64 * 1024,
                       {{"Authorization", "Bearer " + token}}))
        {
            std::cout << to << ": " << err << "\n";
            return 2;
        }
        while (!r.body.empty() && (r.body.back() == '\n' || r.body.back() == '\r'))
            r.body.pop_back();
        if (r.status != 200)
        {
            std::cout << "the coordination refused: " << socketley::ascii::printable(r.body) << "\n";
            return 1;
        }
        credential = r.body;
    }

    return 0;
}

int join_main(int argc, char** argv)
{
    std::string to, name, hostname, hub, key, idp, tags;
    const auto usage = [] {
        std::cout << "usage: socketley mesh join <coordination address> [--name <runtime>] [--hostname <name>] "
                     "[--hub <host:port>] [--tags <tags>] [--key <pre-auth key>] [--idp <idp address>]\n";
        return 1;
    };
    for (int i = 3; i < argc; ++i)
    {
        const std::string_view a = argv[i];
        const bool more = i + 1 < argc;
        if (a == "--name" && more)
            name = argv[++i];
        else if (a == "--hostname" && more)
            hostname = argv[++i];
        else if (a == "--hub" && more)
            hub = argv[++i];
        else if (a == "--tags" && more)
            tags = argv[++i];
        else if (a == "--key" && more)
            key = argv[++i];
        else if (a == "--idp" && more)
            idp = argv[++i];
        else if (to.empty() && !a.starts_with("--"))
            to = a;
        else
            return usage();
    }
    if (to.empty())
        return usage();
    // An address without a scheme is the https one.
    if (!to.starts_with("https://") && !to.starts_with("http://"))
        to = "https://" + to;
    while (to.size() > 8 && to.back() == '/')
        to.pop_back();
    if (name.empty())
        name = "mesh";
    const socketley_paths paths = socketley_paths::resolve();
    std::error_code ec;
    if (std::filesystem::exists(paths.state_dir / (name + ".json"), ec) ||
        (paths.system_mode &&
         std::filesystem::exists(std::filesystem::path("/var/lib/socketley/runtimes") / (name + ".json"), ec)))
    {
        std::cout << "a runtime named " << name << " is here already; socketley remove " << name
                  << " first, or join with --name\n";
        return 1;
    }
    const std::string authority = authority_of(to);
    if (to.starts_with("http://") && !socketley::authority_is_this_machine(authority))
    {
        std::cout << plain_refusal << "\n";
        return 1;
    }

    std::string credential = key;
    if (credential.empty())
        if (const int rc = sign_in_for_join(to, authority, idp, credential); rc != 0)
            return rc;
    std::vector<std::string> words = {"socketley", "create", "mesh", name, "--mode", "node", "--to", to,
                                      "--join", credential};
    if (!hostname.empty())
        words.insert(words.end(), {"--hostname", hostname});
    if (!hub.empty())
        words.insert(words.end(), {"--hub", hub});
    if (!tags.empty())
        words.insert(words.end(), {"--tags", tags});
    words.push_back("-s");
    std::vector<char*> create_argv;
    for (auto& w : words)
        create_argv.push_back(w.data());
    create_argv.push_back(nullptr);
    return cli_dispatch(static_cast<int>(words.size()), create_argv.data());
}

// `mesh login [<node>]`: a node whose key expired signed in again, keeping its address and name: the person signs in at
// the coordination's idp, the credential it answers goes to the node's --join and the node starts again.
int login_main(int argc, char** argv)
{
    std::string name = "mesh", idp;
    for (int i = 3; i < argc; ++i)
    {
        const std::string_view a = argv[i];
        if (a == "--idp" && i + 1 < argc)
            idp = argv[++i];
        else if (!a.starts_with("--"))
            name = argv[i];
        else
        {
            std::cout << "usage: socketley mesh login [<node runtime>] [--idp <idp address>]\n";
            return 1;
        }
    }
    const socketley_paths paths = socketley_paths::resolve();
    std::string text;
    std::error_code ec;
    std::filesystem::path file = paths.state_dir / (name + ".json");
    if (!std::filesystem::exists(file, ec) && paths.system_mode)
        file = std::filesystem::path("/var/lib/socketley/runtimes") / (name + ".json");
    socketley::json::jvalue doc;
    const socketley::json::jvalue* to = nullptr;
    if (!socketley::read_file(file.string(), text, {.missing_ok = true}, nullptr) || text.empty() ||
        !socketley::json::json_reader(text).document(doc) || !(to = socketley::json::member(doc, "to")) || to->s.empty())
    {
        std::cout << "no mesh node named " << name << " is here; socketley mesh login <node runtime>\n";
        return 1;
    }
    const std::string authority = authority_of(to->s);
    if (to->s.starts_with("http://") && !socketley::authority_is_this_machine(authority))
    {
        std::cout << plain_refusal << "\n";
        return 1;
    }
    std::string credential;
    if (const int rc = sign_in_for_join(to->s, authority, idp, credential); rc != 0)
        return rc;
    std::vector<std::string> words = {"socketley", "edit", name, "--join", credential, "--restart"};
    std::vector<char*> v;
    for (auto& w : words)
        v.push_back(w.data());
    v.push_back(nullptr);
    return cli_dispatch(static_cast<int>(words.size()), v.data());
}
}   // namespace

// `mesh status|whois|ping [...] [--node <runtime>]`: asked of this machine's node, `mesh` unless --node names another.
int node_verb(int argc, char** argv)
{
    std::string node = "mesh";
    std::vector<std::string> words = {"socketley", "", argv[2]};
    for (int i = 3; i < argc; ++i)
    {
        if (std::string_view(argv[i]) == "--node" && i + 1 < argc)
            node = argv[++i];
        else
            words.emplace_back(argv[i]);
    }
    words[1] = node;
    std::vector<char*> v;
    for (auto& w : words)
        v.push_back(w.data());
    v.push_back(nullptr);
    return cli_dispatch(static_cast<int>(words.size()), v.data());
}

int cli_mesh(int argc, char** argv)
{
    if (argc >= 3 && std::string_view(argv[2]) == "join")
        return join_main(argc, argv);
    if (argc >= 3 && std::string_view(argv[2]) == "login")
        return login_main(argc, argv);
    if (argc >= 3 && (std::string_view(argv[2]) == "status" || std::string_view(argv[2]) == "whois" ||
                      std::string_view(argv[2]) == "ping"))
        return node_verb(argc, argv);
    std::cout << "usage: socketley mesh join <coordination address> [...], socketley mesh login [<node>], socketley mesh "
                 "status|whois <address>|ping "
                 "<peer> [--node <runtime>], or socketley <mesh> <verb> for a mesh runtime: nodes, approve, expire, "
                 "forget, rename, key, member, peers, policy, status, whois\n";
    return 1;
}
