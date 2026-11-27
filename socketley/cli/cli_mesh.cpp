// `socketley mesh join`: this machine made a node of a mesh, its person signed in at the coordination's idp or a
// pre-auth key given, and the node runtime created with the credential the coordination answers.
#include "cli.h"

#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#include "cli_join.h"
#include "../shared/http/https_client.h"
#include "../shared/json/json_doc.h"
#include "../shared/persist/paths.h"
#include "../shared/persist/read_file.h"
#include "../shared/util/ascii.h"

namespace
{

namespace join = socketley::cli_join;

constexpr const char* plain_refusal =
    "a coordination is reached over http:// only on this machine, as the sign-in and the coordination's key go in "
    "clear; use https://";

// The credential a person's sign-in at the coordination's idp gets: its /.mesh/info names the idp, which must be
// beside it unless `idp` names one; 0, or the exit code with what went wrong said.
int sign_in_for_join(const std::string& to, const socketley::http_target& t, std::string idp, std::string& credential)
{
    std::string err, token;
    if (const int rc = join::idp_of(to, t, "/.mesh/info", "the coordination",
                                    "the coordination takes no sign-in; join with --key, a key `socketley <mesh> key "
                                    "create` printed on it",
                                    idp, err);
        rc != 0)
    {
        std::cout << err << "\n";
        return rc;
    }
    if (const int rc = join::sign_in(idp, token); rc != 0)
        return rc;
    https_client::client h;
    https_client::reply r;
    if (!h.init(err) || !h.request("POST", to + "/.mesh/join", "text/plain", {}, r, err, 15, 64 * 1024,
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
    if (name.empty())
        name = "mesh";
    if (join::name_taken(name))
        return 1;
    socketley::http_target t;
    std::string url, err;
    if (!join::parse(to, t, url, plain_refusal, err))
    {
        std::cout << err << "\n";
        return 1;
    }
    std::string credential = key;
    if (credential.empty())
        if (const int rc = sign_in_for_join(url, t, idp, credential); rc != 0)
            return rc;
    std::vector<std::string> words = {"socketley", "create", "mesh", name, "--mode", "node", "--to", url,
                                      "--join", credential};
    if (!hostname.empty())
        words.insert(words.end(), {"--hostname", hostname});
    if (!hub.empty())
        words.insert(words.end(), {"--hub", hub});
    if (!tags.empty())
        words.insert(words.end(), {"--tags", tags});
    words.push_back("-s");
    return join::run(std::move(words));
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
    socketley::http_target t;
    std::string url, err;
    if (!join::parse(to->s, t, url, plain_refusal, err))
    {
        std::cout << err << "\n";
        return 1;
    }
    std::string credential;
    if (const int rc = sign_in_for_join(url, t, idp, credential); rc != 0)
        return rc;
    return join::run({"socketley", "edit", name, "--join", credential, "--restart"});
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
    return join::run(std::move(words));
}

int cli_mesh(int argc, char** argv)
{
    if (argc >= 3 && std::string_view(argv[2]) == "join")
        return join_main(argc, argv);
    if (argc >= 3 && std::string_view(argv[2]) == "login")
        return login_main(argc, argv);
    if (argc >= 3 && (std::string_view(argv[2]) == "status" || std::string_view(argv[2]) == "netcheck" ||
                      std::string_view(argv[2]) == "whois" ||
                      std::string_view(argv[2]) == "ping"))
        return node_verb(argc, argv);
    std::cout << "usage: socketley mesh join <coordination address> [...], socketley mesh login [<node>], socketley mesh "
                 "status|netcheck|whois <address>|ping "
                 "<peer> [--node <runtime>], or socketley <mesh> <verb> for a mesh runtime: nodes, show, approve, "
                 "expire, forget, rename, tag, address, key, member, policy, audit, peers, status, whois\n";
    return 1;
}
