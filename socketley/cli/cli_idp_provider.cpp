// `socketley <idp> provider ...`: the providers an idp signs in through, set up, listed, turned on and off, and carried
// to another idp. What it keeps -- client ids, secrets, Apple's key -- the daemon writes to the idp's state folder
// (idp-provider); the providers a person is offered are --providers, edited live.
//
// Never necessarily interactive: every question has a flag, a value missing from the flags is read a line at a time
// from a pipe, and only a terminal is asked, on stderr, a secret without echo.

#include <algorithm>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

#include "cli.h"

#include "../daemon/ipc_client.h"
#include "../runtime/idp/idp_upstream.h"
#include "../shared/ipc/ipc_framing.h"
#include "../shared/util/base64.h"
#include "../shared/util/text_list.h"

namespace
{

namespace ip = socketley::idp;

constexpr std::string_view choices[] = {"google", "outlook", "apple", "github", "discord", "steam", "email"};

// One provider as `idp-provider info` tells it, without its secrets.
struct shown
{
    ip::upstream u;
    std::string state;
    bool has_secret{false}, has_key{false};
};

struct info
{
    std::string issuer;
    std::vector<std::string> enabled;
    std::vector<shown> list;
};

int ask_daemon(std::vector<std::string_view> words, std::string& reply)
{
    std::string cmd;
    for (const auto w : words)
    {
        if (!cmd.empty())
            cmd += ' ';
        ipc_frame::append_arg(cmd, w);
    }
    reply.clear();
    const int rc = ipc_send(cmd, reply);
    if (rc < 0)
        return ipc_report_failure(rc);
    return rc;
}

bool read_info(const std::string& idp, info& out)
{
    std::string reply;
    if (const int rc = ask_daemon({"idp-provider", idp, "info"}, reply); rc != 0)
    {
        if (rc > 0)
            cli_print_line(reply);
        return false;
    }
    std::istringstream in(reply);
    std::string line;
    while (std::getline(in, line))
    {
        if (line.starts_with("issuer "))
            out.issuer = line.substr(7);
        else if (line.starts_with("providers "))
            for (std::string_view rest = std::string_view(line).substr(10); !rest.empty();)
                if (const std::string_view one = socketley::take_item(rest, ','); !one.empty())
                    out.enabled.emplace_back(one);
        if (!line.starts_with("provider "))
            continue;
        std::vector<std::string> f;
        for (std::string_view rest = std::string_view(line).substr(9);;)
        {
            const size_t t = rest.find('\t');
            f.emplace_back(rest.substr(0, t));
            if (t == std::string_view::npos)
                break;
            rest.remove_prefix(t + 1);
        }
        f.resize(12);
        shown s;
        s.u.name = f[0];
        s.u.signup = f[1] != "no-signup";
        s.state = f[2];
        s.u.client_id = f[3];
        s.u.issuer = f[4];
        s.u.tenant = f[5];
        s.u.team_id = f[6];
        s.u.key_id = f[7];
        s.u.mail = f[8];
        s.u.from = f[9];
        s.has_secret = f[10].find("secret") != std::string::npos;
        s.has_key = f[10].find("key") != std::string::npos;
        out.list.push_back(std::move(s));
    }
    return true;
}

bool is_on(const info& in, std::string_view name)
{
    return std::find(in.enabled.begin(), in.enabled.end(), name) != in.enabled.end();
}

// Where the provider sends the person back, which its console must list; none for Steam's and e-mail's.
std::string redirect_of(const info& in, std::string_view name)
{
    const ip::upstream_spec* s = ip::spec_of(name);
    if (!s || s->kind == ip::upstream_kind::steam || s->kind == ip::upstream_kind::email)
        return "-";
    return ip::callback_url(in.issuer, name);
}

int set_enabled(const std::string& idp, std::vector<std::string> list)
{
    std::string joined;
    for (const auto& n : list)
        joined += (joined.empty() ? "" : ",") + n;
    std::string reply;
    const int rc = ask_daemon({"edit", idp, "--providers", joined.empty() ? std::string_view("none") : joined}, reply);
    if (rc != 0)
        cli_print_line(reply.empty() ? "--providers was not changed" : reply);
    return rc;
}

int enable(const std::string& idp, const info& in, const std::vector<std::string>& names, bool on)
{
    std::vector<std::string> list = in.enabled;
    for (const auto& n : names)
    {
        const bool there = is_on(in, n);
        if (on && !there)
            list.push_back(n);
        else if (!on && there)
            std::erase(list, n);
    }
    return list == in.enabled ? 0 : set_enabled(idp, std::move(list));
}

void print_redirects(const info& in, const std::vector<std::string>& names, std::string_view where)
{
    bool any = false;
    for (const auto& n : names)
        if (const std::string r = redirect_of(in, n); r != "-")
        {
            if (!any)
                std::cout << "Add at each provider the redirect URL of " << where << ":\n";
            any = true;
            std::cout << "  " << ip::provider_label(n) << ": " << r << "\n";
        }
}

// A question's answer: a flag's, a line of a pipe, or what a terminal typed; `secret` without echo there.
class asker
{
public:
    asker() : m_tty(isatty(STDIN_FILENO) != 0) {}

    bool tty() const { return m_tty; }

    // False at the end of a pipe; an empty answer keeps `current`.
    bool line(std::string_view question, std::string_view current, std::string& out, bool secret = false)
    {
        out.clear();
        if (m_tty)
        {
            const std::string prompt = std::string(question) +
                                       (current.empty() ? std::string() : " [" + std::string(current) + "]") + ": ";
            if (secret)
            {
                if (!cli_read_secret(prompt.c_str(), out))
                    return false;
            }
            else
            {
                std::cerr << prompt << std::flush;
                if (!std::getline(std::cin, out))
                    return false;
            }
        }
        else if (m_ended || !std::getline(std::cin, out))
        {
            m_ended = true;
            return false;
        }
        while (!out.empty() && (out.back() == '\r' || out.back() == ' '))
            out.pop_back();
        while (!out.empty() && out.front() == ' ')
            out.erase(0, 1);
        return true;
    }

private:
    bool m_tty;
    bool m_ended{false};
};

bool read_whole(const std::string& path, std::string& out)
{
    std::ifstream f(path, std::ios::binary);
    if (!f)
        return false;
    out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    return true;
}

struct given
{
    ip::upstream u;
    // Which flags were given, so only the rest are asked.
    bool client_id{false}, secret{false}, issuer{false}, tenant{false}, team_id{false}, key_id{false}, key{false},
        mail{false}, from{false}, signup{false};
};

bool read_flags(int argc, char** argv, int from, given& g, std::vector<std::string>& rest)
{
    for (int i = from; i < argc; ++i)
    {
        const std::string_view a = argv[i];
        const auto value = [&](std::string& into, bool& seen) {
            if (i + 1 >= argc)
            {
                std::cout << a << " needs a value\n";
                return false;
            }
            into = argv[++i];
            seen = true;
            return true;
        };
        const auto file = [&](std::string& into, bool& seen) {
            if (i + 1 >= argc)
            {
                std::cout << a << " needs a file\n";
                return false;
            }
            const std::string path = argv[++i];
            if (!read_whole(path, into))
            {
                std::cout << path << " cannot be read\n";
                return false;
            }
            while (!into.empty() && (into.back() == '\n' || into.back() == '\r'))
                into.pop_back();
            seen = true;
            return true;
        };
        bool ok = true;
        if (a == "--client-id")
            ok = value(g.u.client_id, g.client_id);
        else if (a == "--secret-file")
            ok = file(g.u.secret, g.secret);
        else if (a == "--issuer")
            ok = value(g.u.issuer, g.issuer);
        else if (a == "--tenant")
            ok = value(g.u.tenant, g.tenant);
        else if (a == "--team-id")
            ok = value(g.u.team_id, g.team_id);
        else if (a == "--key-id")
            ok = value(g.u.key_id, g.key_id);
        else if (a == "--key-file")
            ok = file(g.u.key, g.key);
        else if (a == "--mail")
            ok = value(g.u.mail, g.mail);
        else if (a == "--from")
            ok = value(g.u.from, g.from);
        else if (a == "no-signup" || a == "signup")
        {
            g.u.signup = a == "signup";
            g.signup = true;
        }
        else if (a.starts_with("--"))
        {
            std::cout << a << " is no flag of provider; it takes --client-id, --secret-file, --issuer, --tenant, "
                         "--team-id, --key-id, --key-file, --mail, --from, signup and no-signup\n";
            return false;
        }
        else
            rest.emplace_back(a);
        if (!ok)
            return false;
    }
    return true;
}

// The questions of a provider, asked of what the flags left out; `old` the provider as it is, for update.
bool ask_fields(asker& q, given& g, const shown* old)
{
    const ip::upstream_spec& s = *ip::spec_of(g.u.name);
    const std::string label = ip::provider_label(g.u.name);
    const auto field = [&](bool seen, std::string& into, std::string_view question, std::string_view current,
                           bool secret = false) {
        if (seen)
            return true;
        std::string v;
        if (!q.line(question, current, v, secret))
            return true;
        into = v;
        return true;
    };
    if (g.u.name.starts_with("oidc:") || (old && !old->u.issuer.empty()))
        field(g.issuer, g.u.issuer, "Issuer (https://...)", old ? std::string_view(old->u.issuer) : "");
    if (s.kind == ip::upstream_kind::email)
    {
        field(g.mail, g.u.mail, "Mail runtime that sends the code", old ? std::string_view(old->u.mail) : "");
        field(g.from, g.u.from, "From address (Enter: the mail runtime's no-reply)", old ? std::string_view(old->u.from) : "");
    }
    else if (s.kind != ip::upstream_kind::steam)
    {
        field(g.client_id, g.u.client_id, g.u.name == "apple" ? "Services ID (client id)" : "Client ID",
              old ? std::string_view(old->u.client_id) : "");
        if (g.u.name == "apple")
        {
            field(g.team_id, g.u.team_id, "Team ID", old ? std::string_view(old->u.team_id) : "");
            field(g.key_id, g.u.key_id, "Key ID", old ? std::string_view(old->u.key_id) : "");
            if (!g.key)
            {
                std::string path;
                if (q.line("Path of the .p8 key", old && old->has_key ? "kept" : "", path) && !path.empty())
                {
                    if (!read_whole(path, g.u.key))
                    {
                        std::cout << path << " cannot be read\n";
                        return false;
                    }
                }
            }
        }
        else
            field(g.secret, g.u.secret, "Client secret", old && old->has_secret ? "kept" : "", true);
        if (g.u.name == "outlook")
            field(g.tenant, g.u.tenant, "Tenant (common, consumers, organizations or an id)",
                  old && !old->u.tenant.empty() ? std::string_view(old->u.tenant) : "common");
    }
    if (!g.signup)
    {
        std::string v;
        const bool was = old ? old->u.signup : true;
        if (q.line("Allow new accounts through " + label + "? " + (was ? "[Y/n]" : "[y/N]"), "", v))
            g.u.signup = v.empty() ? was : (v[0] == 'y' || v[0] == 'Y' || v[0] == 'j' || v[0] == 'J');
        else
            g.u.signup = was;
    }
    return true;
}

int put(const std::string& idp, const std::vector<ip::upstream>& list, bool merge, std::string& reply)
{
    const std::string b64 = socketley::base64::encode(ip::providers_text(list, true));
    std::vector<std::string_view> words{"idp-provider", idp, "import", b64};
    if (merge)
        words.emplace_back("merge");
    const int rc = ask_daemon(words, reply);
    if (rc != 0)
        cli_print_line(reply);
    return rc;
}

int add_or_update(const std::string& idp, int argc, char** argv, bool update)
{
    given g;
    std::vector<std::string> rest;
    if (!read_flags(argc, argv, 4, g, rest))
        return 1;
    info in;
    if (!read_info(idp, in))
        return 1;
    asker q;
    std::string name = rest.empty() ? std::string() : rest[0];
    if (rest.size() > 1)
    {
        std::cout << "provider " << (update ? "update" : "add") << " takes one provider\n";
        return 1;
    }
    if (name.empty() && !update)
    {
        if (q.tty())
        {
            std::cerr << "Which provider?\n";
            for (size_t i = 0; i < std::size(choices); ++i)
                std::cerr << "  " << i + 1 << ") " << ip::provider_label(choices[i]) << "\n";
            std::cerr << "  8) Another OpenID provider (oidc:<name>)\n";
        }
        std::string pick;
        if (!q.line("Provider", "", pick) || pick.empty())
        {
            std::cout << "name the provider: provider add google|outlook|apple|github|discord|steam|email|oidc:<name>\n";
            return 1;
        }
        if (pick.size() == 1 && pick[0] >= '1' && pick[0] <= '7')
            name = choices[pick[0] - '1'];
        else if (pick == "8")
        {
            std::string short_name;
            if (!q.line("Its name (a-z, 0-9 and -)", "", short_name) || short_name.empty())
                return std::cout << "no name given\n", 1;
            name = "oidc:" + short_name;
        }
        else
            name = pick;
    }
    if (name.empty())
    {
        std::cout << "name the provider to update\n";
        return 1;
    }
    if (!ip::valid_provider_name(name))
    {
        std::cout << name << " is none of google, outlook, apple, github, discord, steam, email or oidc:<name>\n";
        return 1;
    }
    const auto it = std::find_if(in.list.begin(), in.list.end(), [&](const shown& s) { return s.u.name == name; });
    const shown* old = it == in.list.end() ? nullptr : &*it;
    if (update && !old)
    {
        std::cout << name << " is not set up at " << idp << "; provider add " << name << " sets it up\n";
        return 1;
    }
    if (!update && old)
    {
        std::cout << name << " is set up at " << idp << " already; provider update " << name << " changes it\n";
        return 1;
    }
    g.u.name = name;
    // The address to register at the provider first, as its console asks for it before it gives the client id.
    if (const std::string r = redirect_of(in, name); r != "-")
        (q.tty() ? std::cerr : std::cout) << "Redirect URL to register at " << ip::provider_label(name) << ": " << r << "\n";
    if (!ask_fields(q, g, old))
        return 1;
    // What the daemon keeps: on update, a field left empty keeps its value.
    ip::upstream merged = old ? old->u : ip::upstream{};
    if (!old)
        merged = g.u;
    else
        for (auto f : {&ip::upstream::client_id, &ip::upstream::issuer, &ip::upstream::tenant, &ip::upstream::team_id,
                       &ip::upstream::key_id, &ip::upstream::mail, &ip::upstream::from})
            if (!(g.u.*f).empty())
                merged.*f = g.u.*f;
    merged.signup = g.u.signup;
    // Secrets are not shown back, so whether one is kept is the daemon's to know.
    ip::upstream check = merged;
    if (old && old->has_secret && g.u.secret.empty())
        check.secret = "kept";
    else
        check.secret = g.u.secret;
    if (old && old->has_key && g.u.key.empty())
        check.key = "kept";
    else
        check.key = g.u.key;
    if (const std::string problem = ip::upstream_problem(check); !problem.empty())
    {
        std::cout << ip::provider_label(name) << " is not set up: " << problem << "\n";
        return 1;
    }
    std::string reply;
    if (const int rc = put(idp, {g.u}, true, reply); rc != 0)
        return rc;
    if (!update)
    {
        if (const int rc = enable(idp, in, {name}, true); rc != 0)
            return rc;
        std::cout << ip::provider_label(name) << " is set up at " << idp << " and offered on its sign-in page ("
                  << (g.u.signup ? "sign-in and sign-up" : "sign-in only") << ").\n";
    }
    else
        std::cout << ip::provider_label(name) << " is changed (" << (g.u.signup ? "sign-in and sign-up" : "sign-in only")
                  << ").\n";
    return 0;
}

int list(const std::string& idp)
{
    info in;
    if (!read_info(idp, in))
        return 1;
    if (in.list.empty())
    {
        std::cout << "no provider is set up at " << idp << "; socketley " << idp << " provider add sets one up\n";
        return 0;
    }
    size_t w = 8;
    for (const auto& s : in.list)
        w = std::max(w, s.u.name.size());
    std::string out;
    const auto pad = [](std::string s, size_t n) {
        s.resize(std::max(n, s.size()), ' ');
        return s;
    };
    out += pad("PROVIDER", w + 2) + pad("STATE", 12) + pad("NEW ACCOUNTS", 22) + "REDIRECT URL\n";
    for (const auto& s : in.list)
    {
        const std::string state = s.state != "ready" ? "unfinished" : is_on(in, s.u.name) ? "on" : "off";
        out += pad(s.u.name, w + 2) + pad(state, 12) + pad(s.u.signup ? "sign-in and sign-up" : "sign-in only", 22) +
               redirect_of(in, s.u.name) + "\n";
        if (s.state != "ready")
            out += "  " + s.state + "\n";
    }
    for (const auto& n : in.enabled)
        if (std::none_of(in.list.begin(), in.list.end(), [&](const shown& s) { return s.u.name == n; }))
            out += n + " is in --providers but not set up; provider add " + n + " sets it up\n";
    cli_print(out);
    return 0;
}

int export_to_stdout(const std::string& idp, const std::vector<std::string>& names)
{
    // The secrets go to a pipe or a file, never onto a screen or into a terminal's scrollback.
    if (isatty(STDOUT_FILENO))
    {
        std::cout << "provider export writes the providers' secrets: send it to a pipe or a file, such as\n"
                     "  socketley " << idp << " provider export | ssh host socketley auth provider import\n";
        return 1;
    }
    std::vector<std::string_view> words{"idp-provider", idp, "export"};
    for (const auto& n : names)
        words.emplace_back(n);
    std::string reply;
    const int rc = ask_daemon(words, reply);
    if (rc != 0)
    {
        std::cerr << reply;
        return rc;
    }
    cli_print(reply);
    return 0;
}

// The providers file `text` put into `idp`, each turned on, and its redirect URLs said.
int import_text(const std::string& idp, const std::string& text)
{
    std::vector<ip::upstream> list;
    std::string why;
    if (!ip::parse_providers(text, list, why))
    {
        std::cout << "not a providers file as provider export writes it: " << why << "\n";
        return 1;
    }
    if (list.empty())
    {
        std::cout << "no provider was given\n";
        return 1;
    }
    std::string reply;
    if (const int rc = put(idp, list, false, reply); rc != 0)
        return rc;
    info in;
    if (!read_info(idp, in))
        return 1;
    std::vector<std::string> names;
    for (const auto& u : list)
        names.push_back(u.name);
    if (const int rc = enable(idp, in, names, true); rc != 0)
        return rc;
    for (const auto& u : list)
    {
        const std::string problem = ip::upstream_problem(u);
        std::cout << idp << ": " << ip::provider_label(u.name) << " "
                  << (problem.empty() ? "set up" : "set up, but unfinished: " + problem) << "\n";
    }
    print_redirects(in, names, idp);
    return 0;
}

}   // namespace

int cli_idp_provider(const std::string& idp, int argc, char** argv)
{
    const std::string_view sub = argc >= 4 ? argv[3] : "ls";
    std::vector<std::string> names;
    for (int i = 4; i < argc; ++i)
        names.emplace_back(argv[i]);
    if (sub == "ls" || sub == "list")
        return list(idp);
    if (sub == "add" || sub == "update")
        return add_or_update(idp, argc, argv, sub == "update");
    if (sub == "remove" || sub == "enable" || sub == "disable")
    {
        if (names.empty())
        {
            std::cout << "provider " << sub << " takes the providers to " << sub << "\n";
            return 1;
        }
        info in;
        if (!read_info(idp, in))
            return 1;
        for (const auto& n : names)
            if (std::none_of(in.list.begin(), in.list.end(), [&](const shown& s) { return s.u.name == n; }))
            {
                std::cout << n << " is not set up at " << idp << "\n";
                return 1;
            }
        // Turned off first, so no sign-in page offers a provider the file no longer has.
        if (const int rc = enable(idp, in, names, sub == "enable"); rc != 0)
            return rc;
        if (sub == "remove")
            for (const auto& n : names)
            {
                std::string reply;
                if (const int rc = ask_daemon({"idp-provider", idp, "remove", n}, reply); rc != 0)
                {
                    cli_print_line(reply);
                    return rc;
                }
            }
        std::cout << (sub == "remove" ? "removed" : sub == "enable" ? "on" : "off") << "\n";
        return 0;
    }
    if (sub == "export")
        return export_to_stdout(idp, names);
    if (sub == "import")
    {
        if (isatty(STDIN_FILENO))
        {
            std::cout << "provider import reads a providers file from stdin, as provider export writes it:\n"
                         "  socketley auth provider export | ssh host socketley auth provider import\n";
            return 1;
        }
        const std::string text((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
        return import_text(idp, text);
    }
    if (sub == "export-to")
    {
        if (names.empty())
        {
            std::cout << "provider export-to takes the idp runtimes to copy to, comma-separated, and then the providers\n";
            return 1;
        }
        std::vector<std::string> targets;
        for (std::string_view rest = names[0]; !rest.empty();)
            if (const std::string_view t = socketley::take_item(rest, ','); !t.empty())
                targets.emplace_back(t);
        std::vector<std::string_view> words{"idp-provider", idp, "export"};
        for (size_t i = 1; i < names.size(); ++i)
            words.emplace_back(names[i]);
        std::string text;
        if (const int rc = ask_daemon(words, text); rc != 0)
        {
            cli_print_line(text);
            return rc;
        }
        int worst = 0;
        for (const auto& t : targets)
        {
            if (t == idp)
                continue;
            worst = std::max(worst, import_text(t, text));
        }
        return worst;
    }
    std::cout << "provider takes ls, add [provider], update <provider>, remove|enable|disable <provider...>, "
                 "export [provider...], import, export-to <idp,...> [provider...]\n";
    return 1;
}
