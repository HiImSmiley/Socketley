// Socketley SDK — a validating resolver with a blocklist, in one program
//
// The dns runtime of `socketley create dns`, embedded: it resolves for this machine (--recursion local) from the root
// down, validates every answer (DNSSEC), blocks the names of a list file, and answers this machine's own names from a
// policy file. A program that ships its own resolver -- an appliance, a test harness -- needs nothing else.
//
// Build:
//   g++ -std=c++23 sdk/examples/basic/home_resolver.cpp \
//       $(sdk/socketley-config --cflags --libs) -o /tmp/home_resolver
//
// Run:
//   printf 'ads.example\n' > /tmp/blocklist.txt
//   printf 'record nas.home.arpa A 192.168.1.20\n' > /tmp/home.policy
//   /tmp/home_resolver 5353 /tmp/blocklist.txt /tmp/home.policy
//   dig @127.0.0.1 -p 5353 example.com          # resolved, with AD
//   dig @127.0.0.1 -p 5353 ads.example          # 0.0.0.0, Extended DNS Error 15
//   dig @127.0.0.1 -p 5353 nas.home.arpa        # 192.168.1.20, from the policy
#include <socketley/any_runtime.h>

#include <string>

int main(int argc, char* argv[])
{
    if (argc < 4)
    {
        std::cout << "usage: home_resolver <port> <blocklist file> <policy file>\n";
        return 1;
    }
    // Absolute paths: the runtime reads them again whenever they change, from wherever it runs.
    const std::string flags = std::string("-p ") + argv[1] + " --bind 127.0.0.1 --recursion local --blocklist " +
                              argv[2] + " --policy " + argv[3] + " --no-logs";
    socketley::any_runtime resolver("dns", "home", flags);
    if (!resolver.ok())
        return 1;
    std::cout << "resolving on 127.0.0.1:" << argv[1] << "\n";
    return resolver.start() ? 0 : 1;
}
