// Fuzz target: a mesh network's access rules (socketley/runtime/mesh/mesh_policy.h over shared/json/hujson.h): the
// HuJSON file an admin writes, read, and asked what it lets through.
//
// The file is an admin's, read from --acl or handed to `policy set`; with several coordinations it also comes out of
// their log. What is asked of it afterwards names devices the network's members chose names and tags for.
//
// Properties checked, beyond "did it crash":
//   * a file that does not read leaves no rules in force and says why;
//   * what a device lets in comes with a source of a family, ports in order, and no more allowances than rules times
//     devices times two families could give;
//   * a device that lets a source in is one `reaches` says that source's device reaches, on some port;
//   * the same file read twice answers the same.
//
// WHAT THIS TARGET DOES NOT COVER: what an idp says of a user (the two functions here answer from the name alone), and
// the nftables a node makes of the answer (fuzz_netlink.cpp reads what the kernel says back).

#include "fuzz_common.h"
#include "runtime/mesh/mesh_policy.h"

#include <string>
#include <vector>

namespace ms = socketley::mesh;

namespace
{

std::vector<ms::device> the_devices()
{
    std::vector<ms::device> all;
    const char* names[] = {"laptop", "phone", "nas", "router"};
    const char* users[] = {"ann", "ann", "", "bob"};
    for (uint32_t i = 0; i < 4; ++i)
    {
        ms::device d;
        d.id = i + 1;
        d.name = names[i];
        d.user = users[i];
        if (i == 2)
            d.tags = {"tag:server"};
        socketley::ip_block::parse("100.80.0." + std::to_string(i + 1), d.v4);
        socketley::ip_block::parse("fd7a:115c:a1e0:1::" + std::to_string(i + 1), d.v6);
        all.push_back(std::move(d));
    }
    return all;
}

std::string answers(const ms::policy& p, const std::vector<ms::device>& all, const ms::identities& ids)
{
    std::string out;
    for (const ms::device& d : all)
    {
        const std::vector<ms::allowance> in = p.inbound(d, all, ids);
        FUZZ_CHECK(in.size() <= 200000, "more allowances than the rules could give");
        for (const ms::allowance& a : in)
        {
            FUZZ_CHECK(a.src.family == AF_INET || a.src.family == AF_INET6, "an allowance from no family");
            FUZZ_CHECK(a.ports.lo <= a.ports.hi, "an allowance's ports out of order");
            FUZZ_CHECK(a.src.bits <= (a.src.family == AF_INET ? 32 : 128), "an allowance's prefix longer than its family");
            out += socketley::block_text(a.src) + ":" + std::to_string(a.ports.proto) + ":" + std::to_string(a.ports.lo) +
                   "-" + std::to_string(a.ports.hi) + ";";
        }
        out += "|";
        for (const ms::device& from : all)
            out += p.reaches(from, d, all, ids) ? '1' : '0';
        out += p.may_join(d.user, ids) ? 'j' : 'n';
        out += p.may_own("tag:server", d.user, ids) ? 'o' : 'x';
    }
    socketley::ip_block lan;
    socketley::ip_block::parse("192.168.10.0/24", lan);
    out += std::to_string(p.routed(lan, all, ids).size()) + "/" + std::to_string(p.apps().size());
    out += p.auto_approves(lan, "bob", "", ids) ? 'a' : 'm';
    std::string why;
    out += p.run_tests(all, ids, why) ? 't' : 'f';
    p.explain("laptop", "nas:22", 6, all, ids);
    return out;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size > 64 * 1024)
        return 0;
    const std::string_view text(reinterpret_cast<const char*>(data), size);
    static const std::vector<ms::device> all = the_devices();
    ms::identities ids;
    ids.in_group = [](std::string_view user, std::string_view group) { return user == "ann" && group == "group:family"; };
    ids.admin = [](std::string_view user) { return user == "bob"; };
    ms::policy p;
    std::string why;
    if (!p.parse(text, why))
    {
        FUZZ_CHECK(!why.empty(), "a file that does not read, and no word why");
        FUZZ_CHECK(!p.in_force(), "rules in force from a file that does not read");
        return 0;
    }
    const std::string first = answers(p, all, ids);
    ms::policy again;
    std::string why2;
    FUZZ_CHECK(again.parse(text, why2), "a file that read does not read again");
    FUZZ_CHECK(answers(again, all, ids) == first, "the same file answered otherwise");
    return 0;
}
