// Fuzz target: the overload gate every runtime asks (socketley/shared/runtime/overload.h).
//
// The input is a configuration and then a run of events: a connection from one of a handful of client networks, a
// close of one of the open ones, a request from one of a few clients, a queued job's wait, the clock moving on and the
// pressure changing.  A model beside the gate keeps what it admitted.
//
// Properties checked, beyond "did it crash":
//   * no network ever holds more connections than its bound, and none is admitted over the bound in all;
//   * a refusal names a reason its limit can give, and every refusal is counted once under it;
//   * nothing is refused while no limit is set and there is no pressure;
//   * the gate's count of a network's connections is the model's, through closes too;
//   * the global rate never admits more than its tokens: at most rate * elapsed seconds + one second's worth.

#include "fuzz_common.h"
#include "shared/runtime/overload.h"

#include <arpa/inet.h>
#include <map>
#include <vector>

namespace ov = socketley::overload;

namespace {

sockaddr_storage peer(uint8_t net, uint8_t host, bool v6)
{
    sockaddr_storage s{};
    if (!v6)
    {
        auto& a = reinterpret_cast<sockaddr_in&>(s);
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(0x0A000000u | (uint32_t{net} << 8) | host);
        return s;
    }
    auto& a = reinterpret_cast<sockaddr_in6&>(s);
    a.sin6_family = AF_INET6;
    a.sin6_addr.s6_addr[0] = 0x20;
    a.sin6_addr.s6_addr[1] = 0x01;
    a.sin6_addr.s6_addr[6] = net;
    a.sin6_addr.s6_addr[15] = host;
    return s;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size < 4)
        return 0;
    ov::limits l;
    l.connections     = data[0] % 8 ? data[0] % 40 : 0;
    l.per_network     = data[1] % 4 ? data[1] % 6 : 0;
    l.global_rate     = data[2] % 3 ? data[2] % 50 : 0;
    l.queue_target_ms = data[3] % 2 ? data[3] % 30 : 0;
    ov::gate g;
    g.configure(l);

    struct conn { sockaddr_storage p; uint8_t net; bool v6; };
    std::vector<conn> open;
    std::map<std::pair<bool, uint8_t>, uint32_t> per_net;
    int64_t now = 1000;
    uint64_t global_admitted = 0;
    const int64_t start = now;
    uint64_t refusals = 0;
    for (size_t i = 4; i + 1 < size; i += 2)
    {
        const uint8_t op = data[i] % 6, arg = data[i + 1];
        ov::reason why{};
        switch (op)
        {
        case 0:
        {
            const bool v6 = arg & 0x80;
            const uint8_t net = (arg >> 3) & 3;
            const sockaddr_storage p = peer(net, arg & 7, v6);
            const bool ok = g.admit_connection(open.size(), &p, why);
            const bool any_limit = l.connections || l.per_network || (l.pressure > 0 && g.pressure() > l.pressure);
            FUZZ_CHECK(ok || any_limit, "a connection refused with no limit set");
            if (ok)
            {
                FUZZ_CHECK(!l.connections || open.size() < l.connections, "admitted over --max-connections");
                uint32_t& n = per_net[{v6, net}];
                ++n;
                FUZZ_CHECK(!l.per_network || n <= l.per_network, "a network holds more than its bound");
                FUZZ_CHECK(!l.per_network || g.open_from(p) == n, "the gate's count of a network is not the model's");
                open.push_back({p, net, v6});
            }
            else
            {
                ++refusals;
                FUZZ_CHECK(why == ov::reason::connections || why == ov::reason::network || why == ov::reason::pressure,
                           "a connection refused for a reason a connection cannot have");
            }
            break;
        }
        case 1:
            if (!open.empty())
            {
                const size_t k = arg % open.size();
                g.leave(&open[k].p);
                --per_net[{open[k].v6, open[k].net}];
                if (l.per_network)
                    FUZZ_CHECK((g.open_from(open[k].p) == per_net[{open[k].v6, open[k].net}]), "a close was not counted");
                open.erase(open.begin() + static_cast<std::ptrdiff_t>(k));
            }
            break;
        case 2:
        {
            const sockaddr_storage p = peer(arg & 3, arg >> 2, false);
            if (g.admit_request(socketley::client_key::of(p), now, why))
                ++global_admitted;
            else
            {
                ++refusals;
                FUZZ_CHECK(why == ov::reason::rate || why == ov::reason::global_rate, "a request refused for no rate");
            }
            break;
        }
        case 3:
            if (!g.admit_queued(arg, now, why))
            {
                ++refusals;
                FUZZ_CHECK(l.queue_target_ms && why == ov::reason::queue && arg >= l.queue_target_ms,
                           "work shed that waited less than the target, or with no target");
            }
            break;
        case 4:
            now += arg;
            break;
        case 5:
            g.set_pressure(arg % 4 == 0 ? -1.0 : arg / 255.0);
            break;
        }
    }
    // The global bucket starts full with one second's worth and refills at the rate.
    if (l.global_rate > 0)
        FUZZ_CHECK(global_admitted <= static_cast<uint64_t>(l.global_rate * (static_cast<double>(now - start) / 1000.0 + 1.0)) + 1,
                   "the global rate admitted more than its tokens");
    uint64_t counted = 0;
    for (size_t r = 0; r < ov::reasons; ++r)
        counted += g.shed(static_cast<ov::reason>(r));
    FUZZ_CHECK(counted == refusals, "a refusal was not counted once");
    return 0;
}
