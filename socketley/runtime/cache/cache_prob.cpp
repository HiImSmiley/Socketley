// Redis 8's probabilistic types (the bf module): Bloom and cuckoo filters, count-min sketches, top-k and t-digests,
// their commands in cache_prob_*.cpp gathered here into one family, their values read back from the store's dump,
// and the bf-* and cf-* settings CONFIG SET checks as the module checks them.
#include "cache_prob.h"

#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <vector>

#include "cache_ext_state.h"

namespace cache_prob
{

bool read_double(std::string_view s, double& v)
{
    if (s.empty() || s.size() > 256 || std::isspace(static_cast<unsigned char>(s.front()))) return false;
    char buf[260];
    std::memcpy(buf, s.data(), s.size());
    buf[s.size()] = 0;
    char* end = nullptr;
    errno = 0;
    const double d = std::strtod(buf, &end);
    if (end != buf + s.size() || std::isnan(d)) return false;
    // A number out of range, one that overflows to infinity or underflows to zero, is no number for the reference.
    if (errno == ERANGE && (std::isinf(d) || d == 0)) return false;
    v = d;
    return true;
}

double config_double(ext_ctx& c, const std::string& name, double dflt)
{
    const auto& m = c.xs().config;
    const auto it = m.find(name);
    double v = dflt;
    if (it != m.end() && read_double(it->second, v)) return v;
    return dflt;
}

int64_t config_int(ext_ctx& c, const std::string& name, int64_t dflt)
{
    const auto& m = c.xs().config;
    const auto it = m.find(name);
    int64_t v = dflt;
    if (it != m.end() && pi64(it->second, v)) return v;
    return dflt;
}

}   // namespace cache_prob

ext_family ext_family_prob()
{
    static const std::vector<ext_cmd> all = [] {
        std::vector<ext_cmd> v;
        for (const ext_family f : {cache_prob::family_bloom(), cache_prob::family_cuckoo(), cache_prob::family_sketch(),
                                   cache_prob::family_tdigest()})
            v.insert(v.end(), f.cmds, f.cmds + f.n);
        return v;
    }();
    return {all.data(), all.size()};
}

std::unique_ptr<ext_object> ext_load_prob(ext_kind k, std::string_view blob)
{
    if (blob.empty() || blob[0] != cache_prob::format_version) return nullptr;
    blob.remove_prefix(1);
    switch (k)
    {
    case ext_kind::bloom: return cache_prob::load_bloom(blob);
    case ext_kind::cuckoo: return cache_prob::load_cuckoo(blob);
    case ext_kind::cms: return cache_prob::load_cms(blob);
    case ext_kind::topk: return cache_prob::load_topk(blob);
    case ext_kind::tdigest: return cache_prob::load_tdigest(blob);
    default: return nullptr;
    }
}

bool cache_prob_config(std::string_view name, std::string_view value, std::string& why, std::string& stored)
{
    struct range
    {
        std::string_view name;
        int64_t lo, hi;
    };
    static constexpr range ints[] = {
        {"bf-initial-size", 1, 1073741824}, {"bf-expansion-factor", 0, 32768}, {"cf-bucket-size", 1, 255},
        {"cf-initial-size", 4, 1073741824}, {"cf-expansion-factor", 0, 32768}, {"cf-max-expansions", 1, 65536},
        {"cf-max-iterations", 1, 65535}};
    why.clear();
    stored.assign(value);
    if (name == "bf-error-rate")
    {
        double d = 0;
        if (!cache_prob::read_double(value, d))
            why = "Invalid value for `bf-error-rate`";
        else if (!(d > 0 && d < 1))
            why = "Value for `bf-error-rate` must be in the range (0.000000, 1.000000)";
        else if (d > 0.25)
            stored = "0.25";
        return true;
    }
    for (const range& r : ints)
    {
        if (name != r.name) continue;
        int64_t n = 0;
        if (!pi64(value, n))
            why = "Invalid value for `" + std::string(r.name) + "`";
        else if (n < r.lo || n > r.hi)
            why = "Value for `" + std::string(r.name) + "` must be in the range [" + std::to_string(r.lo) + ", " +
                  std::to_string(r.hi) + "]";
        return true;
    }
    return false;
}
