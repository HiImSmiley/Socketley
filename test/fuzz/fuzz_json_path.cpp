// Fuzz target: the JSON document reader and writer (socketley/shared/json/jtree.h) and the RedisJSON path language
// (socketley/shared/json/jpath.h) the cache's JSON.* commands read their paths with.
//
// Reachable by any client of a cache: every JSON.* argument that is a document or a path is one of these inputs.
//
// The first byte picks the mode.  Even: the rest is a document, read with the precision (FPHA) the byte's next bits
// name.  Odd: the rest is a path, a NUL, and a document the path is run against (a fixed one when it does not read).
//
// What must hold, beside no report from the sanitizers:
//
//   * A document read is written as one that reads again, to a document of the same shape whose numbers agree to the
//     last bits a float may lose in serde_json's reading, in the compact and the pretty layout alike.
//   * The binary form a dump keeps reads back as exactly the document written, and nothing past it.
//   * A path either compiles or is refused with pest's words, at a position inside the text it was read as.
//   * Every place a path finds is where its chain of keys and indexes leads, and a computed path finds no place.
//   * Deleting what a path finds, last first as JSON.DEL does, leaves a document that writes and reads.

#include "fuzz_common.h"
#include "shared/json/jpath.h"
#include "shared/json/jtree.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

namespace sj = socketley::json;

namespace
{

// The same shape, with numbers equal up to a float's last bits.
bool similar(const sj::jnode& a, const sj::jnode& b)
{
    if (a.is_number() && b.is_number())
    {
        if (a.type() != sj::jtype::real && b.type() != sj::jtype::real) return sj::equal(a, b);
        const double x = a.num(), y = b.num();
        return x == y || std::fabs(x - y) <= 1e-12 * std::max(std::fabs(x), std::fabs(y));
    }
    if (a.type() != b.type()) return false;
    switch (a.type())
    {
        case sj::jtype::array:
        {
            const auto& x = a.a().items;
            const auto& y = b.a().items;
            if (x.size() != y.size()) return false;
            for (size_t i = 0; i < x.size(); ++i)
                if (!similar(x[i], y[i])) return false;
            return true;
        }
        case sj::jtype::object:
        {
            if (a.o().size() != b.o().size()) return false;
            for (size_t i = 0; i < a.o().size(); ++i)
            {
                const auto& [k, v] = a.o().at(i);
                if (b.o().at(i).first != k || !similar(v, b.o().at(i).second)) return false;
            }
            return true;
        }
        default: return sj::equal(a, b);
    }
}

const sj::jnode* walk_chain(const sj::jnode& root, const std::vector<std::pair<std::string, int64_t>>& chain)
{
    const sj::jnode* cur = &root;
    for (const auto& [k, ix] : chain)
    {
        if (ix >= 0)
        {
            if (!cur->is_array() || static_cast<size_t>(ix) >= cur->a().items.size()) return nullptr;
            cur = &cur->a().items[static_cast<size_t>(ix)];
        }
        else
        {
            if (!cur->is_object()) return nullptr;
            cur = cur->o().get(k);
            if (!cur) return nullptr;
        }
    }
    return cur;
}

void check_document(const sj::jnode& v, sj::jfloat fp)
{
    std::string out;
    sj::write(out, v);
    sj::jnode again;
    std::string err;
    FUZZ_CHECK(sj::parse(out, again, err, fp), "a written document does not read again");
    FUZZ_CHECK(similar(v, again), "a written document reads back as another one");

    static const sj::write_style pretty{"  ", "\n", " "};
    std::string shown;
    sj::write(shown, v, pretty);
    sj::jnode from_pretty;
    FUZZ_CHECK(sj::parse(shown, from_pretty, err, fp), "a pretty document does not read again");
    FUZZ_CHECK(similar(v, from_pretty), "a pretty document reads back as another one");

    std::string bin;
    sj::encode(bin, v);
    std::string_view in = bin;
    sj::jnode decoded;
    FUZZ_CHECK(sj::decode(in, decoded) && in.empty(), "the binary form does not read back whole");
    FUZZ_CHECK(sj::equal(v, decoded), "the binary form reads back as another document");
    (void)sj::heap_bytes(v);
}

void run_path(std::string_view text, sj::jnode& doc)
{
    sj::jpath p;
    std::string err;
    if (!p.compile(text, err))
    {
        FUZZ_CHECK(err.rfind("Error occurred at position ", 0) == 0, "a path refused without pest's words");
        const size_t at = std::strtoul(err.c_str() + 27, nullptr, 10);
        FUZZ_CHECK(at <= text.size() + 2, "a path refused at a position past its text");
        return;
    }
    std::vector<sj::jnode> made;
    p.values(doc, made);
    std::vector<sj::jhit> hits;
    p.find(doc, hits, true);
    if (p.computed())
    {
        FUZZ_CHECK(hits.empty(), "a computed path names places");
        return;
    }
    for (const auto& h : hits)
        FUZZ_CHECK(walk_chain(doc, h.chain) == h.v, "a place is not where its chain leads");
    std::vector<sj::jhit> parents;
    p.find_parents(doc, parents, true);
    for (const auto& h : parents)
        FUZZ_CHECK(walk_chain(doc, h.chain) == h.v, "a parent is not where its chain leads");
    std::string key;
    std::vector<std::string> keys;
    int64_t idx = 0;
    (void)p.last_key(key);
    (void)p.last_step_keys(keys);
    (void)p.last_index(idx);
    (void)p.is_root();
    (void)p.is_static();

    // Deleted last first, as JSON.DEL takes them.
    std::vector<std::vector<std::pair<std::string, int64_t>>> chains;
    for (auto& h : hits)
        if (!h.chain.empty()) chains.push_back(std::move(h.chain));
    std::reverse(chains.begin(), chains.end());
    for (const auto& ch : chains)
    {
        auto parent_chain = ch;
        parent_chain.pop_back();
        auto* par = const_cast<sj::jnode*>(walk_chain(doc, parent_chain));
        if (!par) continue;
        const auto& [k, ix] = ch.back();
        if (ix >= 0 && par->is_array() && static_cast<size_t>(ix) < par->a().items.size())
            par->a().items.erase(par->a().items.begin() + ix);
        else if (ix < 0 && par->is_object())
            par->o().erase(k);
    }
    check_document(doc, sj::jfloat::none);
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size < 1 || size > (64u << 10))
        return 0;
    const std::string_view rest(reinterpret_cast<const char*>(data) + 1, size - 1);
    std::string err;
    if ((data[0] & 1) == 0)
    {
        const auto fp = static_cast<sj::jfloat>((data[0] >> 1) % 5);
        sj::jnode v;
        if (!sj::parse(rest, v, err, fp))
        {
            FUZZ_CHECK(err.find(" at line ") != std::string::npos, "a refusal without its line and column");
            return 0;
        }
        check_document(v, fp);
        return 0;
    }
    const size_t nul = rest.find('\0');
    const std::string_view text = rest.substr(0, nul);
    sj::jnode doc;
    if (nul == std::string_view::npos || !sj::parse(rest.substr(nul + 1), doc, err))
        sj::parse(R"({"a":[1,2.5,{"b":"x","c":[true,null]}],"s":"str","o":{"a":{"a":3}},"n":-4})", doc, err);
    run_path(text, doc);
    return 0;
}
