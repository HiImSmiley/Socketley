#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "../../socketley/shared/search/filter.h"
#include "../../socketley/shared/search/index.h"
#include "../../socketley/shared/search/bm25.h"
#include "../../socketley/shared/search/query.h"
#include "../../socketley/shared/search/segment.h"
#include "../../socketley/shared/search/search.h"
#include "../../socketley/shared/loop/parallel_batch.h"

#include <filesystem>
#include <fstream>
#include <iterator>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <unistd.h>
#include <vector>

using namespace socketley::search;
using socketley::json::jvalue;
using search_index = socketley::search::index;

namespace
{

jvalue parse(const std::string& s)
{
    jvalue v;
    REQUIRE(socketley::json::json_reader(s, socketley::json::json_policy{64, true, false, false}).document(v));
    return v;
}

// Writes `docs` (one JSON object each) as one batch, replacing.
void add(search_index& ix, const std::vector<std::string>& docs, write_op::kind k = write_op::kind::replace)
{
    std::vector<write_op> ops;
    for (const auto& d : docs)
    {
        write_op op;
        op.k = k;
        op.doc = parse(d);
        ops.push_back(std::move(op));
    }
    staged_batch st = ix.stage(ops, std::nullopt);
    REQUIRE(st.error.empty());
    built_batch b = ix.build(st);
    REQUIRE(b.ok);
    ix.publish(st, b);
}

void remove(search_index& ix, const std::string& key)
{
    std::vector<write_op> ops(1);
    ops[0].k = write_op::kind::remove;
    ops[0].key = key;
    staged_batch st = ix.stage(ops, std::nullopt);
    built_batch b = ix.build(st);
    ix.publish(st, b);
}

std::unique_ptr<search_index> memory_index(std::shared_ptr<index_settings> s = nullptr)
{
    std::string why;
    auto ix = search_index::create({}, std::string("id"), why);
    REQUIRE(ix);
    if (s)
        ix->adopt_settings(s);
    return ix;
}

std::vector<std::string> ids(const view& v, const search_request& r)
{
    search_result res;
    search_error err;
    REQUIRE(run_search(v, r, res, err, "t"));
    std::vector<std::string> out;
    for (const auto& h : res.hits)
    {
        const jvalue d = parse(h.json);
        out.push_back(value_at(d, "id")->s);
    }
    return out;
}

search_request q(const std::string& text)
{
    search_request r;
    r.q = text;
    return r;
}

using v = std::vector<std::string>;

}   // namespace

TEST_CASE("ordinals are given lowest free first and kept on replace, so ties fall in Meilisearch's order")
{
    auto ix = memory_index();
    add(*ix, {R"({"id":"a","t":"x"})", R"({"id":"b","t":"x"})", R"({"id":"c","t":"x"})"});
    remove(*ix, "b");
    add(*ix, {R"({"id":"d","t":"x"})"});
    CHECK(ids(*ix->current(), q("")) == v{"a", "d", "c"});
    add(*ix, {R"({"id":"a","t":"y"})"});
    CHECK(ids(*ix->current(), q("")) == v{"a", "d", "c"});
    CHECK(ix->current()->size() == 3);
}

TEST_CASE("words, typo and proximity put the better documents first")
{
    auto ix = memory_index();
    add(*ix, {R"({"id":"1","t":"alpha x y z beta"})", R"({"id":"2","t":"alpha beta"})", R"({"id":"3","t":"alpha"})",
              R"({"id":"4","t":"alhpa beta"})", R"({"id":"5","t":"beta alpha"})"});
    // All words before some, no typo before a typo, near before far.
    CHECK(ids(*ix->current(), q("alpha beta")) == v{"2", "5", "1", "4", "3"});
}

TEST_CASE("the last word is a prefix, a typo needs five letters, the first letter counts double")
{
    auto ix = memory_index();
    add(*ix, {R"({"id":"1","t":"hello"})", R"({"id":"2","t":"help"})", R"({"id":"3","t":"computer"})"});
    CHECK(ids(*ix->current(), q("hel")) == v{"1", "2"});
    CHECK(ids(*ix->current(), q("hel ")).empty());
    CHECK(ids(*ix->current(), q("compuetr")) == v{"3"});
    CHECK(ids(*ix->current(), q("xomputer ")).empty());
    CHECK(ids(*ix->current(), q("hepl ")).empty());
}

TEST_CASE("phrases, negatives and the matching strategy")
{
    auto ix = memory_index();
    add(*ix, {R"({"id":"1","t":"new york city"})", R"({"id":"2","t":"york new"})", R"({"id":"3","t":"old york"})"});
    CHECK(ids(*ix->current(), q("\"new york\"")) == v{"1"});
    // Both hold york; at position 0 in 2 and 1 in 1, so wordPosition puts 2 first.
    CHECK(ids(*ix->current(), q("york -old")) == v{"2", "1"});
    // Negations alone: every document but what they name, in the order they were added, with a score that is a number.
    CHECK(ids(*ix->current(), q("-old")) == v{"1", "2"});
    search_request neg = q("-old");
    neg.show_score = true;
    neg.show_details = true;
    CHECK(ids(*ix->current(), neg) == v{"1", "2"});
    search_request all = q("new york");
    all.strategy = matching::all;
    CHECK(ids(*ix->current(), all).size() == 2);
    // `last` drops `york` and keeps documents with `new` only.
    CHECK(ids(*ix->current(), q("new zebra")) == v{"1", "2"});
}

TEST_CASE("filters: equality any element, numbers and numeric strings, ranges, EXISTS, NULL, EMPTY")
{
    auto s = std::make_shared<index_settings>();
    s->filterable = {{"g"}, {"y"}, {"t"}};
    auto ix = memory_index(s);
    add(*ix, {R"({"id":"1","g":["Romance","Drama"],"y":2015})", R"({"id":"2","g":"Action","y":"2015"})",
              R"({"id":"3","t":""})", R"({"id":"4","t":null})", R"({"id":"5","t":[]})", R"({"id":"6","t":"x"})"});
    const auto f = [&](const std::string& text) {
        filter_node n;
        filter_error e;
        REQUIRE_MESSAGE(parse_filter(text, n, e), e.message);
        search_request r;
        r.filters.push_back(n);
        return ids(*ix->current(), r);
    };
    CHECK(f("g = drama") == v{"1"});
    CHECK(f("g = DRAMA OR g = action") == v{"1", "2"});
    CHECK(f("y = 2015") == v{"1", "2"});
    CHECK(f("y > 2014") == v{"1", "2"});
    CHECK(f("y 2016 TO 2020").empty());
    CHECK(f("t IS EMPTY") == v{"3", "5"});
    CHECK(f("t IS NULL") == v{"4"});
    CHECK(f("t EXISTS") == v{"3", "4", "5", "6"});
    CHECK(f("t IS NOT EMPTY") == v{"1", "2", "4", "6"});
    CHECK(f("g != drama") == v{"2", "3", "4", "5", "6"});
}

TEST_CASE("filter errors say what and where as Meilisearch does")
{
    filter_node n;
    filter_error e;
    CHECK_FALSE(parse_filter("genres =", n, e));
    CHECK(e.message == "Was expecting a value but instead got nothing.\n9 `genres =`");
    CHECK_FALSE(parse_filter("genres IN Drama", n, e));
    CHECK(e.message == "Expected `[` after `IN` keyword.\n11-15 `genres IN Drama`");
    CHECK_FALSE(parse_filter("genres = Drama year = 2015", n, e));
    CHECK(e.message.rfind("Found unexpected characters at the end of the filter: `year = 2015`.", 0) == 0);
    CHECK_FALSE(parse_filter("(genres = Drama", n, e));
    CHECK(e.message == "Expression `(genres = Drama` is missing the following closing delimiter: `)`.\n1-15 `(genres = Drama`");
    CHECK_FALSE(parse_filter("AND = x", n, e));
    // An empty quoted field names no attribute (fuzz_search_filter on arm64: `""IN [...]` was taken).
    CHECK_FALSE(parse_filter("\"\"IN [Drama, 'Comedy', \"Action\"] AND NOT y IS NULL", n, e));
    CHECK(e.message.rfind("A filter's field name is empty", 0) == 0);
    CHECK_FALSE(parse_filter("'' = x", n, e));
    CHECK(parse_filter("a = 1 OR b = 2 AND c = 3", n, e));
    CHECK(n.k == filter_node::kind::any_of);
    // 36 nested parentheses pass, 37 do not; 147 chained NOTs pass, 148 do not.
    const auto nest = [](int k) { return std::string(static_cast<size_t>(k), '(') + "a = 1" + std::string(static_cast<size_t>(k), ')'); };
    CHECK(parse_filter(nest(36), n, e));
    CHECK_FALSE(parse_filter(nest(37), n, e));
    std::string nots;
    for (int i = 0; i < 147; ++i)
        nots += "NOT ";
    CHECK(parse_filter(nots + "a = 1", n, e));
    CHECK_FALSE(parse_filter("NOT " + nots + "a = 1", n, e));
}

TEST_CASE("sorting: numbers before strings before missing, both ways")
{
    auto s = std::make_shared<index_settings>();
    s->sortable = {"p"};
    auto ix = memory_index(s);
    add(*ix, {R"({"id":"1","p":"b"})", R"({"id":"2","p":3})", R"({"id":"3"})", R"({"id":"4","p":1})",
              R"({"id":"5","p":"a"})"});
    search_request r;
    r.sort = {"p:asc"};
    CHECK(ids(*ix->current(), r) == v{"4", "2", "5", "1", "3"});
    r.sort = {"p:desc"};
    CHECK(ids(*ix->current(), r) == v{"2", "4", "1", "5", "3"});
}

TEST_CASE("ranking scores follow Meilisearch's formula")
{
    auto ix = memory_index();
    add(*ix, {R"({"id":"1","title":"the quick brown fox","body":"jumps over the lazy dog"})"});
    search_request r = q("quick brown fox");
    r.show_score = true;
    r.show_details = true;
    search_result res;
    search_error err;
    REQUIRE(run_search(*ix->current(), r, res, err, "t"));
    REQUIRE(res.hits.size() == 1);
    CHECK(res.hits[0].score == doctest::Approx(0.9985919098822325));
    CHECK(res.hits[0].json.find("\"wordPosition\":{\"order\":4,\"score\":0.9032258064516129}") != std::string::npos);
}

TEST_CASE("highlight marks the typed prefix and the whole of a typo; crop keeps n words around the match")
{
    auto ix = memory_index();
    add(*ix, {R"({"id":"1","t":"Hello World"})",
              R"({"id":"2","c":"one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen"})"});
    search_request r = q("hel");
    r.highlight = {"t"};
    search_result res;
    search_error err;
    REQUIRE(run_search(*ix->current(), r, res, err, "t"));
    REQUIRE(res.hits.size() == 1);
    CHECK(res.hits[0].json.find("\"_formatted\":{\"id\":\"1\",\"t\":\"<em>Hel</em>lo World\"}") != std::string::npos);
    search_request c = q("ten");
    c.crop = {"c"};
    c.crop_length = 5;
    REQUIRE(run_search(*ix->current(), c, res, err, "t"));
    REQUIRE(res.hits.size() == 1);
    CHECK(res.hits[0].json.find("\"c\":\"\xe2\x80\xa6" "eight nine ten eleven twelve\xe2\x80\xa6\"") != std::string::npos);
}

TEST_CASE("facets count over the candidates, the original of the lowest ordinal shown")
{
    auto s = std::make_shared<index_settings>();
    s->filterable = {{"c"}, {"n"}};
    auto ix = memory_index(s);
    add(*ix, {R"({"id":"1","c":"Blue","n":10})", R"({"id":"2","c":"blue","n":2.5})", R"({"id":"3","c":"BLUE ","n":10})",
              R"({"id":"4","c":"red"})"});
    search_request r;
    r.facets = {"c", "n"};
    search_result res;
    search_error err;
    REQUIRE(run_search(*ix->current(), r, res, err, "t"));
    REQUIRE(res.distribution.size() == 2);
    CHECK(res.distribution[0].first == "c");
    CHECK(res.distribution[0].second == std::vector<std::pair<std::string, uint64_t>>{{"Blue", 3}, {"red", 1}});
    CHECK(res.distribution[1].second == std::vector<std::pair<std::string, uint64_t>>{{"10", 2}, {"2.5", 1}});
    REQUIRE(res.stats.size() == 1);
    CHECK(res.stats[0].second.first == 2.5);
}

TEST_CASE("documents kept in a file beside the segment read back whole through a bounded cache, a damaged block as none")
{
    char tmpl[] = "/tmp/skl-docs-XXXXXX";
    REQUIRE(::mkdtemp(tmpl));
    const std::string path = std::string(tmpl) + "/seg-1.d";
    std::mt19937 rng(5);
    std::vector<std::string> docs;
    for (int i = 0; i < 3000; ++i)
    {
        // Mostly small, some past a block, one empty.
        const size_t n = i == 7 ? 0 : i % 97 == 0 ? 40000 + rng() % 30000 : rng() % 900;
        std::string d(n, ' ');
        for (char& c : d)
            c = static_cast<char>('a' + rng() % 26);
        docs.push_back(std::move(d));
    }
    std::string file;
    doc_writer w([&file](std::string_view b) {
        file.append(b);
        return true;
    });
    for (const auto& d : docs)
        CHECK(w.add(d));
    CHECK(w.finish());
    doc_table t = w.take();
    CHECK(t.doc_block.size() == docs.size());
    CHECK(t.block_raw.size() > 50);
    {
        FILE* f = std::fopen(path.c_str(), "wb");
        REQUIRE(f);
        std::fwrite(file.data(), 1, file.size(), f);
        std::fclose(f);
    }
    std::string why;
    set_doc_cache_bytes(64 * 1024);
    auto df = doc_file::open(path, t, why);
    REQUIRE_MESSAGE(df, why);
    for (int round = 0; round < 2; ++round)
        for (size_t i = 0; i < docs.size(); i += 1 + (round ? rng() % 5 : 0))
        {
            const doc_text d = df->get(static_cast<uint32_t>(i));
            CHECK(d.text == docs[i]);
        }
    // The bound holds, but for one block past it, the last read.
    CHECK(doc_cache_held() <= 64 * 1024 + 80000);
    // A table longer than the file is refused; a block whose bytes changed reads as no text.
    doc_table longer = t;
    longer.block_at.back() += 1;
    CHECK(!doc_file::open(path, longer, why));
    {
        // The block's last byte, a literal LZ4 copies as it is: the block still decodes, only its CRC tells.
        REQUIRE(t.block_at.size() > 4);
        FILE* f = std::fopen(path.c_str(), "r+b");
        REQUIRE(f);
        const long at = static_cast<long>(t.block_at[4] - 1);
        std::fseek(f, at, SEEK_SET);
        const int was = std::fgetc(f);
        std::fseek(f, at, SEEK_SET);
        std::fputc(was ^ 0x01, f);
        std::fclose(f);
    }
    auto bad = doc_file::open(path, t, why);
    REQUIRE(bad);
    const uint32_t in3 = static_cast<uint32_t>(std::find(t.doc_block.begin(), t.doc_block.end(), 3u) - t.doc_block.begin());
    CHECK(bad->get(in3).text.empty());
    CHECK(bad->get(0).text == docs[0]);
    set_doc_cache_bytes(64u << 20);
    if (std::system(("rm -rf " + std::string(tmpl)).c_str()) != 0) {}
}

TEST_CASE("an index on disk holds no document text in memory and reads every one back, after merges and a reopen")
{
    char tmpl[] = "/tmp/skl-search-XXXXXX";
    REQUIRE(::mkdtemp(tmpl));
    search_index::options o;
    o.dir = std::string(tmpl) + "/ix";
    o.sync = false;
    o.max_segments = 3;
    std::string why;
    auto ix = search_index::create(o, std::string("id"), why);
    REQUIRE(ix);
    std::map<std::string, std::string> live;
    std::mt19937 rng(9);
    for (int round = 0; round < 12; ++round)
    {
        std::vector<std::string> docs;
        for (int k = 0; k < 40; ++k)
        {
            const std::string id = std::to_string(rng() % 300), body(rng() % 3000, static_cast<char>('a' + round));
            docs.push_back("{\"id\":\"" + id + "\",\"t\":\"" + body + "\"}");
            live[id] = docs.back();
        }
        add(*ix, docs);
        if (auto m = ix->plan_merge())
        {
            REQUIRE(m->ok);
            ix->publish_merge(*m);
        }
        ix->collect();
    }
    const auto check_all = [&](const search_index& x) {
        const view& v = *x.current();
        size_t held = 0;
        for (const auto& s : v.segs)
            for (const auto& d : s->docs)
                held += d.size();
        CHECK(held == 0);
        for (const auto& [id, json] : live)
        {
            const auto o2 = v.find_key(id);
            REQUIRE(o2);
            const doc_text d = v.doc(*o2);
            std::string got, want;
            write_json(got, parse(std::string(d.text)));
            write_json(want, parse(json));
            CHECK(got == want);
        }
    };
    check_all(*ix);
    ix.reset();
    auto again = search_index::open(o, why);
    REQUIRE_MESSAGE(again, why);
    check_all(*again);
    if (std::system(("rm -rf " + std::string(tmpl)).c_str()) != 0) {}
}

TEST_CASE("an index on disk opens again as it was, segments merged as they pile up")
{
    char tmpl[] = "/tmp/skl-search-XXXXXX";
    REQUIRE(::mkdtemp(tmpl));
    const std::string dir = std::string(tmpl) + "/i";
    std::string why;
    {
        search_index::options o;
        o.dir = dir;
        o.sync = false;
        o.max_segments = 3;
        auto ix = search_index::create(o, std::string("id"), why);
        REQUIRE(ix);
        for (int i = 0; i < 12; ++i)
        {
            add(*ix, {"{\"id\":\"" + std::to_string(i) + "\",\"t\":\"k" + std::to_string(i) + " common\"}"});
            if (auto m = ix->plan_merge())
            {
                REQUIRE(m->ok);
                ix->publish_merge(*m);
            }
            ix->collect();
        }
        remove(*ix, "3");
        CHECK(ix->current()->segs.size() <= 4);
        CHECK(ids(*ix->current(), q("k3 ")).empty());
        CHECK(ids(*ix->current(), q("k7 ")) == v{"7"});
        CHECK(ids(*ix->current(), q("common")).size() == 11);
    }
    search_index::options o;
    o.dir = dir;
    auto ix = search_index::open(o, why);
    REQUIRE_MESSAGE(ix, why);
    CHECK(ix->current()->size() == 11);
    CHECK(ids(*ix->current(), q("k3 ")).empty());
    CHECK(ids(*ix->current(), q("k7 ")) == v{"7"});
    CHECK(ids(*ix->current(), q("common")).size() == 11);
    if (std::system(("rm -rf " + std::string(tmpl)).c_str()) != 0) {}
}

TEST_CASE("trigram postings find exactly the documents holding every trigram, across batches, merges, deletes and a reader")
{
    char tmpl[] = "/tmp/skl-search-XXXXXX";
    REQUIRE(::mkdtemp(tmpl));
    const std::string dir = std::string(tmpl) + "/g";
    auto s = std::make_shared<index_settings>();
    s->roles.words = std::vector<std::string>{"t"};
    s->roles.facets = std::vector<std::string>{"f"};
    s->roles.grams = {"t", "u"};
    std::string why;
    search_index::options o;
    o.dir = dir;
    o.sync = false;
    o.max_segments = 3;
    auto ix = search_index::create(o, std::string("id"), why);
    REQUIRE(ix);
    ix->adopt_settings(s);
    std::mt19937 rng(7);
    const std::string alphabet = "abcABC x";
    const auto text = [&](size_t n) {
        std::string t;
        for (size_t i = 0; i < n; ++i)
            t += alphabet[rng() % alphabet.size()];
        return t;
    };
    std::map<std::string, std::pair<std::string, std::string>> live;
    std::unique_ptr<search_index> reader;
    for (int round = 0; round < 40; ++round)
    {
        std::vector<std::string> docs;
        for (int k = 0; k < 5; ++k)
        {
            const std::string id = std::to_string(rng() % 60), t = text(rng() % 12), u = text(rng() % 12);
            live[id] = {t, u};
            docs.push_back("{\"id\":\"" + id + "\",\"t\":\"" + t + "\",\"u\":\"" + u + "\",\"f\":\"v" +
                           std::to_string(round % 3) + "\"}");
        }
        add(*ix, docs);
        if (round % 4 == 3)
        {
            const std::string gone = live.begin()->first;
            live.erase(gone);
            remove(*ix, gone);
        }
        if (auto m = ix->plan_merge())
        {
            REQUIRE(m->ok);
            ix->publish_merge(*m);
        }
        ix->collect();
        if (round == 5)
        {
            search_index::options r = o;
            r.reader = true;
            reader = search_index::open(r, why);
            REQUIRE_MESSAGE(reader, why);
            reader->adopt_settings(s);
        }
        if (reader)
            CHECK(reader->refresh(why));
        for (int k = 0; k < 30; ++k)
        {
            const std::string needle = text(1 + rng() % 5);
            std::vector<uint32_t> want_grams;
            grams_of(needle, want_grams);
            std::set<std::string> want;
            for (const auto& [id, tu] : live)
            {
                std::vector<uint32_t> have;
                grams_of(tu.first, have);
                grams_of(tu.second, have);
                std::sort(have.begin(), have.end());
                if (std::includes(have.begin(), have.end(), want_grams.begin(), want_grams.end()))
                    want.insert(id);
            }
            for (const search_index* x : {ix.get(), reader.get()})
            {
                if (!x)
                    continue;
                const view& vw = *x->current();
                std::set<std::string> got;
                for (const ordinal d : vw.with_grams(needle).to_vector())
                {
                    const jvalue doc = parse(std::string(vw.doc(d)));
                    got.insert(value_at(doc, "id")->s);
                }
                INFO(needle, " round ", round);
                CHECK(got == want);
            }
        }
    }
    // Words only of `t`, facet values only of `f`.
    add(*ix, {"{\"id\":\"w\",\"t\":\"alpha\",\"u\":\"bravo\",\"f\":\"v9\"}"});
    const view& vw = *ix->current();
    CHECK(ids(vw, q("alpha")) == v{"w"});
    CHECK(ids(vw, q("bravo")).empty());
    CHECK(vw.values_of("t").strings.empty());
    CHECK(!vw.values_of("f").strings.empty());
    if (std::system(("rm -rf " + std::string(tmpl)).c_str()) != 0) {}
}

TEST_CASE("run postings find exactly the documents whose fields hold a string of run bytes, across batches, merges, deletes and a reader")
{
    char tmpl[] = "/tmp/skl-search-XXXXXX";
    REQUIRE(::mkdtemp(tmpl));
    const std::string dir = std::string(tmpl) + "/r";
    auto s = std::make_shared<index_settings>();
    s->roles.words = std::vector<std::string>{"t"};
    s->roles.facets = std::vector<std::string>{};
    s->roles.runs = {"t", "u"};
    std::string why;
    search_index::options o;
    o.dir = dir;
    o.sync = false;
    o.max_segments = 3;
    auto ix = search_index::create(o, std::string("id"), why);
    REQUIRE(ix);
    ix->adopt_settings(s);
    std::mt19937 rng(11);
    // Run bytes of either case, two bytes of one code point, and bytes between runs.
    const std::vector<std::string> pieces{"a", "b", "c", "A", "B", "1", "\xc3\xa9", " ", "-", "."};
    const auto text = [&](size_t n, size_t kinds) {
        std::string t;
        for (size_t i = 0; i < n; ++i)
            t += pieces[rng() % kinds];
        return t;
    };
    const auto low = [](std::string x) {
        for (char& c : x)
            if (c >= 'A' && c <= 'Z')
                c = static_cast<char>(c + 32);
        return x;
    };
    std::map<std::string, std::pair<std::string, std::string>> live;
    std::unique_ptr<search_index> reader;
    for (int round = 0; round < 40; ++round)
    {
        std::vector<std::string> docs;
        for (int k = 0; k < 5; ++k)
        {
            const std::string id = std::to_string(rng() % 60), t = text(rng() % 14, pieces.size()),
                              u = text(rng() % 14, pieces.size());
            live[id] = {t, u};
            docs.push_back("{\"id\":\"" + id + "\",\"t\":\"" + t + "\",\"u\":\"" + u + "\"}");
        }
        add(*ix, docs);
        if (round % 4 == 3)
        {
            const std::string gone = live.begin()->first;
            live.erase(gone);
            remove(*ix, gone);
        }
        if (auto m = ix->plan_merge())
        {
            REQUIRE(m->ok);
            ix->publish_merge(*m);
        }
        ix->collect();
        if (round == 5)
        {
            search_index::options r = o;
            r.reader = true;
            reader = search_index::open(r, why);
            REQUIRE_MESSAGE(reader, why);
            reader->adopt_settings(s);
        }
        if (reader)
            CHECK(reader->refresh(why));
        for (int k = 0; k < 30; ++k)
        {
            // Run bytes only: the first seven pieces.
            const std::string needle = text(1 + rng() % 4, 7);
            const bool only_u = k % 3 == 0;
            std::set<std::string> want;
            for (const auto& [id, tu] : live)
                if ((!only_u && low(tu.first).find(low(needle)) != std::string::npos) ||
                    low(tu.second).find(low(needle)) != std::string::npos)
                    want.insert(id);
            for (const search_index* x : {ix.get(), reader.get()})
            {
                if (!x)
                    continue;
                const view& vw = *x->current();
                std::set<std::string> got;
                bitmap unsure;
                const std::vector<std::string> fields = only_u ? std::vector<std::string>{"u"}
                                                               : std::vector<std::string>{"t", "u"};
                for (const ordinal d : vw.with_runs(needle, fields, unsure).to_vector())
                {
                    const jvalue doc = parse(std::string(vw.doc(d)));
                    got.insert(value_at(doc, "id")->s);
                }
                INFO(needle, " round ", round, only_u ? " in u" : " in t and u");
                CHECK(unsure.empty());
                CHECK(got == want);
                // Without a separator in it, the parts' way finds what the runs' way finds.
                bitmap unsure_parts;
                CHECK(vw.with_run_parts(needle, fields, unsure_parts) == vw.with_runs(needle, fields, unsure));
            }
            // With separators between its run bytes, the parts' stretches find a superset: never one too few.
            const std::string spaced = text(2 + rng() % 5, pieces.size());
            std::set<std::string> want_spaced;
            for (const auto& [id, tu] : live)
                if ((!only_u && low(tu.first).find(low(spaced)) != std::string::npos) ||
                    low(tu.second).find(low(spaced)) != std::string::npos)
                    want_spaced.insert(id);
            for (const search_index* x : {ix.get(), reader.get()})
            {
                if (!x)
                    continue;
                const view& vw = *x->current();
                bitmap unsure;
                const std::vector<std::string> fields = only_u ? std::vector<std::string>{"u"}
                                                               : std::vector<std::string>{"t", "u"};
                bitmap found = vw.with_run_parts(spaced, fields, unsure);
                found |= unsure;
                std::set<std::string> got;
                for (const ordinal d : found.to_vector())
                    got.insert(value_at(parse(std::string(vw.doc(d))), "id")->s);
                INFO("spaced ", spaced, " round ", round);
                CHECK(std::includes(got.begin(), got.end(), want_spaced.begin(), want_spaced.end()));
            }
        }
    }
    // A segment made without run postings says its documents are unsure.
    auto plain = search_index::create(search_index::options{}, std::string("id"), why);
    REQUIRE(plain);
    add(*plain, {"{\"id\":\"p\",\"t\":\"abc\"}"});
    bitmap unsure;
    CHECK(plain->current()->with_runs("abc", {"t"}, unsure).empty());
    CHECK(unsure.size() == 1);
    if (std::system(("rm -rf " + std::string(tmpl)).c_str()) != 0) {}
}

namespace
{
// Restricted Damerau-Levenshtein (adjacent transpositions, each place edited once), the walk's distance.
uint32_t osa(const std::string& a, const std::string& b)
{
    std::vector<std::vector<uint32_t>> d(a.size() + 1, std::vector<uint32_t>(b.size() + 1));
    for (size_t i = 0; i <= a.size(); ++i)
        d[i][0] = static_cast<uint32_t>(i);
    for (size_t j = 0; j <= b.size(); ++j)
        d[0][j] = static_cast<uint32_t>(j);
    for (size_t i = 1; i <= a.size(); ++i)
        for (size_t j = 1; j <= b.size(); ++j)
        {
            d[i][j] = std::min({d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] == b[j - 1] ? 0u : 1u)});
            if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1])
                d[i][j] = std::min(d[i][j], d[i - 2][j - 2] + 1);
        }
    return d[a.size()][b.size()];
}
}   // namespace

TEST_CASE("the typo walk finds exactly the words a naive distance finds, as words and as prefixes, with either first-letter rule")
{
    // Small alphabets and short words, so that every query has neighbours at one and two edits.
    std::mt19937 rng(17);
    const std::string letters = "abcde";
    for (int dict = 0; dict < 12; ++dict)
    {
        std::set<std::string> words;
        while (words.size() < 300)
        {
            std::string w(1 + rng() % 8, 'a');
            for (char& ch : w)
                ch = letters[rng() % letters.size()];
            words.insert(w);
        }
        std::string why;
        auto ix = search_index::create({}, std::string("id"), why);
        std::vector<write_op> ops;
        int id = 0;
        for (const auto& w : words)
        {
            write_op op;
            const std::string doc = "{\"id\":" + std::to_string(id++) + ",\"t\":\"" + w + "\"}";
            REQUIRE(socketley::json::json_reader(doc, socketley::json::json_policy{8, true, false, false}).document(op.doc));
            ops.push_back(std::move(op));
        }
        staged_batch st = ix->stage(ops, std::nullopt);
        built_batch b = ix->build(st);
        ix->publish(st, b);
        const segment& seg = *ix->current()->segs.at(0);
        for (int qn = 0; qn < 40; ++qn)
        {
            std::string q(1 + rng() % 9, 'a');
            for (char& ch : q)
                ch = letters[rng() % letters.size()];
            const std::vector<uint32_t> a(q.begin(), q.end());
            for (const uint32_t max : {1u, 2u})
                for (const bool prefix : {false, true})
                    for (const bool first_spends : {true, false})
                    {
                        std::vector<std::pair<const std::string*, uint32_t>> got;
                        typo_walk_segment(seg, a, max, prefix, got, first_spends);
                        std::map<std::string, uint32_t> want, have;
                        for (const auto& w : seg.words)
                        {
                            uint32_t dist = osa(q, w);
                            if (prefix)
                                for (size_t k = 0; k <= w.size(); ++k)
                                    dist = std::min(dist, osa(q, w.substr(0, k)));
                            // Meilisearch's rule holds a word whose first letter differs to one edit fewer; Lucene's not.
                            const int64_t limit = !first_spends || w[0] == q[0] ? int64_t{max} : int64_t{max} - 1;
                            if (int64_t{dist} <= limit)
                                want[w] = dist;
                        }
                        for (const auto& [w, dist] : got)
                            have[*w] = dist;
                        CHECK_MESSAGE(have == want, "query " << q << " max " << max << " prefix " << prefix
                                                              << " first_spends " << first_spends);
                    }
        }
    }
}

TEST_CASE("a keystroke's typo words are the last keystroke's measured again: typo_distance against the walk")
{
    std::mt19937 rng(29);
    const std::string letters = "abcde";
    for (int dict = 0; dict < 8; ++dict)
    {
        std::set<std::string> words;
        while (words.size() < 300)
        {
            std::string w(1 + rng() % 9, 'a');
            for (char& ch : w)
                ch = letters[rng() % letters.size()];
            words.insert(w);
        }
        std::string why;
        auto ix = search_index::create({}, std::string("id"), why);
        std::vector<write_op> ops;
        int id = 0;
        for (const auto& w : words)
        {
            write_op op;
            const std::string doc = "{\"id\":" + std::to_string(id++) + ",\"t\":\"" + w + "\"}";
            REQUIRE(socketley::json::json_reader(doc, socketley::json::json_policy{8, true, false, false}).document(op.doc));
            ops.push_back(std::move(op));
        }
        staged_batch st = ix->stage(ops, std::nullopt);
        built_batch b = ix->build(st);
        ix->publish(st, b);
        const segment& seg = *ix->current()->segs.at(0);
        for (int qn = 0; qn < 40; ++qn)
        {
            std::string q(2 + rng() % 8, 'a');
            for (char& ch : q)
                ch = letters[rng() % letters.size()];
            const std::vector<uint32_t> a(q.begin(), q.end()), shorter(q.begin(), q.end() - 1);
            for (const uint32_t max : {1u, 2u})
                for (const bool prefix : {false, true})
                {
                    std::vector<std::pair<const std::string*, uint32_t>> walked;
                    typo_walk_segment(seg, a, max, prefix, walked);
                    std::map<std::string, uint32_t> want, each;
                    for (const auto& [w, d] : walked)
                        want[*w] = d;
                    // Every word measured alone gives what the walk gives.
                    for (const auto& w : seg.words)
                        if (const uint32_t d = typo_distance(a, w, max, prefix); d <= max)
                            each[w] = d;
                    CHECK_MESSAGE(each == want, "query " << q << " max " << max << " prefix " << prefix);
                    if (!prefix)
                        continue;
                    // And the last keystroke's words, measured again, are all of them.
                    std::vector<std::pair<const std::string*, uint32_t>> before;
                    typo_walk_segment(seg, shorter, max, true, before);
                    std::map<std::string, uint32_t> narrowed;
                    for (const auto& [w, d] : before)
                        if (const uint32_t nd = typo_distance(a, *w, max, true); nd <= max)
                            narrowed[*w] = nd;
                    CHECK_MESSAGE(narrowed == want, "query " << q << " max " << max);
                }
        }
    }
}

TEST_CASE("a damaged segment file is refused, never read past its end")
{
    std::vector<staged_doc> docs(1);
    docs[0].o = 0;
    docs[0].key = "1";
    docs[0].doc = parse(R"({"id":"1","t":"some words here","n":5,"_geo":{"lat":1,"lng":2}})");
    field_map f;
    text_cutter c;
    auto seg = build_segment(docs, {}, f, c);
    std::string bytes;
    seg->write(bytes);
    segment back;
    REQUIRE(segment::read(bytes, back));
    CHECK(back.words == seg->words);
    for (size_t cut = 0; cut + 1 < bytes.size(); cut += 7)
        CHECK_FALSE(segment::read(std::string_view(bytes).substr(0, cut), back));
    std::string bad = bytes;
    bad[bad.size() / 2] ^= 1;
    CHECK_FALSE(segment::read(bad, back));
}

TEST_CASE("a batch cut on several lanes makes the very segment one lane makes")
{
    // Fields that first come late (so a later run meets them first), facet values a run spells differently, nested
    // and array values, points, and roles that stem, split compounds, keep grams and runs.
    std::vector<staged_doc> docs;
    for (uint32_t i = 0; i < 700; ++i)
    {
        std::string d = R"({"id":")" + std::to_string(i) + R"(","t":"Hausboot number )" + std::to_string(i % 37) +
                        R"( running quickly over the Bootshaus","n":)" + std::to_string(i % 11) + R"(,"c":")" +
                        (i % 2 ? "Red" : "red") + R"(","tags":["a)" + std::to_string(i % 5) + R"(","b"])";
        if (i > 250)
            d += R"(,"late)" + std::to_string(i % 7) + R"(":"word)" + std::to_string(i % 13) + R"(")";
        if (i > 500)
            d += R"(,"nest":{"x":)" + std::to_string(i) + R"(,"y":"deep text"})";
        if (i % 3 == 0)
            d += R"(,"_geo":{"lat":1.5,"lng":)" + std::to_string(i % 90) + "}";
        d += "}";
        staged_doc sd;
        sd.o = 699 - i;
        sd.key = std::to_string(i);
        sd.doc = parse(d);
        docs.push_back(std::move(sd));
    }
    for (const bool rich : {false, true})
    {
        field_roles roles;
        if (rich)
        {
            roles.grams = {"t"};
            roles.runs = {"t", "late3"};
            roles.stem = "english";
            roles.decompound = true;
        }
        text_cutter c;
        auto one_docs = docs, many_docs = docs;
        field_map one_fields, many_fields;
        // An index that holds some fields already, others new to it.
        for (field_map* f : {&one_fields, &many_fields})
        {
            f->id("id");
            f->id("n");
        }
        auto one = build_segment(one_docs, {3, 1}, one_fields, c, &roles, {}, "id");
        socketley::parallel_batch lanes(4);
        auto many = build_segment(many_docs, {3, 1}, many_fields, c, &roles, {}, "id", &lanes);
        CHECK(one_fields.names() == many_fields.names());
        std::string a, b;
        one->write(a);
        many->write(b);
        CHECK_MESSAGE(a == b, "rich " << rich);
        CHECK(one->docs == many->docs);
        CHECK(one->keys == many->keys);
        CHECK(one->ordinals == many->ordinals);
    }
}

// The words and phrase nodes of run_query as they were before they merged sorted lists: every match a hash map
// entry.  Kept here as the reference the faster nodes must answer exactly as.
namespace reference
{

uint32_t field_len(const segment& s, size_t local, uint16_t fid)
{
    for (const uint32_t x : s.fields_of(local))
        if ((x >> 16) == fid)
            return x & 0xffff;
    return 0;
}

struct hit
{
    ordinal o;
    uint32_t tf;
    uint32_t len;
};

void postings_in(const view& v, std::string_view word, uint16_t fid, std::vector<hit>& out,
                 std::unordered_map<ordinal, std::vector<uint32_t>>* where)
{
    for (size_t si = 0; si < v.segs.size(); ++si)
    {
        const segment& s = *v.segs[si];
        const size_t w = s.first_word_at_or_after(word);
        if (w >= s.words.size() || s.words[w] != word)
            continue;
        const segment::posting pv = s.posting_of(w);
        for (size_t e = 0; e < pv.docs.size(); ++e)
        {
            const ordinal o = pv.docs[e];
            if (v.deleted[si]->contains(o) || !v.live.contains(o))
                continue;
            uint32_t tf = 0;
            for (const uint32_t* p = pv.pos_begin(e); p != pv.pos_end(e); ++p)
                if (pos_fid(*p) == fid)
                {
                    ++tf;
                    if (where)
                        (*where)[o].push_back(pos_at(*p));
                }
            if (!tf)
                continue;
            const int64_t l = s.local(o);
            out.push_back({o, tf, l < 0 ? 1u : std::max(1u, field_len(s, static_cast<size_t>(l), fid))});
        }
    }
}

double avg_len(const field_stats& stats, const std::string& field)
{
    const auto it = stats.fields.find(field);
    if (it == stats.fields.end() || !it->second.first)
        return 1.0;
    return std::max(1.0, static_cast<double>(it->second.second) / static_cast<double>(it->second.first));
}

std::map<ordinal, double> words(const view& v, const field_stats& stats, const query_node& q)
{
    std::vector<std::unordered_map<ordinal, double>> per_term(q.terms.size());
    bm25_stats bs;
    bs.docs = std::max<uint64_t>(stats.docs, 1);
    for (const auto& [name, fboost] : q.fields)
    {
        const int fid = v.fields->find(name);
        if (fid < 0)
            continue;
        bs.avg_len = avg_len(stats, name);
        for (size_t j = 0; j < q.terms.size(); ++j)
        {
            std::unordered_map<ordinal, double> best;
            for (const auto& [word, weight] : q.terms[j].words)
            {
                std::vector<hit> hits;
                postings_in(v, word, static_cast<uint16_t>(fid), hits, nullptr);
                if (hits.empty())
                    continue;
                const double idf = bm25_idf(bs.docs, hits.size());
                for (const hit& h : hits)
                {
                    double& b = best[h.o];
                    b = std::max(b, bm25_score(idf, h.tf, h.len, bs, {}) * fboost * weight);
                }
            }
            for (const auto& [o, s] : best)
            {
                double& t = per_term[j][o];
                t = q.sum_fields ? t + s : std::max(t, s);
            }
        }
    }
    std::unordered_map<ordinal, std::pair<size_t, double>> all;
    for (const auto& m : per_term)
        for (const auto& [o, s] : m)
        {
            auto& a = all[o];
            ++a.first;
            a.second += s;
        }
    std::map<ordinal, double> out;
    const size_t need = std::max<size_t>(1, std::min(q.need, q.terms.size()));
    for (const auto& [o, a] : all)
        if (a.first >= need)
            out[o] = a.second * q.boost;
    return out;
}

std::map<ordinal, double> phrase(const view& v, const field_stats& stats, const query_node& q)
{
    std::map<ordinal, double> scores;
    bm25_stats bs;
    bs.docs = std::max<uint64_t>(stats.docs, 1);
    for (const auto& [name, fboost] : q.fields)
    {
        const int fid = v.fields->find(name);
        if (fid < 0)
            continue;
        bs.avg_len = avg_len(stats, name);
        std::vector<std::unordered_map<ordinal, std::vector<uint32_t>>> where(q.terms.size());
        std::unordered_map<ordinal, uint32_t> lens;
        double idf = 0;
        for (size_t j = 0; j < q.terms.size(); ++j)
        {
            uint64_t df = 0;
            for (const auto& [word, weight] : q.terms[j].words)
            {
                std::vector<hit> hits;
                postings_in(v, word, static_cast<uint16_t>(fid), hits, &where[j]);
                df += hits.size();
                for (const hit& h : hits)
                    lens[h.o] = h.len;
            }
            idf += bm25_idf(bs.docs, std::max<uint64_t>(df, 1));
        }
        for (auto& [o, first] : where[0])
        {
            bool all = true;
            for (size_t j = 1; j < where.size() && all; ++j)
                all = where[j].count(o) != 0;
            if (!all)
                continue;
            for (auto& m : where)
                std::sort(m[o].begin(), m[o].end());
            uint32_t freq = 0;
            for (const uint32_t p0 : where[0][o])
            {
                uint32_t prev = p0;
                bool ok = true;
                for (size_t j = 1; j < where.size() && ok; ++j)
                {
                    const auto& ps = where[j][o];
                    const auto it = std::upper_bound(ps.begin(), ps.end(), prev);
                    if (it == ps.end())
                        ok = false;
                    else
                        prev = *it;
                }
                if (ok && prev - p0 - (where.size() - 1) <= q.slop)
                    ++freq;
            }
            if (!freq)
                continue;
            double& b = scores[o];
            b = std::max(b, bm25_score(idf, freq, lens[o], bs, {}) * fboost);
        }
    }
    for (auto& [o, s] : scores)
        s *= q.boost;
    return scores;
}

}   // namespace reference

TEST_CASE("a large batch built as several segments at once answers as the one segment the caller builds, reopened too")
{
    char tmpl[] = "/tmp/skl-search-XXXXXX";
    REQUIRE(::mkdtemp(tmpl));
    socketley::parallel_batch lanes(4);
    std::string why;
    search_index::options o;
    o.sync = false;
    o.max_segments = 64;
    o.dir = std::string(tmpl) + "/split";
    auto split = search_index::create(o, std::string("id"), why);
    REQUIRE(split);
    o.dir = std::string(tmpl) + "/one";
    auto one = search_index::create(o, std::string("id"), why);
    REQUIRE(one);
    const auto ops_of = [](int from, int to, int round, int gone_from, int gone_to) {
        std::vector<write_op> ops;
        for (int i = from; i < to; ++i)
        {
            write_op op;
            op.k = write_op::kind::replace;
            op.doc = parse("{\"id\":\"" + std::to_string(i) + "\",\"t\":\"w" + std::to_string(i % 97) + " r" +
                           std::to_string(round) + " common\",\"n\":" + std::to_string(i % 7) + "}");
            ops.push_back(std::move(op));
        }
        for (int i = gone_from; i < gone_to; ++i)
        {
            write_op op;
            op.k = write_op::kind::remove;
            op.key = std::to_string(i);
            ops.push_back(std::move(op));
        }
        return ops;
    };
    const auto write = [&](search_index& ix, std::vector<write_op> ops) {
        staged_batch st = ix.stage(ops, std::nullopt);
        REQUIRE(st.error.empty());
        built_batch b = ix.build(st, false, &ix == split.get() ? &lanes : nullptr);
        REQUIRE_MESSAGE(b.ok, b.error);
        ix.publish(st, b);
    };
    // The first batch meets every field first and is built as one; the second replaces 2000 documents, adds 1000 and
    // deletes 100 others, and is built in parts; the third replaces and deletes documents of the second's last part.
    for (search_index* ix : {split.get(), one.get()})
    {
        write(*ix, ops_of(0, 3000, 0, 0, 0));
        write(*ix, ops_of(1000, 4000, 1, 0, 100));
        write(*ix, ops_of(3500, 3600, 2, 3600, 3620));
    }
    CHECK(split->current()->segs.size() > one->current()->segs.size());
    const auto same = [&](const search_index& a, const search_index& b) {
        const view& va = *a.current();
        const view& vb = *b.current();
        CHECK(va.size() == 3880);
        CHECK(vb.size() == 3880);
        for (int i = 0; i < 4000; ++i)
        {
            const std::string id = std::to_string(i);
            const auto oa = va.find_key(id), ob = vb.find_key(id);
            REQUIRE(oa.has_value() == ob.has_value());
            CHECK(oa.has_value() == (i >= 100 && (i < 3600 || i >= 3620)));
            if (oa)
                CHECK(std::string(va.doc(*oa).text) == std::string(vb.doc(*ob).text));
        }
        for (const char* text : {"common", "r0", "r1", "r2", "w5", "w5 r1", "w96 common"})
            CHECK(ids(va, q(text)) == ids(vb, q(text)));
        CHECK(ids(va, q("r0")).size() == ids(vb, q("r0")).size());
    };
    same(*split, *one);
    split.reset();
    o.dir = std::string(tmpl) + "/split";
    auto again = search_index::open(o, why);
    REQUIRE_MESSAGE(again, why);
    same(*again, *one);
    if (std::system(("rm -rf " + std::string(tmpl)).c_str()) != 0) {}
}

TEST_CASE("words and phrases answer as the hash-map nodes did: the same documents, the same scores, over batches, "
          "replacements, deletes, merges and an index on disk")
{
    std::mt19937 rng(3);
    const std::vector<std::string> vocab = {"alpha", "beta", "gamma", "delta", "eps", "zeta", "eta", "theta", "iota",
                                            "kappa", "lam", "mu", "nu", "xi", "omi", "pi", "rho", "sig", "tau", "ups"};
    auto text = [&](size_t n) {
        std::string t;
        for (size_t i = 0; i < n; ++i)
            t += (i ? " " : "") + vocab[rng() % (i % 3 == 0 ? 6 : vocab.size())];
        return t;
    };
    char tmpl[] = "/tmp/skl-search-q-XXXXXX";
    REQUIRE(::mkdtemp(tmpl));
    size_t checked = 0, matched = 0;
    for (const bool disk : {false, true})
    {
        std::string why;
        search_index::options o;
        if (disk)
        {
            o.dir = std::string(tmpl) + "/i";
            o.sync = false;
            o.max_segments = 3;
        }
        auto ix = search_index::create(o, std::string("id"), why);
        REQUIRE(ix);
        for (int batch = 0; batch < 8; ++batch)
        {
            std::vector<std::string> docs;
            for (int i = 0; i < 300; ++i)
            {
                // ids repeat across batches, so later batches replace earlier documents
                const int id = static_cast<int>(rng() % 1500);
                docs.push_back("{\"id\":\"" + std::to_string(id) + "\",\"a\":\"" + text(1 + rng() % 25) + "\",\"b\":\"" +
                               text(1 + rng() % 8) + "\"}");
            }
            add(*ix, docs);
            for (int k = 0; k < 20; ++k)
                remove(*ix, std::to_string(rng() % 1500));
            if (auto m = ix->plan_merge())
            {
                REQUIRE(m->ok);
                ix->publish_merge(*m);
            }
            ix->collect();
        }
        if (disk)
        {
            ix.reset();
            ix = search_index::open(o, why);
            REQUIRE_MESSAGE(ix, why);
        }
        const auto vw = ix->current();
        const field_stats stats = collect_field_stats(*vw, {"a", "b"});
        for (int round = 0; round < 400; ++round)
        {
            query_node qn;
            const bool phrase = round % 3 == 2;
            qn.k = phrase ? query_node::kind::phrase : query_node::kind::words;
            qn.fields = round % 2 ? std::vector<std::pair<std::string, double>>{{"a", 1.0}, {"b", 2.0}}
                                  : std::vector<std::pair<std::string, double>>{{"a", 1.0}};
            qn.sum_fields = round % 5 == 1;
            qn.boost = round % 7 == 3 ? 1.5 : 1.0;
            const size_t nt = 1 + rng() % 3;
            for (size_t t = 0; t < nt; ++t)
            {
                query_node::term term;
                term.words.push_back({vocab[rng() % vocab.size()], 1.0});
                if (rng() % 3 == 0)
                    term.words.push_back({vocab[rng() % vocab.size()], 0.8});
                if (!phrase && rng() % 4 == 0)
                    term.words.push_back({vocab[rng() % vocab.size()], 0.5});
                qn.terms.push_back(std::move(term));
            }
            qn.need = 1 + rng() % nt;
            qn.slop = static_cast<uint32_t>(rng() % 3);
            CAPTURE(disk);
            CAPTURE(round);
            CAPTURE(phrase);
            CAPTURE(qn.fields.size());
            CAPTURE(qn.sum_fields);
            CAPTURE(qn.need);
            CAPTURE(nt);
            const auto want = phrase ? reference::phrase(*vw, stats, qn) : reference::words(*vw, stats, qn);
            const scored_docs got = run_query(*vw, qn, stats);
            std::vector<ordinal> got_docs;
            got.docs.each([&](uint32_t d) {
                got_docs.push_back(d);
                return true;
            });
            std::vector<ordinal> want_docs;
            for (const auto& [d, s] : want)
                want_docs.push_back(d);
            REQUIRE(got_docs == want_docs);
            // Asked for the documents alone (a count): the same documents, no score.
            const scored_docs plain = run_query(*vw, qn, stats, false);
            std::vector<ordinal> plain_docs;
            plain.docs.each([&](uint32_t d) {
                plain_docs.push_back(d);
                return true;
            });
            REQUIRE(plain_docs == want_docs);
            if (!phrase)
                CHECK(plain.score.empty());
            for (const auto& [d, s] : want)
            {
                const auto it = got.score.find(d);
                REQUIRE(it != got.score.end());
                CHECK(it->second == doctest::Approx(s).epsilon(1e-12));
            }
            ++checked;
            matched += want.size();
        }
    }
    CHECK(checked == 800);
    CHECK(matched > 10000);
    if (std::system(("rm -rf " + std::string(tmpl)).c_str()) != 0) {}
}

TEST_CASE("a view's field values are made once and kept with it: the next view sees the next writes, the first stays")
{
    auto s = std::make_shared<index_settings>();
    s->filterable = {{"color"}, {"n"}};
    auto ix = memory_index(s);
    add(*ix, {R"({"id":"1","color":"Red","n":1})", R"({"id":"2","color":"blue","n":2})"});
    const auto v1 = ix->current();
    const auto a = v1->values_ref("color");
    CHECK(a->strings == v{"blue", "red"});
    CHECK(v1->values_ref("color") == a);   // the same answer, not made again
    CHECK(v1->values_of("color").strings == a->strings);
    add(*ix, {R"({"id":"3","color":"green","n":3})"});
    remove(*ix, "1");
    const auto v2 = ix->current();
    CHECK(v2->values_ref("color")->strings == v{"blue", "green"});
    CHECK(v2->values_ref("n")->numbers == std::vector<double>{2, 3});
    CHECK(v1->values_ref("color")->strings == v{"blue", "red"});   // the first view is as it was
    // A copy of a view, which a writer turns into the next one, keeps nothing of what the first made.
    view c = *v1;
    CHECK(c.values_kept.made.empty());
    // Filters read them: equality and ranges answer for each view.
    filter_node f;
    filter_error err;
    REQUIRE(parse_filter("color = green OR n >= 2", f, err));
    CHECK(v2->filtered(f).size() == 2);
    CHECK(v1->filtered(f).size() == 1);
}

TEST_CASE("a whole merge leaves one segment and no deleted document's bytes, and a snapshot opens as the index")
{
    char tmpl[] = "/tmp/skl-search-XXXXXX";
    REQUIRE(::mkdtemp(tmpl));
    const std::string dir = std::string(tmpl) + "/i";
    std::string why;
    search_index::options o;
    o.dir = dir;
    o.sync = false;
    o.max_segments = 64;
    auto ix = search_index::create(o, std::string("id"), why);
    REQUIRE(ix);
    for (int i = 0; i < 6; ++i)
        add(*ix, {"{\"id\":\"" + std::to_string(i) + "\",\"t\":\"word" + std::to_string(i) + " common\"}"});
    add(*ix, {"{\"id\":\"9\",\"t\":\"qzxerasable common\"}"});
    remove(*ix, "9");
    // Under the bound nothing is merged as segments pile up; a whole merge takes them all.
    CHECK_FALSE(ix->plan_merge());
    CHECK(ix->current()->segs.size() >= 7);
    const auto holds = [&](const std::string& needle) {
        bool found = false;
        for (const auto& e : std::filesystem::directory_iterator(dir))
        {
            std::ifstream f(e.path(), std::ios::binary);
            const std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
            found = found || text.find(needle) != std::string::npos;
        }
        return found;
    };
    CHECK(holds("qzxerasable"));
    auto m = ix->plan_merge(true, true);
    REQUIRE(m);
    REQUIRE(m->ok);
    REQUIRE(ix->publish_merge(*m));
    // The merge's sources are let go before their files can be.
    m.reset();
    ix->collect();
    CHECK(ix->current()->segs.size() == 1);
    CHECK_FALSE(holds("qzxerasable"));
    CHECK(ids(*ix->current(), q("common")).size() == 6);
    // Nothing left to drop: a second whole merge has nothing to do.
    CHECK_FALSE(ix->plan_merge(true, true));

    // A snapshot of it opens as an equal index.
    const std::string snap = std::string(tmpl) + "/snap";
    REQUIRE_MESSAGE(ix->snapshot(snap, why), why);
    search_index::options so;
    so.dir = snap;
    auto copy = search_index::open(so, why);
    REQUIRE_MESSAGE(copy, why);
    CHECK(copy->current()->size() == ix->current()->size());
    CHECK(copy->current()->segs.size() == 1);
    // As the index answers (a typo away: word0 to word5), the exact one first.
    const auto found = ids(*copy->current(), q("word4 "));
    CHECK(found == ids(*ix->current(), q("word4 ")));
    REQUIRE_FALSE(found.empty());
    CHECK(found.front() == "4");
    CHECK(ids(*copy->current(), q("qzxerasable")).empty());
    if (std::system(("rm -rf " + std::string(tmpl)).c_str()) != 0) {}
}

TEST_CASE("a view's typo words are walked once and kept with it: asked again the same, a later view finds later words")
{
    auto ix = memory_index();
    add(*ix, {R"({"id":"1","t":"strawberry fields"})", R"({"id":"2","t":"strawbery jam"})"});
    const auto v1 = ix->current();
    CHECK(ids(*v1, q("strawberri")) == v{"1", "2"});
    CHECK(v1->typos_kept.made.size() >= 1);
    CHECK(ids(*v1, q("strawberri")) == v{"1", "2"});   // the kept walk answers as the first did
    add(*ix, {R"({"id":"3","t":"strawberrie tart"})"});
    const auto v2 = ix->current();
    CHECK(v2->typos_kept.made.empty());
    const auto got = ids(*v2, q("strawberri"));
    CHECK(std::find(got.begin(), got.end(), "3") != got.end());
    CHECK(ids(*v1, q("strawberri")) == v{"1", "2"});   // the first view still its own words
}

TEST_CASE("facets counted a candidate at a time from a field's column equal the counts a value at a time")
{
    // Many values (an author each among 300) and few candidates (a filter), so the column path is taken; and the same
    // facets over every document, so the bitmap path is taken: both against counts made here from the documents.
    std::mt19937 rng(6);
    auto s = std::make_shared<index_settings>();
    s->filterable = {{"author"}, {"tag"}, {"n"}};
    s->max_values_per_facet = 1000;
    auto ix = memory_index(s);
    std::map<int, std::pair<std::string, std::vector<std::string>>> docs;
    std::vector<std::string> batch;
    for (int i = 0; i < 600; ++i)
    {
        const std::string author = "a" + std::to_string(rng() % 300);
        std::vector<std::string> tags{"t" + std::to_string(rng() % 7), "t" + std::to_string(rng() % 7)};
        docs[i] = {author, tags};
        batch.push_back("{\"id\":\"" + std::to_string(i) + "\",\"author\":\"" + author + "\",\"tag\":[\"" + tags[0] +
                        "\",\"" + tags[1] + "\"],\"n\":" + std::to_string(i % 5) + "}");
    }
    add(*ix, batch);
    for (const std::string& f : {std::string("n = 3"), std::string("author = a7 OR author = a9 OR n = 1"), std::string()})
    {
        search_request r;
        r.facets = {"author", "tag"};
        if (!f.empty())
        {
            filter_node fn;
            filter_error fe;
            REQUIRE(parse_filter(f, fn, fe));
            r.filters.push_back(std::move(fn));
        }
        search_result res;
        search_error err;
        REQUIRE(run_search(*ix->current(), r, res, err, "t"));
        std::map<std::string, uint64_t> by_author, by_tag;
        for (const auto& [i, d] : docs)
        {
            const bool in = f.empty() || (f == "n = 3" ? i % 5 == 3 : (d.first == "a7" || d.first == "a9" || i % 5 == 1));
            if (!in)
                continue;
            ++by_author[d.first];
            std::set<std::string> once(d.second.begin(), d.second.end());
            for (const auto& t : once)
                ++by_tag[t];
        }
        REQUIRE(res.distribution.size() == 2);
        std::map<std::string, uint64_t> got_author(res.distribution[0].second.begin(), res.distribution[0].second.end());
        std::map<std::string, uint64_t> got_tag(res.distribution[1].second.begin(), res.distribution[1].second.end());
        CHECK(got_author == by_author);
        CHECK(got_tag == by_tag);
    }
}

TEST_CASE("a top-k search by block-max WAND (any word) or leapfrogging (every word) gives the best documents a whole "
          "search gives, with their scores and how many matched, and a word in two fields is searched whole")
{
    std::mt19937 rng(11);
    const std::vector<std::string> vocab = {"alpha", "beta", "gamma", "delta", "eps", "zeta", "eta", "theta", "iota",
                                            "kappa", "lam", "mu", "nu", "xi", "omi", "pi"};
    auto text = [&](size_t n) {
        std::string t;
        for (size_t i = 0; i < n; ++i)
            t += (i ? " " : "") + vocab[rng() % (i % 4 == 0 ? 4 : vocab.size())];
        return t;
    };
    char tmpl[] = "/tmp/skl-search-top-XXXXXX";
    REQUIRE(::mkdtemp(tmpl));
    size_t topped = 0;
    for (const bool disk : {false, true})
        for (const bool two_fields : {false, true})
            for (const bool churn : {false, true})
        {
            std::string why;
            search_index::options o;
            if (disk)
            {
                o.dir = std::string(tmpl) + (two_fields ? "/two" : "/one") + (churn ? "c" : "");
                o.sync = false;
                o.max_segments = 3;
            }
            auto ix = search_index::create(o, std::string("id"), why);
            REQUIRE(ix);
            int id = 0;
            for (int batch = 0; batch < 6; ++batch)
            {
                std::vector<std::string> docs;
                for (int i = 0; i < 400; ++i, ++id)
                    docs.push_back("{\"id\":\"" + std::to_string(id) + "\",\"a\":\"" + text(1 + rng() % 40) + "\"" +
                                   (two_fields ? ",\"b\":\"" + text(1 + rng() % 5) + "\"" : std::string()) + "}");
                add(*ix, docs);
                // Documents replaced and deleted, so segments hold entries that are no longer live.
                if (churn && id > 400)
                {
                    std::vector<std::string> again;
                    for (int i = 0; i < 60; ++i)
                        again.push_back("{\"id\":\"" + std::to_string(rng() % id) + "\",\"a\":\"" + text(1 + rng() % 40) + "\"}");
                    add(*ix, again);
                    for (int i = 0; i < 25; ++i)
                        remove(*ix, std::to_string(rng() % id));
                }
                if (auto m = ix->plan_merge())
                {
                    REQUIRE(m->ok);
                    ix->publish_merge(*m);
                }
                ix->collect();
            }
            if (disk)
            {
                ix.reset();
                ix = search_index::open(o, why);
                REQUIRE_MESSAGE(ix, why);
            }
            const auto vw = ix->current();
            const field_stats stats = collect_field_stats(*vw, {"a"});
            for (int round = 0; round < 200; ++round)
            {
                query_node qn;
                qn.k = query_node::kind::words;
                qn.fields = {{"a", round % 2 ? 1.0 : 2.0}};
                qn.boost = round % 5 == 1 ? 1.5 : 1.0;
                const size_t nt = 1 + rng() % 4;
                for (size_t t = 0; t < nt; ++t)
                {
                    query_node::term term;
                    term.words.push_back({vocab[rng() % vocab.size()], round % 3 ? 1.0 : 0.7});
                    qn.terms.push_back(std::move(term));
                }
                // Every third with every word needed, as Elasticsearch's operator and.
                if (round % 3 == 0 && nt > 1)
                    qn.need = nt;
                const size_t k = 1 + rng() % 20;
                CAPTURE(disk);
                CAPTURE(two_fields);
                CAPTURE(churn);
                CAPTURE(round);
                CAPTURE(qn.need);
                const scored_docs whole = run_query(*vw, qn, stats);
                std::vector<std::pair<double, ordinal>> want;
                for (const auto& [d, s] : whole.score)
                    want.push_back({s, d});
                std::sort(want.begin(), want.end(),
                          [](const auto& a, const auto& b) { return a.first != b.first ? a.first > b.first : a.second < b.second; });
                const scored_docs got = run_query_top(*vw, qn, stats, k);
                if (two_fields)
                {
                    // "a" and "b" share their words, so no segment holds one in "a" alone: the whole answer.
                    CHECK(got.matched == 0);
                    CHECK(got.docs.size() == whole.docs.size());
                    continue;
                }
                ++topped;
                REQUIRE(got.matched == whole.docs.size());
                REQUIRE(got.docs.size() == std::min(k, want.size()));
                // The same best k; a tie at the k-th place may be broken by another document of the same score.
                for (size_t i = 0; i < got.docs.size(); ++i)
                {
                    const auto it = got.score.find(want[i].second);
                    if (it == got.score.end())
                    {
                        CHECK(want[i].first == doctest::Approx(want[got.docs.size() - 1].first).epsilon(1e-12));
                        continue;
                    }
                    CHECK(it->second == doctest::Approx(want[i].first).epsilon(1e-12));
                }
            }
        }
    CHECK(topped == 800);
    if (std::system(("rm -rf " + std::string(tmpl)).c_str()) != 0) {}
}

TEST_CASE("a word's documents kept with the view are kept per fields searched: attributesToSearchOn answers its own")
{
    auto ix = memory_index();
    add(*ix, {R"({"id":"1","a":"other","b":"xylophone"})", R"({"id":"2","a":"xylophone","b":"other"})",
              R"({"id":"3","a":"xylophone","b":"xylophone"})"});
    const auto vw = ix->current();
    auto on = [&](std::vector<std::string> fields) {
        search_request r = q("xylophone");
        r.search_on = std::move(fields);
        auto got = ids(*vw, r);
        std::sort(got.begin(), got.end());
        return got;
    };
    for (int round = 0; round < 2; ++round)   // the second round answered from what the first kept
    {
        CHECK(on({}) == v{"1", "2", "3"});
        CHECK(on({"a"}) == v{"2", "3"});
        CHECK(on({"b"}) == v{"1", "3"});
    }
    CHECK(!vw->docs_kept.made.empty());
    add(*ix, {R"({"id":"4","b":"xylophone"})"});
    CHECK(ix->current()->docs_kept.made.empty());
    search_request r = q("xylophone");
    r.search_on = {"b"};
    auto got = ids(*ix->current(), r);
    std::sort(got.begin(), got.end());
    CHECK(got == v{"1", "3", "4"});
}

TEST_CASE("a word of many documents ranked for a few: their positions looked up in its entries rank as walked")
{
    // "common" in some 3,000 documents over two segments, "zebra" in three: the words bucket ranked holds three, so
    // the prefix "co"'s positions (a range: 120 more words under it) are found document by document in common's
    // entries, not by walking them all.
    auto ix = memory_index();
    std::vector<std::string> first, second;
    first.push_back(R"({"id":"b","t":"common zebra"})");
    for (int i = 0; i < 120; ++i)
        first.push_back(R"({"id":"w)" + std::to_string(i) + R"(","t":"cox)" + std::to_string(i) + R"("})");
    for (int i = 0; i < 1500; ++i)
        first.push_back(R"({"id":"f)" + std::to_string(i) + R"(","t":"common filler"})");
    for (int i = 1500; i < 3000; ++i)
    {
        if (i == 2200)
            second.push_back(R"({"id":"c","t":"zebra one two three four common"})");
        second.push_back(R"({"id":"f)" + std::to_string(i) + R"(","t":"filler common"})");
    }
    second.push_back(R"({"id":"a","t":"zebra common"})");
    add(*ix, first);
    add(*ix, second);
    for (int round = 0; round < 2; ++round)
    {
        // Near and in order, near the other way round, far.
        const auto got = ids(*ix->current(), q("zebra co"));
        REQUIRE(got.size() >= 3);
        CHECK(v(got.begin(), got.begin() + 3) == v{"a", "b", "c"});
        // The word as written, not a prefix, by the same lookups.
        const auto whole = ids(*ix->current(), q("zebra common "));
        REQUIRE(whole.size() >= 3);
        CHECK(v(whole.begin(), whole.begin() + 3) == v{"a", "b", "c"});
    }
}

TEST_CASE("a replaced document ranks by the positions of its new version, not those its older segment still holds")
{
    // Each word in 150 more documents alone: the two holding both are ranked by a lookup of each word's entries per
    // document, not by a table of the words' every entry.
    auto ix = memory_index();
    std::vector<std::string> first = {R"({"id":"a","t":"alpha one two three beta"})", R"({"id":"b","t":"alpha beta"})"};
    for (int i = 0; i < 150; ++i)
    {
        first.push_back(R"({"id":"x)" + std::to_string(i) + R"(","t":"alpha filler"})");
        first.push_back(R"({"id":"y)" + std::to_string(i) + R"(","t":"filler beta"})");
    }
    add(*ix, first);
    const auto top2 = [&] {
        const auto got = ids(*ix->current(), q("alpha beta"));
        return got.size() >= 2 ? v{got[0], got[1]} : got;
    };
    CHECK(top2() == v{"b", "a"});
    // The new versions in a second segment, the old ones deleted in the first: near and far change places.
    add(*ix, {R"({"id":"a","t":"alpha beta"})", R"({"id":"b","t":"alpha one two three beta"})"});
    CHECK(top2() == v{"a", "b"});
    // A third version of the far one, nearer than the near one's: from the third segment, not the second's.
    add(*ix, {R"({"id":"b","t":"beta alpha"})"});
    CHECK(top2() == v{"a", "b"});
    add(*ix, {R"({"id":"a","t":"alpha two three beta"})"});
    CHECK(top2() == v{"b", "a"});
}

TEST_CASE("a bucket of the first word alone ranks by the groups its segments keep as by every document's rank")
{
    // 150 words under "co" in title and body at many places, over two segments, one deleted and one replaced: the
    // query "co" ranks by the kept groups (attribute, then place), and the same query with details by each
    // document's own rank. Both orders, every document, are the same.
    auto s = std::make_shared<index_settings>();
    s->searchable = {"title", "body"};
    auto ix = memory_index(s);
    std::mt19937 rng(11);
    const auto text = [&](int n) {
        std::string t;
        for (int k = 0; k < n; ++k)
            // Now and then a word's split ("w 3" for "w3"), a typo's level for the word as typed.
            // And now and then the join of two ("w3w5" for "w3 w5"), another way through both.
            t += (rng() % 3 == 0    ? "co" + std::to_string(rng() % 150)
                  : rng() % 20 == 0 ? "w " + std::to_string(rng() % 40)
                  : rng() % 30 == 0 ? std::string("w3w5")
                                    : "w" + std::to_string(rng() % 40)) + " ";
        return t;
    };
    for (int batch = 0; batch < 2; ++batch)
    {
        std::vector<std::string> docs;
        for (int i = 0; i < 400; ++i)
            docs.push_back(R"({"id":")" + std::to_string(batch * 300 + i) + R"(","title":")" + text(1 + rng() % 4) +
                           R"(","body":")" + text(rng() % 30) + R"("})");
        add(*ix, docs);
    }
    remove(*ix, "5");
    add(*ix, {R"({"id":"7","title":"co","body":"co1"})"});
    // A late title of one word alone, among earlier ones starting with it: exactness puts it before them.
    add(*ix, {R"({"id":"e1","title":"w9","body":"w4 w5"})"});
    // And for two words: a title that starts with them, then later one that is them.
    add(*ix, {R"({"id":"e3","title":"w1 w2 w7","body":"w8"})"});
    add(*ix, {R"({"id":"e2","title":"w1 w2","body":"w8"})"});
    for (int round = 0; round < 2; ++round)
        // A short start alone; and a common word whose last words bucket holds it alone (no document holds the
        // second word, some do, a prefix), as a whole word and as one some documents have once replaced.  Then two
        // short words (no typo) alone in a bucket, the second a start (a range), a word as typed, or before a third.
        for (const std::string query : {"co", "c", "w3 zzz", "w3 co1", "w3 co", "co w5", "co1 w", "w3 c", "w3 w5 ",
                                        "w3 w5 co", "w12 co", "co w ", "w3 w5 c", "w3 w5 w7 ", "w1 w2 w3 c",
                                        "w9", "w9 zzz", "w1 w2 ", "w1 w2", "w1 w2 zzz"})
        {
            search_request fast = q(query);
            fast.limit = 1000;
            search_request each = fast;
            each.show_details = true;
            const auto a = ids(*ix->current(), fast);
            CHECK(!a.empty());
            CHECK(a == ids(*ix->current(), each));
            // And each hit's ranking score: the ranks and maxima the quick paths give each group are rank_of()'s.
            const auto scored = [&](search_request r) {
                r.show_score = true;
                search_result res;
                search_error err;
                REQUIRE(run_search(*ix->current(), r, res, err, "t"));
                std::vector<std::pair<std::string, double>> out;
                for (const auto& h : res.hits)
                    out.emplace_back(value_at(parse(h.json), "id")->s, h.score);
                return out;
            };
            CHECK(scored(fast) == scored(each));
        }
}

TEST_CASE("a phrase of two words finds exactly the documents where the second follows the first in one field")
{
    // Two common words in most documents, over three segments with a deletion and a replacement: a quoted phrase of
    // two finds the documents where the second stands right after the first in the same field -- checked against the
    // texts themselves, since a split's documents are read the same way with details and without.
    auto s = std::make_shared<index_settings>();
    s->searchable = {"title", "body"};
    auto ix = memory_index(s);
    std::mt19937 rng(29);
    const std::vector<std::string> vocab = {"the", "a", "of", "and", "an", "at", "is", "it", "to", "in"};
    std::map<std::string, std::pair<std::vector<std::string>, std::vector<std::string>>> texts;
    const auto words = [&](int n) {
        std::vector<std::string> w;
        for (int k = 0; k < n; ++k)
            w.push_back(vocab[rng() % vocab.size()]);
        return w;
    };
    const auto join = [](const std::vector<std::string>& w) {
        std::string out;
        for (const auto& x : w)
            out += x + " ";
        return out;
    };
    for (int batch = 0; batch < 3; ++batch)
    {
        std::vector<std::string> docs;
        for (int i = 0; i < 700; ++i)
        {
            const std::string id = std::to_string(batch * 500 + i);
            auto t = words(1 + static_cast<int>(rng() % 4)), b = words(static_cast<int>(rng() % 15));
            texts[id] = {t, b};
            docs.push_back(R"({"id":")" + id + R"(","title":")" + join(t) + R"(","body":")" + join(b) + R"("})");
        }
        add(*ix, docs);
    }
    remove(*ix, "7");
    texts.erase("7");
    const auto follows = [](const std::vector<std::string>& f, const std::string& x, const std::string& y) {
        for (size_t k = 0; k + 1 < f.size(); ++k)
            if (f[k] == x && f[k + 1] == y)
                return true;
        return false;
    };
    for (const auto& [x, y] : std::vector<std::pair<std::string, std::string>>{{"the", "a"}, {"a", "the"}, {"of", "the"},
                                                                               {"in", "it"}, {"to", "to"}})
    {
        std::set<std::string> want;
        for (const auto& [id, tb] : texts)
            if (follows(tb.first, x, y) || follows(tb.second, x, y))
                want.insert(id);
        search_request r = q("\"" + x + " " + y + "\"");
        r.limit = 5000;
        const auto got = ids(*ix->current(), r);
        CHECK(std::set<std::string>(got.begin(), got.end()) == want);
        CHECK(got.size() == want.size());
    }
}

TEST_CASE("a short start's summary holds every document under it and the least place of each field, as its postings do")
{
    // The summary of a start (per document under it, the least place in each field) is what a range's documents
    // and its rank groups are read from, by the ranking with details too -- so a summary that drops a document or
    // a field is the same wrong answer both ways, and is checked here against the postings themselves.
    auto s = std::make_shared<index_settings>();
    s->searchable = {"title", "body", "tags"};
    auto ix = memory_index(s);
    std::mt19937 rng(17);
    const auto word = [&] {
        static const char* starts[] = {"c", "ca", "co", "cr", "d"};
        return std::string(starts[rng() % 5]) + std::to_string(rng() % 300);
    };
    for (int batch = 0; batch < 3; ++batch)
    {
        std::vector<std::string> docs;
        for (int i = 0; i < 500; ++i)
        {
            std::string t, b, g;
            for (int k = 0; k < 1 + static_cast<int>(rng() % 3); ++k) t += word() + " ";
            for (int k = 0; k < static_cast<int>(rng() % 25); ++k) b += word() + " ";
            for (int k = 0; k < static_cast<int>(rng() % 3); ++k) g += word() + " ";
            docs.push_back(R"({"id":")" + std::to_string(batch * 1000 + i) + R"(","title":")" + t + R"(","body":")" + b +
                           R"(","tags":")" + g + R"("})");
        }
        add(*ix, docs);
    }
    const auto v = ix->current();
    size_t checked = 0;
    for (const auto& seg : v->segs)
        for (const std::string start : {"c", "ca", "co", "cr", "d"})
        {
            // The postings' own answer: per document under the start, the least place of each field.
            std::map<ordinal, std::map<uint16_t, uint32_t>> want;
            for (size_t k = 0; k < seg->words.size(); ++k)
            {
                const std::string& w = seg->words[k];
                if (w.size() <= start.size() || w.compare(0, start.size(), start) != 0)
                    continue;
                const segment::posting pv = seg->posting_of(k);
                for (size_t e = 0; e < pv.docs.size(); ++e)
                    for (const uint32_t* p = pv.pos_begin(e); p != pv.pos_end(e); ++p)
                    {
                        auto& least = want[pv.docs[e]];
                        const auto it = least.find(pos_fid(*p));
                        if (it == least.end() || *p < it->second)
                            least[pos_fid(*p)] = *p;
                    }
            }
            const segment::prefix_summary* sum = seg->prefix_of(start);
            if (!sum)
                continue;   // fewer than 100 words under it in this segment
            ++checked;
            std::map<ordinal, std::map<uint16_t, uint32_t>> got;
            REQUIRE(sum->off.size() == sum->docs.size() + 1);
            for (size_t k = 0; k < sum->docs.size(); ++k)
            {
                if (k)
                    CHECK(sum->docs[k - 1] < sum->docs[k]);
                for (uint32_t x = sum->off[k]; x < sum->off[k + 1]; ++x)
                {
                    if (x > sum->off[k])
                        CHECK(pos_fid(sum->least[x - 1]) < pos_fid(sum->least[x]));
                    got[sum->docs[k]][pos_fid(sum->least[x])] = sum->least[x];
                }
            }
            CHECK(got == want);
        }
    CHECK(checked >= 3);
}

TEST_CASE("a rare word before a short start: its pair groups looked up in the common words' entries, ranked as one by one")
{
    // "and", "apple" and "are" in every document, "zebra" in a few of them at every distance from them: a pair of
    // "zebra" onto the range "a" looks each zebra document up in the common words' entries instead of walking them,
    // and ranks as each document's own rank does (with details).
    auto s = std::make_shared<index_settings>();
    s->searchable = {"title", "body"};
    auto ix = memory_index(s);
    std::mt19937 rng(5);
    const std::vector<std::string> filler = {"one", "two", "three", "four", "five", "six"};
    for (int batch = 0; batch < 2; ++batch)
    {
        std::vector<std::string> docs;
        for (int i = 0; i < 1500; ++i)
        {
            std::string body;
            const int zebra_at = i % 37 == 0 ? static_cast<int>(rng() % 12) : -1;
            for (int k = 0; k < 12; ++k)
            {
                if (k == zebra_at)
                    body += "zebra ";
                body += (k % 4 == 0 ? "and" : k % 4 == 1 ? "apple" : k % 4 == 2 ? "are" : filler[rng() % filler.size()]) + std::string(" ");
            }
            docs.push_back(R"({"id":")" + std::to_string(batch * 2000 + i) + R"(","title":")" + filler[rng() % filler.size()] +
                           R"(","body":")" + body + R"("})");
        }
        add(*ix, docs);
    }
    remove(*ix, "37");
    for (const std::string query : {"zebra a", "zebra ap", "zebra and", "two zebra a"})
    {
        search_request fast = q(query);
        fast.limit = 1000;
        search_request each = fast;
        each.show_details = true;
        const auto a = ids(*ix->current(), fast);
        CHECK(!a.empty());
        CHECK(a == ids(*ix->current(), each));
        const auto scored = [&](search_request r) {
            r.show_score = true;
            search_result res;
            search_error err;
            REQUIRE(run_search(*ix->current(), r, res, err, "t"));
            std::vector<std::pair<std::string, double>> out;
            for (const auto& h : res.hits)
                out.emplace_back(value_at(parse(h.json), "id")->s, h.score);
            return out;
        };
        CHECK(scored(fast) == scored(each));
    }
}

TEST_CASE("documents at a typo level of the terms rank by their words' kept groups as by every document's rank")
{
    // Words of five letters and more, each with neighbours one edit away ("where", "were", "here"; "played",
    // "placed"), in title and body over two segments, one document deleted and one replaced: a query of typos
    // ("wehre plaed") ranks its typo levels by the groups each word's segments keep, and the same query with details
    // by each document's own rank; and a word alone at its typo levels.  Both orders and every hit's score are the same.
    auto s = std::make_shared<index_settings>();
    s->searchable = {"title", "body"};
    auto ix = memory_index(s);
    std::mt19937 rng(23);
    const std::vector<std::string> vocab = {"where", "were", "here", "three", "played", "placed", "plaid", "plated",
                                            "river", "rivers", "house", "horse", "music", "is", "who", "of", "the",
                                            // Words whose typo has a split into two words ("meanin" -> "mean in").
                                            "mean", "in", "meaning", "into", "to", "po", "ring", "poring", "pouring"};
    const auto text = [&](int n) {
        std::string t;
        for (int k = 0; k < n; ++k)
            t += vocab[rng() % vocab.size()] + " ";
        return t;
    };
    // Enough documents that a typo level's set reaches the 512 below which documents are ranked one by one.
    for (int batch = 0; batch < 3; ++batch)
    {
        std::vector<std::string> docs;
        for (int i = 0; i < 1200; ++i)
            docs.push_back(R"({"id":")" + std::to_string(batch * 1000 + i) + R"(","title":")" + text(1 + rng() % 4) +
                           R"(","body":")" + text(rng() % 20) + R"("})");
        add(*ix, docs);
    }
    remove(*ix, "5");
    add(*ix, {R"({"id":"7","title":"were played","body":"river"})"});
    // (A typo takes five letters: "rivres" for "rivers", "huose" for "house".)
    for (const std::string query : {"wehre plaed", "who plaed", "wehre is", "whree music", "wehre plaed rivres",
                                    "plaed wehre", "wehre rivres huose", "were plaed", "wehre played",
                                    "huose rivres musik", "wehre plaed rivres huose", "wehre pl", "rivres ho",
                                    // A word alone at its typo levels, and a start of one.
                                    "wehre", "plaed", "huose", "rivres", "playe", "musik",
                                    // A typo level holding a split ("mean in", "po ring"), alone and among others.
                                    "meanin of poring", "meanin", "porng", "wehre meanin", "meanin rivres", "intoo the"})
    {
        search_request fast = q(query);
        fast.limit = 1000;
        search_request each = fast;
        each.show_details = true;
        const auto a = ids(*ix->current(), fast);
        CHECK(!a.empty());
        CHECK(a == ids(*ix->current(), each));
        const auto scored = [&](search_request r) {
            r.show_score = true;
            search_result res;
            search_error err;
            REQUIRE(run_search(*ix->current(), r, res, err, "t"));
            std::vector<std::pair<std::string, double>> out;
            for (const auto& h : res.hits)
                out.emplace_back(value_at(parse(h.json), "id")->s, h.score);
            return out;
        };
        CHECK(scored(fast) == scored(each));
    }
}

TEST_CASE("the ranked hits of words with a common word: each in its words bucket, in rule order, the same page by "
          "page, without details as with, run again on the thread, on another thread and through a small cache")
{
    // Three-letter words: no word has a typo (that takes five letters), no two joined make a word or a word's prefix,
    // so a document's words bucket is the largest k such that it holds the query's first k terms, the last of all n
    // terms as a prefix.  "the" is in nine documents of ten, as the common words of the W3 queries are.
    const std::vector<std::string> vocab = {"the", "abc", "abd", "bcd", "cde", "def", "efg", "fgh", "ghi", "hij",
                                            "ijk", "jkl", "klm", "lmn", "mno", "nop", "opq", "pqr", "qrs", "rst"};
    std::mt19937 rng(41);
    char tmpl[] = "/tmp/skl-search-rank-XXXXXX";
    REQUIRE(::mkdtemp(tmpl));
    size_t checked = 0, ranked = 0;
    for (const bool disk : {false, true})
    {
        std::string why;
        search_index::options o;
        if (disk)
        {
            o.dir = std::string(tmpl) + "/i";
            o.sync = false;
            o.max_segments = 4;
        }
        auto ix = search_index::create(o, std::string("id"), why);
        REQUIRE(ix);
        std::map<std::string, std::vector<std::string>> live;   // id -> its words, both fields
        for (int batch = 0; batch < 6; ++batch)
        {
            std::vector<std::string> docs;
            for (int i = 0; i < 400; ++i)
            {
                const std::string id = std::to_string(rng() % 1800);
                std::vector<std::string> words;
                std::string a, b;
                const size_t na = 2 + rng() % 12, nb = rng() % 4;
                for (size_t k = 0; k < na + nb; ++k)
                {
                    const std::string& w = (rng() % 10 < 3) ? vocab[0] : vocab[1 + rng() % (vocab.size() - 1)];
                    words.push_back(w);
                    std::string& f = k < na ? a : b;
                    f += (f.empty() ? "" : " ") + w;
                }
                if (rng() % 10 != 0 && std::find(words.begin(), words.end(), "the") == words.end())
                {
                    words.push_back("the");
                    a += " the";
                }
                docs.push_back("{\"id\":\"" + id + "\",\"a\":\"" + a + "\",\"b\":\"" + b + "\"}");
                live[id] = words;
            }
            add(*ix, docs);
            for (int k = 0; k < 25; ++k)
            {
                const std::string id = std::to_string(rng() % 1800);
                remove(*ix, id);
                live.erase(id);
            }
            if (batch % 2 == 1)
                if (auto m = ix->plan_merge())
                {
                    REQUIRE(m->ok);
                    ix->publish_merge(*m);
                }
            ix->collect();
        }
        const auto vw = ix->current();
        // The words bucket of a document for terms t: the largest k whose first k terms it holds; 0 is none.
        const auto bucket_of = [](const std::vector<std::string>& words, const std::vector<std::string>& t) {
            const auto holds = [&](const std::string& term, bool prefix) {
                for (const auto& w : words)
                    if (prefix ? w.compare(0, term.size(), term) == 0 : w == term)
                        return true;
                return false;
            };
            for (size_t k = t.size(); k > 0; --k)
            {
                bool all = true;
                for (size_t i = 0; i < k && all; ++i)
                    all = holds(t[i], k == t.size() && i + 1 == t.size());
                if (all)
                    return k;
            }
            return size_t{0};
        };
        struct answer
        {
            uint64_t total;
            std::vector<std::string> ids;
            std::vector<std::vector<std::pair<uint64_t, uint64_t>>> parts;
        };
        // With details every document is ranked rule by rule; without, the search takes its quicker ways (the words
        // buckets in turn, a typo level at a time, kept groups, stopping at a full page) and must answer the same.
        const auto ask = [&](const std::string& text, size_t offset, size_t limit, bool details = false) {
            search_request r = q(text);
            r.offset = offset;
            r.limit = limit;
            r.show_details = details;
            search_result res;
            search_error err;
            REQUIRE(run_search(*vw, r, res, err, "t"));
            answer a{res.total, {}, {}};
            for (const auto& h : res.hits)
            {
                a.ids.push_back(value_at(parse(h.json), "id")->s);
                std::vector<std::pair<uint64_t, uint64_t>> ps;
                for (const auto& p : h.parts)
                    ps.emplace_back(p.rank, p.max_rank);
                a.parts.push_back(std::move(ps));
            }
            return a;
        };
        for (int round = 0; round < 120; ++round)
        {
            // "the" first, then rare words; now and then a typed prefix as the last word, or "the" alone.
            std::vector<std::string> t;
            const size_t n = round % 10 == 0 ? 1 : 1 + rng() % 3;
            if (round % 10 == 0 || rng() % 4 != 0)
                t.push_back("the");
            while (t.size() < n)
            {
                const std::string& w = vocab[1 + rng() % (vocab.size() - 1)];
                if (std::find(t.begin(), t.end(), w) == t.end())
                    t.push_back(w);
            }
            if (t.size() > 1 && rng() % 3 == 0)
                t.back() = t.back().substr(0, 2);
            std::string text;
            for (const auto& w : t)
                text += (text.empty() ? "" : " ") + w;
            CAPTURE(disk);
            CAPTURE(text);
            const answer all = ask(text, 0, 2000, true);
            const answer quick = ask(text, 0, 2000);
            CHECK(quick.total == all.total);
            CHECK(quick.ids == all.ids);
            // The total: every live document in some words bucket.
            size_t want_total = 0;
            for (const auto& [id, words] : live)
                want_total += bucket_of(words, t) > 0;
            CHECK(all.total == want_total);
            REQUIRE(all.ids.size() == std::min<size_t>(want_total, 1000));
            for (size_t i = 0; i < all.ids.size(); ++i)
            {
                REQUIRE(!all.parts[i].empty());
                // The words rule first: its rank is the document's bucket, of all the query's terms.
                CHECK(all.parts[i][0].first == bucket_of(live.at(all.ids[i]), t));
                CHECK(all.parts[i][0].second == t.size());
                // Rule after rule, no hit ranks above the one before it.
                if (i > 0)
                {
                    const auto& x = all.parts[i - 1];
                    const auto& y = all.parts[i];
                    for (size_t r = 0; r < std::min(x.size(), y.size()); ++r)
                    {
                        const double a = static_cast<double>(x[r].first) * static_cast<double>(y[r].second),
                                     b = static_cast<double>(y[r].first) * static_cast<double>(x[r].second);
                        if (a != b)
                        {
                            CHECK(a > b);
                            break;
                        }
                    }
                }
            }
            // Page by page (the search stops when a page is full): the same hits in the same order.
            std::vector<std::string> paged;
            for (size_t off = 0; off < std::min<size_t>(all.ids.size(), 120); off += 7)
            {
                const answer p = ask(text, off, 7);
                CHECK(p.total == all.total);
                paged.insert(paged.end(), p.ids.begin(), p.ids.end());
            }
            paged.resize(std::min(paged.size(), all.ids.size()));
            CHECK(paged == std::vector<std::string>(all.ids.begin(), all.ids.begin() + paged.size()));
            // Again on this thread after another search (its per-document arrays reused), and on a new thread.
            ask("abc def ghi", 0, 50);
            const answer again = ask(text, 0, 2000, true);
            CHECK(again.ids == all.ids);
            CHECK(again.parts == all.parts);
            CHECK(ask(text, 0, 2000).ids == all.ids);
            answer other;
            std::thread th([&] {
                search_request r = q(text);
                r.limit = 2000;
                search_result res;
                search_error err;
                if (run_search(*vw, r, res, err, "t"))
                    for (const auto& h : res.hits)
                        other.ids.push_back(value_at(parse(h.json), "id")->s);
            });
            th.join();
            CHECK(other.ids == all.ids);
            // Through a cache of a few pages (evicting all the time) on an index on disk: the same answer.
            if (disk && round % 4 == 0)
            {
                set_doc_cache_bytes(64 * 1024);
                const answer small = ask(text, 0, 2000, true), small_quick = ask(text, 0, 2000);
                set_doc_cache_bytes(64u << 20);
                CHECK(small.ids == all.ids);
                CHECK(small.parts == all.parts);
                CHECK(small_quick.ids == all.ids);
            }
            ++checked;
            ranked += all.ids.size();
        }
    }
    CHECK(checked == 240);
    CHECK(ranked > 50000);
    if (std::system(("rm -rf " + std::string(tmpl)).c_str()) != 0) {}
}

TEST_CASE("a prefix over more than 65,536 documents ranks each by its own positions, past ordinal 65,535 too")
{
    // A prefix's words' positions in every candidate are a table grouped by document, 16 bits of the ordinal at a
    // time, then looked up by document.  "zeta" next to a "pre" word in one document past 65,535, two apart in one
    // near the start, nine apart in every other: near before far, whatever the ordinal.  The near pair stands last in
    // its field, so only proximity puts it first: by the words' places alone it would come last.
    auto ix = memory_index();
    std::vector<std::string> docs;
    for (int i = 0; i < 70000; ++i)
    {
        const char* t = i == 69000 ? "one two three four five six seven eight zeta prefb"
                        : i == 100 ? "zeta one prefa"
                                   : "zeta one two three four five six seven eight prefa";
        docs.push_back(R"({"id":"d)" + std::to_string(i) + R"(","t":")" + t + R"("})");
    }
    add(*ix, docs);
    const auto got = ids(*ix->current(), q("zeta pre"));
    REQUIRE(got.size() >= 3);
    CHECK(v(got.begin(), got.begin() + 3) == v{"d69000", "d100", "d0"});
}

TEST_CASE("a phrase is found in one field, never across the end of one field and the start of the next")
{
    // "new" at the last place a field holds (65,535), "york" first in the next field: their places differ by one as
    // a phrase's words do, in two fields.  The documents holding both are few against the words' entries, so they
    // are read a document at a time.
    auto ix = memory_index();
    std::string full;
    for (int i = 0; i < 65535; ++i)
        full += "f ";
    full += "new";
    std::vector<std::string> docs = {R"({"id":"1","a":")" + full + R"(","b":"york"})", R"({"id":"2","a":"new york"})"};
    for (int i = 0; i < 20; ++i)
    {
        docs.push_back(R"({"id":"n)" + std::to_string(i) + R"(","a":"new"})");
        docs.push_back(R"({"id":"y)" + std::to_string(i) + R"(","b":"york"})");
    }
    add(*ix, docs);
    CHECK(ids(*ix->current(), q("\"new york\"")) == v{"2"});
    // The last place is kept: the phrase that ends there is found.
    CHECK(ids(*ix->current(), q("\"f new\"")) == v{"1"});
}

TEST_CASE("live fields: a change flips a document's value without a new view, a search sees one state throughout")
{
    auto s = std::make_shared<index_settings>();
    s->filterable = {{"online"}, {"t"}};
    s->roles.live = {"online"};
    auto ix = memory_index(s);
    add(*ix, {R"({"id":"a","t":"x","online":true})", R"({"id":"b","t":"x"})", R"({"id":"c","t":"x","online":false})"});
    const auto where = [&](const std::string& text) {
        search_request r = q("");
        r.limit = 100;
        filter_node n;
        filter_error e;
        REQUIRE_MESSAGE(parse_filter(text, n, e), e.message);
        r.filters.push_back(n);
        auto got = ids(*ix->current(), r);
        std::sort(got.begin(), got.end());
        return got;
    };
    // The documents' own values seed the live field.
    CHECK(where("online = true") == v{"a"});
    CHECK(where("online = false") == v{"c"});
    CHECK(where("online EXISTS") == v{"a", "c"});

    // 1,000 changes leave the view the same object while the filters follow them.
    const view* before = ix->current().get();
    for (int i = 0; i < 1000; ++i)
    {
        const bool on = i % 2 == 0;
        CHECK(ix->set_live({{"b", "online", std::string(on ? "true" : "false")}, {"a", "online", std::string(on ? "false" : "true")}}) == 2);
    }
    CHECK(ix->current().get() == before);
    CHECK(where("online = true") == v{"a"});
    CHECK(where("online = false") == v{"b", "c"});
    // A value taken away, an unknown key or field changes nothing else.
    CHECK(ix->set_live({{"c", "online", std::nullopt}, {"zz", "online", std::string("true")}, {"a", "t", std::string("y")}}) == 1);
    CHECK(where("online EXISTS") == v{"a", "b"});
    CHECK(ix->current().get() == before);

    // A search holds the state it began with: a change while its scope stands is not seen by it.
    {
        const auto view_now = ix->current();
        const live_scope scope(*view_now);
        ix->set_live({{"b", "online", std::string("true")}});
        const auto vals = view_now->values_ref("online");
        const auto t = std::find(vals->strings.begin(), vals->strings.end(), "true");
        REQUIRE(t != vals->strings.end());
        CHECK_FALSE(vals->string_docs[static_cast<size_t>(t - vals->strings.begin())].contains(*view_now->find_key("b")));
    }
    CHECK(where("online = true") == v{"a", "b"});

    // A live field is its source's: a document written again keeps its value whatever its text says; a new one takes
    // its text's; a deleted one loses it.
    add(*ix, {R"({"id":"a","t":"z"})", R"({"id":"b","t":"z","online":false})"});
    CHECK(where("online = true") == v{"a", "b"});
    CHECK(where("online = false").empty());
    remove(*ix, "a");
    add(*ix, {R"({"id":"d","t":"x"})", R"({"id":"e","t":"x","online":false})"});
    CHECK(where("online EXISTS") == v{"b", "e"});
    CHECK(where("online = false") == v{"e"});
    // Facets count the live values.
    search_request r = q("");
    r.facets = {"online"};
    search_result res;
    search_error err;
    REQUIRE(run_search(*ix->current(), r, res, err, "t"));
    REQUIRE(res.distribution.size() == 1);
    std::map<std::string, uint64_t> counts;
    for (const auto& [value, n] : res.distribution[0].second)
        if (n)
            counts[value] = n;
    CHECK(counts == (std::map<std::string, uint64_t>{{"false", 1}, {"true", 1}}));
}

TEST_CASE("segments past the bound are merged though no two neighbours are of like size")
{
    // One of 100 documents, then 1, 8, 1: no run whose largest is at most four times its smallest.
    std::string why;
    search_index::options o;
    o.max_segments = 3;
    auto ix = search_index::create(o, std::string("id"), why);
    REQUIRE(ix);
    int next = 0;
    for (const int n : {100, 1, 8, 1})
    {
        std::vector<std::string> docs;
        for (int i = 0; i < n; ++i, ++next)
            docs.push_back("{\"id\":\"" + std::to_string(next) + "\",\"t\":\"k" + std::to_string(next) + " common\"}");
        add(*ix, docs);
    }
    REQUIRE(ix->current()->segs.size() == 4);
    auto m = ix->plan_merge();
    REQUIRE(m);
    REQUIRE(m->ok);
    // The cheapest run: the small ones, never the hundred.
    CHECK(m->sources.size() >= 2);
    for (const auto& src : m->sources)
        CHECK(src->size() < 100);
    ix->publish_merge(*m);
    CHECK(ix->current()->segs.size() <= 3);
    CHECK(ix->current()->size() == 110);
    CHECK(ids(*ix->current(), q("k105 ")) == v{"105"});
}
