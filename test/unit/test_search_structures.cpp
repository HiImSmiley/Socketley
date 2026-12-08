#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "../../socketley/shared/json/json_doc.h"
#include "../../socketley/shared/search/block_cache.h"
#include "../../socketley/shared/search/bm25.h"
#include "../../socketley/shared/search/cjk_dict.h"
#include "../../socketley/shared/search/dates.h"
#include "../../socketley/shared/search/embedder.h"
#include "../../socketley/shared/search/fst.h"
#include "../../socketley/shared/search/paged_array.h"
#include "../../socketley/shared/search/postings.h"
#include "../../socketley/shared/search/segment.h"
#include "../../socketley/shared/util/crc.h"

#include <pthread.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <fstream>
#include <map>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace socketley::search;

namespace
{

std::string temp_file(const std::string& name, const std::string& text)
{
    const std::string path = "/tmp/socketley_search_structures_" + std::to_string(::getpid()) + "_" + name;
    std::ofstream(path, std::ios::binary) << text;
    return path;
}

std::vector<std::string> words_of(const cjk_dict& d, const std::string& run)
{
    std::vector<cjk_word> w;
    d.segment(run, w);
    std::vector<std::string> out;
    for (const cjk_word& x : w)
        out.push_back(run.substr(x.start, x.end - x.start) + (x.reading.empty() ? "" : "/" + std::string(x.reading)));
    return out;
}

}   // namespace

TEST_CASE("an FST maps every key to its value, in order, and nothing else")
{
    std::mt19937 rng(11);
    std::map<std::string, uint64_t> keys;
    while (keys.size() < 20000)
    {
        std::string k(1 + rng() % 12, 'a');
        for (char& c : k)
            c = static_cast<char>('a' + rng() % 6);
        keys[k] = rng() % 100000;
    }
    fst_builder b;
    for (const auto& [k, v] : keys)
        REQUIRE(b.add(k, v));
    const std::string bytes = b.finish();
    fst_reader r;
    REQUIRE(r.open(bytes));
    CHECK(r.size() == keys.size());
    for (const auto& [k, v] : keys)
        CHECK(r.get(k) == v);
    CHECK_FALSE(r.get("zzzz").has_value());
    CHECK_FALSE(r.get("").has_value());
    std::vector<std::string> in_range;
    r.range("b", "c", [&](std::string_view k, uint64_t) { in_range.emplace_back(k); return true; });
    std::vector<std::string> want;
    for (auto it = keys.lower_bound("b"); it != keys.end() && it->first < "c"; ++it)
        want.push_back(it->first);
    CHECK(in_range == want);
    std::vector<std::string> pre;
    r.search(fst_prefix("abc"), [&](std::string_view k, uint64_t) { pre.emplace_back(k); return true; });
    want.clear();
    for (auto it = keys.lower_bound("abc"); it != keys.end() && it->first.rfind("abc", 0) == 0; ++it)
        want.push_back(it->first);
    CHECK(pre == want);
}

TEST_CASE("an FST builder refuses keys out of order, and a reader refuses bytes that are not one")
{
    fst_builder b;
    CHECK(b.add("b", 1));
    CHECK_FALSE(b.add("a", 2));
    fst_reader r;
    CHECK_FALSE(r.open("not an fst at all"));
    std::mt19937 rng(3);
    fst_builder ok;
    for (int i = 0; i < 100; ++i)
        ok.add("k" + std::to_string(1000 + i), i);
    std::string bytes = ok.finish();
    // Damaged bytes are refused or read without running past their end.
    for (int i = 0; i < 500; ++i)
    {
        std::string d = bytes;
        d[rng() % d.size()] ^= static_cast<char>(1 + rng() % 255);
        fst_reader x;
        if (x.open(d))
        {
            x.get("k1050");
            x.range("", "", [](std::string_view, uint64_t) { return true; });
        }
    }
}

TEST_CASE("an FST walks a key of the longest length on a small stack, and bounds compare bytes as unsigned")
{
    // With its "b" the second key is the longest a builder takes.
    const std::string longest((1u << 16) - 1, 'a');
    fst_builder b;
    REQUIRE(b.add("a", 1));
    REQUIRE(b.add(longest, 3));
    REQUIRE(b.add(longest + "b", 4));
    REQUIRE(b.add("a\x80", 2));
    REQUIRE(b.add("a\xff", 5));
    REQUIRE(b.add("b", 6));
    const std::string bytes = b.finish();
    fst_reader r;
    REQUIRE(r.open(bytes));
    std::vector<uint64_t> all, mid, pre;
    // A walk that took a frame of the thread's stack per byte overran 256 KiB a few thousand bytes in.
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    struct job
    {
        const fst_reader* r;
        std::vector<uint64_t>* all;
        std::vector<uint64_t>* mid;
        std::vector<uint64_t>* pre;
    } j{&r, &all, &mid, &pre};
    pthread_t t;
    REQUIRE(pthread_create(&t, &attr, [](void* p) -> void* {
        auto& x = *static_cast<job*>(p);
        x.r->range("", "", [&](std::string_view, uint64_t v) { x.all->push_back(v); return true; });
        x.r->range("a\x80", "a\xff", [&](std::string_view, uint64_t v) { x.mid->push_back(v); return true; });
        x.r->search(fst_prefix(std::string(70000, 'a')), [&](std::string_view, uint64_t v) {
            x.pre->push_back(v);
            return true;
        });
        return nullptr;
    }, &j) == 0);
    pthread_join(t, nullptr);
    pthread_attr_destroy(&attr);
    CHECK(all == std::vector<uint64_t>{1, 3, 4, 2, 5, 6});
    CHECK(mid == std::vector<uint64_t>{2});
    CHECK(pre.empty());
}

TEST_CASE("postings give back every document, frequency and position, and skip forward to a target")
{
    std::mt19937 rng(5);
    std::map<uint32_t, std::vector<uint32_t>> docs;
    uint32_t d = 0;
    while (docs.size() < 1000)
    {
        d += 1 + rng() % 7;
        std::vector<uint32_t> pos;
        uint32_t p = 0;
        for (uint32_t i = 0, n = 1 + rng() % 5; i < n; ++i)
            pos.push_back(p += 1 + rng() % 9);
        docs[d] = pos;
    }
    postings_writer w;
    for (const auto& [doc, pos] : docs)
        w.add(doc, pos);
    const std::string bytes = w.finish();
    postings_cursor c;
    REQUIRE(c.open(bytes));
    CHECK(c.size() == docs.size());
    auto it = docs.begin();
    for (uint32_t x = c.doc(); x != postings_cursor::end; x = c.next(), ++it)
    {
        REQUIRE(it != docs.end());
        CHECK(x == it->first);
        CHECK(c.freq() == it->second.size());
        CHECK(c.positions() == it->second);
    }
    CHECK(it == docs.end());
    postings_cursor s;
    REQUIRE(s.open(bytes));
    for (uint32_t target = 0; target < d; target += 97)
    {
        const auto want = docs.lower_bound(target);
        const uint32_t got = s.advance(target);
        CHECK(got == (want == docs.end() ? postings_cursor::end : want->first));
        if (got == postings_cursor::end)
            break;
    }
}

TEST_CASE("an intersection of postings is the documents both hold")
{
    postings_writer a, b;
    std::set<uint32_t> sa, sb;
    for (uint32_t i = 0; i < 3000; i += 3)
    {
        a.add(i, {1});
        sa.insert(i);
    }
    for (uint32_t i = 0; i < 3000; i += 5)
    {
        b.add(i, {1});
        sb.insert(i);
    }
    const std::string ba = a.finish(), bb = b.finish();
    postings_cursor ca, cb;
    REQUIRE(ca.open(ba));
    REQUIRE(cb.open(bb));
    std::vector<uint32_t> want;
    std::set_intersection(sa.begin(), sa.end(), sb.begin(), sb.end(), std::back_inserter(want));
    CHECK(intersect(ca, cb) == want);
}

TEST_CASE("BM25 is Lucene's, and its top documents are those a full scoring gives")
{
    CHECK(bm25_idf(100, 10) == doctest::Approx(2.2637452596777816));
    const bm25_stats s{1000, 10.0};
    const bm25_params p;
    const double idf = bm25_idf(1000, 50);
    CHECK(bm25_score(idf, 2, 10, s, p) == doctest::Approx(idf * 2 * 2.2 / (2 + 1.2)));
    std::mt19937 rng(9);
    std::map<uint32_t, uint32_t> len;
    std::vector<std::map<uint32_t, uint32_t>> tf(3);
    std::vector<std::string> bytes(3);
    for (int t = 0; t < 3; ++t)
    {
        postings_writer w;
        for (uint32_t doc = 0; doc < 2000; ++doc)
            if (rng() % (t + 2) == 0)
            {
                const uint32_t f = 1 + rng() % 4;
                std::vector<uint32_t> pos;
                for (uint32_t i = 0; i < f; ++i)
                    pos.push_back(i + 1);
                w.add(doc, pos);
                tf[t][doc] = f;
            }
        bytes[t] = w.finish();
    }
    for (uint32_t doc = 0; doc < 2000; ++doc)
        len[doc] = 5 + rng() % 30;
    bm25_stats st{2000, 0};
    for (const auto& [doc, l] : len)
        st.avg_len += l;
    st.avg_len /= 2000;
    std::vector<postings_cursor> cur(3);
    std::vector<bm25_term> terms;
    for (int t = 0; t < 3; ++t)
    {
        REQUIRE(cur[t].open(bytes[t]));
        terms.push_back({&cur[t], tf[t].size(), 1.0});
    }
    const auto top = bm25_top(terms, [&](uint32_t doc) { return len[doc]; }, st, 10);
    std::vector<std::pair<double, uint32_t>> all;
    for (uint32_t doc = 0; doc < 2000; ++doc)
    {
        double sc = 0;
        for (int t = 0; t < 3; ++t)
            if (const auto it = tf[t].find(doc); it != tf[t].end())
                sc += bm25_score(bm25_idf(2000, tf[t].size()), it->second, len[doc], st, p);
        if (sc > 0)
            all.push_back({-sc, doc});
    }
    std::sort(all.begin(), all.end());
    REQUIRE(top.size() == 10);
    for (size_t i = 0; i < 10; ++i)
        CHECK(top[i].second == doctest::Approx(-all[i].first));
}

TEST_CASE("dates: ISO 8601 in and out, calendar rounding, date math")
{
    int64_t ms = 0;
    REQUIRE(parse_iso_date("2026-11-20T10:00:00Z", ms));
    CHECK(ms == 1795168800000);
    REQUIRE(parse_iso_date("2026-11-20T12:00:00+02:00", ms));
    CHECK(ms == 1795168800000);
    REQUIRE(parse_iso_date("2026-11-20", ms));
    CHECK(ms == 1795132800000);
    CHECK_FALSE(parse_iso_date("2026-13-01", ms));
    CHECK_FALSE(parse_iso_date("yesterday", ms));
    CHECK(format_iso_date(1795168800000) == "2026-11-20T10:00:00.000Z");
    CHECK(round_down(1795168800000, date_unit::day) == 1795132800000);
    CHECK(round_down(1795168800000, date_unit::month) == 1793491200000);
    CHECK(round_down(1795168800000, date_unit::week) == 1794787200000);
    CHECK(round_down(1795168800000, date_unit::year) == 1767225600000);
    CHECK(add_units(1795132800000, -1, date_unit::day) == 1795132800000 - 86400000);
    int64_t fixed = 0;
    REQUIRE(parse_fixed_interval("90m", fixed));
    CHECK(fixed == 5400000);
    REQUIRE(date_math("now-1d/d", 1795168800000, false, 0, ms));
    CHECK(ms == 1795132800000 - 86400000);
    REQUIRE(date_math("2026-11-20||+2h", 0, false, 0, ms));
    CHECK(ms == 1795132800000 + 7200000);
    int off = 0;
    REQUIRE(parse_offset("+02:00", off));
    CHECK(off == 120);
    CHECK(round_down(1795168800000, date_unit::day, 120) == 1795132800000 - 7200000);
}

TEST_CASE("a document template renders the Liquid subset Meilisearch's embedders take")
{
    using socketley::json::jvalue;
    jvalue d;
    REQUIRE(socketley::json::json_reader(R"({"id":1,"title":"Red Apple","tags":["a","b"],"n":null})",
                                         socketley::json::json_policy{16, true, false, false})
                .document(d));
    std::string why;
    const auto t = doc_template::parse("{{ doc.title | downcase }}!", why);
    REQUIRE(t);
    CHECK(t->render(d, {}, 0) == "red apple!");
    CHECK(doc_template::parse("{{ title }}", why) == nullptr);
    CHECK_FALSE(why.empty());
    const auto all = doc_template::parse(default_document_template(), why);
    REQUIRE(all);
    CHECK(all->render(d, {"id", "title"}, 0) == "id: 1\ntitle: Red Apple\n");
    // Cut at a character's boundary, never inside one.
    const auto u = doc_template::parse("{{ doc.title }}", why);
    jvalue e;
    REQUIRE(socketley::json::json_reader(R"({"title":"äöü"})", socketley::json::json_policy{16, true, false, false}).document(e));
    CHECK(u->render(e, {}, 3) == "ä");
}

TEST_CASE("a jieba dictionary cuts a run by its most probable words")
{
    cjk_dict d;
    std::string why;
    REQUIRE(d.load(temp_file("jieba", "北京 3000 ns\n大学 2000 n\n北京大学 2500 nt\n生 500 n\n活 300 n\n生活 1200 vn\n"), why));
    CHECK(words_of(d, "北京大学生活") == std::vector<std::string>{"北京大学", "生活"});
    // A Han character no word covers stays single.
    CHECK(words_of(d, "北京人") == std::vector<std::string>{"北京", "人"});
    CHECK_FALSE(d.load("/nonexistent/dictionary", why));
}

TEST_CASE("a MeCab dictionary gives each word its reading, and unknown kana stay one word")
{
    cjk_dict d;
    std::string why;
    REQUIRE(d.load(temp_file("mecab", "東京,1293,1293,3003,名詞,固有名詞,地域,一般,*,*,東京,トウキョウ,トーキョー\n"
                                      "大学,1285,1285,4000,名詞,一般,*,*,*,*,大学,ダイガク,ダイガク\n"),
                   why));
    CHECK(words_of(d, "東京大学") == std::vector<std::string>{"東京/トウキョウ", "大学/ダイガク"});
    CHECK(words_of(d, "東京のだいがく") == std::vector<std::string>{"東京/トウキョウ", "のだいがく"});
}

TEST_CASE("a word list cuts Thai, the longest words first where they fit")
{
    cjk_dict d;
    std::string why;
    REQUIRE(d.load(temp_file("thai", "สวัสดี\nครับ\nภาษา\nไทย\nภาษาไทย\n"), why));
    CHECK(words_of(d, "สวัสดีครับภาษาไทย") == std::vector<std::string>{"สวัสดี", "ครับ", "ภาษาไทย"});
    CHECK(d.load(temp_file("empty", "# nothing\n\n"), why) == false);
}

TEST_CASE("a segment file's checksum is checked, a flipped byte found")
{
    std::string body = "some segment body bytes";
    std::string f = "SKLSEG01" + body;
    const uint32_t c = socketley::crc::crc32c(body);
    for (int i = 0; i < 4; ++i)
        f += static_cast<char>((c >> (8 * i)) & 0xff);
    CHECK(segment::check_file(f));
    std::string bad = f;
    bad[10] ^= 1;
    CHECK_FALSE(segment::check_file(bad));
    CHECK_FALSE(segment::check_file("SKLSEG01"));
    CHECK_FALSE(segment::check_file("XXXXXXXX" + body + f.substr(f.size() - 4)));
}

TEST_CASE("a search's cache budget: what it reads past it is used and not kept, nested scopes share the outer one")
{
    set_doc_cache_bytes(64u << 20);
    const uint64_t file = cache_file_id();
    const auto entry = [] { return std::make_shared<const std::string>(10000, 'x'); };
    const uint64_t passed0 = doc_cache_counts().passed;
    {
        const cache_budget budget(100000);
        for (uint32_t n = 0; n < 50; ++n)
        {
            const auto got = cache_put(cache_key(file, 7, n), entry(), 10000);
            CHECK(got != nullptr);
        }
        // The last few it did not keep are still at hand to the same reader.
        CHECK(cache_get(cache_key(file, 7, 49)) != nullptr);
        CHECK(cache_get(cache_key(file, 7, 46)) != nullptr);
    }
    CHECK(doc_cache_counts().passed - passed0 == 40);
    size_t kept = 0;
    for (uint32_t n = 0; n < 50; ++n)
        kept += cache_get(cache_key(file, 7, n)) != nullptr;
    CHECK(kept == 10);
    CHECK(cache_get(cache_key(file, 7, 49)) == nullptr);
    {
        const cache_budget outer(100000);
        {
            const cache_budget inner(1u << 20);
            for (uint32_t n = 100; n < 106; ++n)
                cache_put(cache_key(file, 7, n), entry(), 10000);
        }
        // The inner one had what the outer one had left, and took 60,000 of it.
        size_t more = 0;
        for (uint32_t n = 200; n < 210; ++n)
            more += cache_put(cache_key(file, 7, n), entry(), 10000) != nullptr;
        CHECK(more == 10);
    }
    kept = 0;
    for (uint32_t n = 100; n < 210; ++n)
        kept += cache_get(cache_key(file, 7, n)) != nullptr;
    CHECK(kept == 10);
    {
        // A merge keeps nothing at all.
        const cache_budget none(0);
        cache_put(cache_key(file, 7, 300), entry(), 10000);
    }
    CHECK(cache_get(cache_key(file, 7, 300)) == nullptr);
    cache_drop_file(file);
}

TEST_CASE("a document's length is scored as Lucene's one-byte norm keeps it")
{
    // Lucene's SmallFloat.byte4ToInt(intToByte4(n)): exact below 24, then four significant bits of n - 24, so exact
    // to 39 and every other one from 40.
    for (uint32_t n = 0; n < 40; ++n)
        CHECK(scored_length(n) == n);
    CHECK(scored_length(41) == 40);
    CHECK(scored_length(100) == 96);
    CHECK(scored_length(1000) == 984);
    CHECK(norm_byte(2147483647u) == 255);
    for (uint32_t b = 0; b < 256; ++b)
        CHECK(norm_byte(norm_length(static_cast<uint8_t>(b))) == b);
    // So a 100-word document scores as Elasticsearch scores it: as 96 words long.
    bm25_stats s;
    s.docs = 1000;
    s.avg_len = 50;
    const double idf = bm25_idf(1000, 10);
    CHECK(bm25_score(idf, 1, 100, s, {}) == doctest::Approx(idf * 2.2 / (1 + 1.2 * (0.25 + 0.75 * 96 / 50.0))));
}

TEST_CASE("a pass that defers its reads gets nothing from a file and records the read, which the next pass finds done")
{
    std::vector<uint32_t> values;
    for (uint32_t i = 0; i < 10000; ++i)
        values.push_back(i * 3);
    std::string bytes, index;
    u32_array::write_pages(values, bytes, index);
    const std::string path = temp_file("deferred_pages", bytes);
    std::string why;
    auto file = seg_file::open(path, why);
    REQUIRE(file);
    u32_array a;
    REQUIRE(a.page_from(file, 1, 0, values.size(), index));
    std::vector<std::function<void()>> reads;
    {
        const cache_deferring finding;
        CHECK(a.range(4096, 4100).empty());
        CHECK(a.range(4097, 4099).empty());   // the same page: put off once
        CHECK(a.at(9000) == 0);
        reads = finding.take();
    }
    CHECK(reads.size() == 2);
    for (const auto& read : reads)
        read();
    {
        const cache_deferring finding;
        const u32_view v = a.range(4096, 4100);
        REQUIRE(v.size() == 4);
        CHECK(v[0] == 4096 * 3);
        CHECK(a.at(9000) == 27000);
        CHECK(finding.take().empty());
    }
    // Outside such a pass a miss is read there and then.
    CHECK(a.at(10) == 30);
    file.reset();
    ::unlink(path.c_str());
}

TEST_CASE("a paged array's lower bound is std::lower_bound's, within a page and across pages, read from the file")
{
    // Ascending with repeats and gaps, five pages and a part of one.
    std::mt19937 rng(72);
    std::vector<uint32_t> values;
    uint32_t v = 0;
    for (size_t i = 0; i < 4 * u32_array::page_values + 1234; ++i)
        values.push_back(v += rng() % 3);
    std::string bytes, index;
    u32_array::write_pages(values, bytes, index);
    const std::string path = temp_file("lower_bound", bytes);
    std::string why;
    auto file = seg_file::open(path, why);
    REQUIRE(file);
    u32_array paged;
    REQUIRE(paged.page_from(file, 0, 0, values.size(), index));
    REQUIRE(paged.paged());
    u32_array held;
    held.mem = values;
    size_t checks = 0;
    for (int round = 0; round < 3000; ++round)
    {
        size_t a = rng() % values.size(), b = rng() % (values.size() + 1);
        if (a > b)
            std::swap(a, b);
        const uint32_t probe = round % 7 == 0 ? values.back() + 5 : static_cast<uint32_t>(rng() % (values.back() + 3));
        const size_t want = a >= b ? b : static_cast<size_t>(
            std::lower_bound(values.begin() + static_cast<std::ptrdiff_t>(a),
                             values.begin() + static_cast<std::ptrdiff_t>(b), probe) - values.begin());
        CHECK(paged.lower_bound(a, b, probe) == want);
        CHECK(held.lower_bound(a, b, probe) == want);
        ++checks;
    }
    // Every page boundary, probed at the value it starts with and one below it.
    for (size_t p = 1; p * u32_array::page_values < values.size(); ++p)
    {
        const size_t at = p * u32_array::page_values;
        for (const uint32_t probe : {values[at], values[at] - 1, values[at - 1]})
        {
            const size_t want = static_cast<size_t>(std::lower_bound(values.begin(), values.end(), probe) - values.begin());
            CHECK(paged.lower_bound(0, values.size(), probe) == want);
            CHECK(paged.lower_bound(at - 3, values.size(), probe) == std::max(want, at - 3));
        }
    }
    CHECK(paged.lower_bound(10, 10, 0) == 10);
    CHECK(paged.lower_bound(0, values.size() + 1, 0) == values.size() + 1);
    CHECK(checks == 3000);
    ::unlink(path.c_str());
}

TEST_CASE("a paged array reads every range across its pages from the file, and a damaged page as nothing")
{
    // Three pages and a part: ascending runs, a jump down, and the largest value.
    std::vector<uint32_t> values;
    std::mt19937 rng(7);
    for (size_t i = 0; i < 3 * u32_array::page_values + 1234; ++i)
        values.push_back(i % 997 == 0 ? 0xffffffffu : i % 5000 == 1 ? 3 : static_cast<uint32_t>(i * 3 + rng() % 3));
    std::string bytes, index;
    u32_array::write_pages(values, bytes, index);
    const auto from = [&](const std::string& name, const std::string& on_disk) {
        std::string why;
        auto file = seg_file::open(temp_file(name, on_disk), why);
        REQUIRE(file);
        u32_array a;
        REQUIRE(a.page_from(file, 0, 0, values.size(), index));
        return a;
    };
    const u32_array a = from("paged_good", bytes);
    CHECK(a.paged());
    CHECK(a.size() == values.size());
    CHECK(a.all() == values);
    const size_t pv = u32_array::page_values;
    for (const auto& [lo, hi] : std::vector<std::pair<size_t, size_t>>{
             {0, 1}, {0, pv}, {pv - 1, pv + 1}, {pv, 2 * pv}, {10, 3 * pv + 5}, {3 * pv, values.size()}, {7, 7}})
    {
        const u32_view v = a.range(lo, hi);
        REQUIRE(v.size() == hi - lo);
        CHECK(std::equal(v.begin(), v.end(), values.begin() + static_cast<ptrdiff_t>(lo)));
    }
    for (const size_t i : {size_t{0}, pv - 1, pv, 2 * pv + 17, values.size() - 1})
        CHECK(a.at(i) == values[i]);

    // A byte of the second page changed so it still decodes -- the bit above the sign of a varint's last byte -- and
    // only its CRC tells: that page reads as nothing, the others as they were.
    std::string bad = bytes;
    {
        u32_array probe;
        REQUIRE(probe.load(bytes, values.size(), index));
        CHECK(probe.all() == values);
    }
    size_t second = bytes.size() / 3;
    while (second < bytes.size() && (static_cast<unsigned char>(bytes[second]) & 0x80) != 0)
        ++second;
    REQUIRE(second < bytes.size());
    bad[second] = static_cast<char>(bad[second] ^ 0x02);
    const u32_array b = from("paged_bad", bad);
    const u32_view first = b.range(0, 100);
    CHECK(first.size() == 100);
    CHECK(std::equal(first.begin(), first.end(), values.begin()));
    size_t empty_pages = 0;
    for (size_t p = 0; p * pv < values.size(); ++p)
        empty_pages += b.range(p * pv, std::min(values.size(), (p + 1) * pv)).empty();
    CHECK(empty_pages == 1);
    u32_array whole;
    CHECK_FALSE(whole.load(bad, values.size(), index));
    ::unlink(("/tmp/socketley_search_structures_" + std::to_string(::getpid()) + "_paged_good").c_str());
    ::unlink(("/tmp/socketley_search_structures_" + std::to_string(::getpid()) + "_paged_bad").c_str());
}

TEST_CASE("the block cache across its stripes: held to its bound, a hit entry kept past a pass that lets go of unhit "
          "ones, every entry its own under threads that read and add at once, a file dropped from every stripe")
{
    const auto entry = [](const std::string& key, size_t n) { return std::make_shared<const std::string>(key + std::string(n, '.')); };
    const auto is = [](const std::shared_ptr<const void>& p, const std::string& key) {
        const auto* s = static_cast<const std::string*>(p.get());
        return s->compare(0, key.size(), key) == 0 && (s->size() == key.size() || (*s)[key.size()] == '.');
    };
    // The bound holds for what all the stripes keep together.
    set_doc_cache_bytes(1u << 20);
    const uint64_t a = cache_file_id();
    size_t worst = 0;
    for (uint32_t n = 0; n < 2000; ++n)
    {
        const std::string k = cache_key(a, 3, n);
        CHECK(cache_put(k, entry(k, 10000), 10000) != nullptr);
        worst = std::max(worst, doc_cache_held());
    }
    CHECK(worst <= (1u << 20) + 10000);
    CHECK(doc_cache_held() <= (1u << 20));
    // A second chance: of entries of one age, those read since go after those not.
    cache_drop_file(a);
    const uint64_t b = cache_file_id();
    for (uint32_t n = 0; n < 100; ++n)
    {
        const std::string k = cache_key(b, 3, n);
        cache_put(k, entry(k, 10000), 10000);
    }
    for (int again = 0; again < 3; ++again)
        for (uint32_t n = 0; n < 100; n += 2)
            CHECK(cache_get(cache_key(b, 3, n)) != nullptr);
    const uint64_t c = cache_file_id();
    for (uint32_t n = 0; n < 50; ++n)   // half the bound more: about 50 of the first 100 must go
    {
        const std::string k = cache_key(c, 3, n);
        cache_put(k, entry(k, 10000), 10000);
    }
    size_t hit_kept = 0, unhit_kept = 0;
    for (uint32_t n = 0; n < 100; ++n)
    {
        const auto p = cache_get(cache_key(b, 3, n));
        (n % 2 ? unhit_kept : hit_kept) += p != nullptr;
        if (p)
            CHECK(is(p, cache_key(b, 3, n)));
    }
    CAPTURE(hit_kept);
    CAPTURE(unhit_kept);
    CHECK(hit_kept + unhit_kept < 100);
    CHECK(hit_kept > unhit_kept);
    // Threads reading and adding over the same keys through a small bound: what is found is what was put there.
    cache_drop_file(b);
    cache_drop_file(c);
    set_doc_cache_bytes(256u << 10);
    const uint64_t d = cache_file_id();
    std::atomic<size_t> wrong{0}, found{0};
    std::vector<std::thread> ts;
    for (int t = 0; t < 8; ++t)
        ts.emplace_back([&, t] {
            std::mt19937 rng(static_cast<uint32_t>(t) + 1);
            for (int i = 0; i < 20000; ++i)
            {
                const std::string k = cache_key(d, 3, rng() % 300);
                auto p = cache_get(k);
                if (!p)
                    p = cache_put(k, entry(k, 1000 + rng() % 3000), 4000);
                else
                    ++found;
                if (!p || !is(p, k))
                    ++wrong;
            }
        });
    for (auto& th : ts)
        th.join();
    CHECK(wrong == 0);
    CHECK(found > 0);
    CHECK(doc_cache_held() <= (256u << 10));
    // A file dropped is gone from every stripe.
    cache_drop_file(d);
    size_t left = 0;
    for (uint32_t n = 0; n < 300; ++n)
        left += cache_get(cache_key(d, 3, n)) != nullptr;
    CHECK(left == 0);
    set_doc_cache_bytes(64u << 20);
}

TEST_CASE("two parts of one file each read their own pages, though their pages have the same numbers")
{
    // Two arrays one after the other in one file, as a segment's parts are, page p of the one and page p of the
    // other read in turn: a thread keeps the pages it read last by file, part and page.
    std::vector<uint32_t> low, high;
    for (size_t i = 0; i < 2 * u32_array::page_values + 77; ++i)
    {
        low.push_back(static_cast<uint32_t>(i * 2));
        high.push_back(static_cast<uint32_t>(1000000 + i * 3));
    }
    std::string bytes, low_index, high_bytes, high_index;
    u32_array::write_pages(low, bytes, low_index);
    const uint64_t high_base = bytes.size();
    u32_array::write_pages(high, high_bytes, high_index);
    bytes += high_bytes;
    const std::string path = temp_file("two_parts", bytes);
    std::string why;
    auto file = seg_file::open(path, why);
    REQUIRE(file);
    u32_array a, b;
    REQUIRE(a.page_from(file, 0, 0, low.size(), low_index));
    REQUIRE(b.page_from(file, 1, high_base, high.size(), high_index));
    const size_t pv = u32_array::page_values;
    for (int round = 0; round < 2; ++round)
        for (const size_t i : {size_t{0}, size_t{5}, pv, pv + 9, 2 * pv + 3, low.size() - 1})
        {
            CHECK(a.at(i) == low[i]);
            CHECK(b.at(i) == high[i]);
        }
    CHECK(a.all() == low);
    CHECK(b.all() == high);
    ::unlink(path.c_str());
}
