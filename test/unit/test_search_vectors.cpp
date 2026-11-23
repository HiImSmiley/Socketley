#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "../../socketley/shared/search/block_cache.h"
#include "../../socketley/shared/search/hnsw.h"
#include "../../socketley/shared/search/paged_array.h"
#include "../../socketley/shared/search/vectors.h"

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cmath>
#include <fstream>
#include <random>
#include <set>
#include <string>
#include <vector>

using namespace socketley::search;

namespace
{

constexpr size_t dim = 48;

// Vectors around 40 centres, as embeddings of related texts lie.
std::vector<std::vector<float>> clustered(size_t n, uint64_t seed, size_t dims = dim)
{
    std::mt19937_64 rng(seed);
    std::normal_distribution<float> g(0.0f, 1.0f);
    std::vector<std::vector<float>> centres(40, std::vector<float>(dims));
    for (auto& c : centres)
        for (float& x : c)
            x = g(rng);
    std::vector<std::vector<float>> out(n, std::vector<float>(dims));
    for (size_t i = 0; i < n; ++i)
        for (size_t d = 0; d < dims; ++d)
            out[i][d] = centres[i % centres.size()][d] + 0.45f * g(rng);
    return out;
}

hnsw graph_of(const std::vector<std::vector<float>>& vs, vec_quant q, bool half = false, vec_metric m = vec_metric::cosine)
{
    hnsw g(vs.front().size(), m);
    g.set_form(q, half);
    for (size_t i = 0; i < vs.size(); ++i)
        g.add(static_cast<uint32_t>(i * 3), vs[i]);
    g.quantize();
    return g;
}

std::set<uint32_t> ids_of(const std::vector<std::pair<uint32_t, float>>& r)
{
    std::set<uint32_t> s;
    for (const auto& [id, sim] : r)
        s.insert(id);
    return s;
}

double recall(const hnsw& g, const hnsw& truth, const std::vector<std::vector<float>>& queries, size_t k, size_t ef)
{
    size_t found = 0;
    for (const auto& q : queries)
    {
        const auto want = ids_of(truth.search_exact(q, k));
        for (const uint32_t id : ids_of(g.search(q, k, ef)))
            found += want.count(id);
    }
    return static_cast<double>(found) / static_cast<double>(queries.size() * k);
}

std::string temp_path(const std::string& name)
{
    return "/tmp/socketley_search_vectors_" + std::to_string(::getpid()) + "_" + name;
}

}   // namespace

TEST_CASE("int8 codes: a prepared query's dot product is the decoded vector's, and f16 keeps 11 bits")
{
    const auto vs = clustered(200, 1);
    std::vector<float> all;
    for (const auto& v : vs)
        all.insert(all.end(), v.begin(), v.end());
    int8_codes c;
    c.calibrate(all, dim);
    for (const auto& v : vs)
        c.add(v);
    const auto& q = vs[7];
    const auto p = c.prepare(q);
    for (size_t i = 0; i < vs.size(); ++i)
    {
        float decoded = 0;
        for (size_t d = 0; d < dim; ++d)
            decoded += q[d] * c.decode(i, d);
        CHECK(c.dot_with(p, i) == doctest::Approx(decoded).epsilon(1e-4));
        CHECK(c.dot_with(q, i) == doctest::Approx(decoded).epsilon(1e-4));
        // A code is off its value by half a step at most.
        for (size_t d = 0; d < dim; ++d)
            CHECK(std::fabs(c.decode(i, d) - vs[i][d]) <= c.step[d] * 0.5f + 1e-6f);
    }
    for (const float x : {0.0f, 1.0f, -2.5f, 0.3333f, 65504.0f, 1e-5f, -7.125e-3f})
        CHECK(std::fabs(from_f16(to_f16(x)) - x) <= std::fabs(x) * (1.0f / 2048) + 6e-8f);
}

TEST_CASE("every way to search agrees: the codes' walk scored again by the f32 finds what the f32 alone finds")
{
    const auto vs = clustered(3000, 2);
    const auto qs = clustered(60, 3);
    const hnsw f32 = graph_of(vs, vec_quant::none);
    const hnsw q8 = graph_of(vs, vec_quant::int8);
    const hnsw bin = graph_of(vs, vec_quant::binary);
    CHECK(f32.quant() == vec_quant::none);
    CHECK(q8.quant() == vec_quant::int8);
    // Exact over a filter: the codes choose the nearest 64, the f32 their order, so the answer is the f32's.
    const auto allow = [](uint32_t id) { return id % 7 == 0; };
    for (size_t i = 0; i < 20; ++i)
    {
        const auto a = f32.search_exact(qs[i], 10, allow);
        const auto b = q8.search_exact(qs[i], 10, allow);
        REQUIRE(a.size() == b.size());
        for (size_t j = 0; j < a.size(); ++j)
        {
            CHECK(a[j].first == b[j].first);
            CHECK(a[j].second == b[j].second);
            CHECK(allow(b[j].first));
        }
    }
    const double r_f32 = recall(f32, f32, qs, 10, 64), r_q8 = recall(q8, f32, qs, 10, 64);
    MESSAGE("recall@10 at ef 64: f32 " << r_f32 << ", int8 " << r_q8);
    CHECK(r_f32 >= 0.95);
    CHECK(r_q8 >= 0.95);
    // Sign bits tell enough apart only in the many dimensions embedders give (384 and up), where they are asked for.
    {
        const auto wide = clustered(1500, 7, 384), wq = clustered(30, 8, 384);
        const hnsw wf = graph_of(wide, vec_quant::none), wb = graph_of(wide, vec_quant::binary);
        const double r_bin = recall(wb, wf, wq, 10, 64);
        MESSAGE("recall@10 at ef 64 in 384 dimensions: binary " << r_bin << ", f32 " << recall(wf, wf, wq, 10, 64));
        CHECK(r_bin >= 0.9);
    }
    // A similarity the walk gives back is the f32's, whichever codes it walked.
    for (const auto& [id, s] : q8.search(qs[0], 5, 64))
        CHECK(s == doctest::Approx(f32.search_exact(qs[0], 3000, [&](uint32_t x) { return x == id; })[0].second));
    // l2 walks its codes with each vector's length.
    const hnsw l2 = graph_of(vs, vec_quant::int8, false, vec_metric::l2);
    const hnsw l2f = graph_of(vs, vec_quant::none, false, vec_metric::l2);
    CHECK(recall(l2, l2f, qs, 10, 64) >= 0.95);
}

TEST_CASE("a graph read from its file reads its f32 page by page, and a damaged page is passed over")
{
    const auto vs = clustered(1500, 4);
    const auto qs = clustered(20, 5);
    for (const bool half : {false, true})
    {
        const hnsw built = graph_of(vs, vec_quant::int8, half);
        std::string bytes = "head";
        const size_t base = bytes.size();
        built.write(bytes);
        const std::string path = temp_path(half ? "f16" : "f32");
        std::ofstream(path, std::ios::binary) << bytes;
        std::string why;
        auto file = seg_file::open(path, why);
        REQUIRE(file);
        hnsw paged;
        REQUIRE(paged.read(std::string_view(bytes).substr(base), file, base, 1));
        CHECK(paged.paged());
        CHECK(paged.half() == half);
        CHECK(built.memory() - paged.memory() >= vs.size() * dim * 4);
        hnsw held;
        REQUIRE(held.read(std::string_view(bytes).substr(base)));
        CHECK(!held.paged());
        for (const auto& q : qs)
        {
            const auto a = held.search(q, 10, 64), b = paged.search(q, 10, 64);
            REQUIRE(a.size() == b.size());
            for (size_t j = 0; j < a.size(); ++j)
                CHECK(a[j] == b[j]);
            const auto c = built.search(q, 10, 64);
            CHECK(ids_of(c).size() == ids_of(b).size());
        }
        // f16 is the f32 to 11 bits.
        for (size_t n = 0; n < paged.size(); n += 97)
        {
            const vec_view x = paged.vector_at(n), y = built.vector_at(n);
            REQUIRE(x.size() == dim);
            for (size_t d = 0; d < dim; ++d)
                CHECK(std::fabs(x.begin()[d] - y.begin()[d]) <= (half ? 1e-3f : 0.0f));
        }
        // The first page damaged on disk after the read: its vectors are no answer, the others still are.
        cache_drop_file(file->id);
        {
            const int fd = ::open(path.c_str(), O_WRONLY);
            REQUIRE(fd >= 0);
            const char junk[8] = {1, 2, 3, 4, 5, 6, 7, 8};
            CHECK(::pwrite(fd, junk, sizeof junk, static_cast<off_t>(base + 24 + vs.size() * 4 + 8)) == 8);
            ::close(fd);
        }
        CHECK(paged.vector_at(0).empty());
        for (const auto& q : qs)
            for (const auto& [id, s] : paged.search(q, 10, 64))
                CHECK(!paged.vector_at(paged.node_of(id)).empty());
        // A paged graph built on is in memory again, its vectors intact.
        std::ofstream(path, std::ios::binary | std::ios::trunc) << bytes;
        file = seg_file::open(path, why);
        REQUIRE(file);
        hnsw grown;
        REQUIRE(grown.read(std::string_view(bytes).substr(base), file, base, 2));
        grown.add(999999, vs[0]);
        CHECK(!grown.paged());
        CHECK(grown.size() == vs.size() + 1);
        const vec_view x = grown.vector_at(5), y = held.vector_at(5);
        CHECK(std::equal(x.begin(), x.end(), y.begin(), y.end()));
        ::unlink(path.c_str());
    }
}

TEST_CASE("a graph refuses a header it does not know, and reads one written before its forms")
{
    const auto vs = clustered(100, 6);
    const hnsw g = graph_of(vs, vec_quant::binary);
    std::string bytes;
    g.write(bytes);
    hnsw back;
    REQUIRE(back.read(bytes));
    CHECK(back.quant() == vec_quant::binary);
    std::string bad = bytes;
    bad[6] = 9;   // the form's third byte: no such flag
    CHECK(!back.read(bad));
    bad = bytes;
    bad[5] = 3;   // no such codes
    CHECK(!back.read(bad));
    // The old form: the metric alone, the f32 with no page CRCs after them.
    std::string old = bytes.substr(0, 24 + vs.size() * 4);
    old[4] = 0;
    old[5] = 0;
    old[6] = 0;
    for (size_t n = 0; n < vs.size(); ++n)
    {
        const vec_view v = g.vector_at(n);
        old.append(reinterpret_cast<const char*>(v.begin()), dim * 4);
    }
    const size_t rpp = std::max<size_t>(16384 / (dim * 4), 1), pages = (vs.size() + rpp - 1) / rpp;
    old += bytes.substr(24 + vs.size() * 4 + vs.size() * dim * 4 + pages * 4);
    REQUIRE(back.read(old));
    CHECK(back.quant() == vec_quant::none);
    CHECK(ids_of(back.search(vs[3], 5, 200)) == ids_of(back.search_exact(vs[3], 5)));
    CHECK(back.search(vs[3], 1, 64)[0].first == 9);
}
