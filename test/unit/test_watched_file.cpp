// watched<T>: a file read again when its stamp changes, a refused change keeping what was there, said once.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>

#include "shared/persist/watched_file.h"

using socketley::watched;

namespace
{

struct tmpdir
{
    std::string path;
    tmpdir()
    {
        char t[] = "/tmp/test_watched_XXXXXX";
        REQUIRE(::mkdtemp(t) != nullptr);
        path = t;
    }
    ~tmpdir()
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

void write(const std::string& p, const std::string& text)
{
    // Through a new file renamed over the old, as an editor saves, so the inode tells it apart at once.
    const std::string tmp = p + ".new";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        f << text;
    }
    std::filesystem::rename(tmp, p);
}

// A number per line, refused when a line is not one; counts how often it was asked.
struct parser
{
    int* calls;
    bool operator()(int& out, const std::string& text, std::string& why) const
    {
        ++*calls;
        out = 0;
        size_t at = 0;
        while (at < text.size())
        {
            const size_t nl = text.find('\n', at);
            const std::string line = text.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
            if (line.empty() || line.find_first_not_of("0123456789") != std::string::npos)
            {
                why = "not a number: " + line;
                return false;
            }
            out += std::stoi(line);
            at = nl == std::string::npos ? text.size() : nl + 1;
        }
        return true;
    }
};

}   // namespace

TEST_CASE("a watched file is read when it changes, and only then")
{
    tmpdir d;
    const std::string p = d.path + "/numbers";
    write(p, "1\n2\n");
    int calls = 0;
    watched<int> w;
    std::string why;
    CHECK(w.refresh(parser{&calls}, why));
    CHECK_FALSE(w.configured());
    CHECK(calls == 0);

    w.set_path(p);
    REQUIRE(w.refresh(parser{&calls}, why));
    CHECK(w.value() == 3);
    CHECK(calls == 1);
    // Looked at again unchanged, it is not read.
    REQUIRE(w.refresh(parser{&calls}, why));
    REQUIRE(w.refresh(parser{&calls}, why));
    CHECK(calls == 1);

    write(p, "10\n");
    REQUIRE(w.refresh(parser{&calls}, why));
    CHECK(w.value() == 10);
    CHECK(calls == 2);
}

TEST_CASE("a change that does not parse keeps the value before it, and is said once")
{
    tmpdir d;
    const std::string p = d.path + "/numbers";
    write(p, "5\n");
    int calls = 0;
    watched<int> w;
    w.set_path(p);
    std::string why;
    REQUIRE(w.refresh(parser{&calls}, why));
    CHECK(w.value() == 5);

    write(p, "5\nfive\n");
    why.clear();
    CHECK_FALSE(w.refresh(parser{&calls}, why));
    CHECK(why == p + ": not a number: five");
    CHECK(w.value() == 5);
    // The same broken file is not reported again at the next look, and still keeps the old value.
    why.clear();
    CHECK(w.refresh(parser{&calls}, why));
    CHECK(why.empty());
    CHECK(w.value() == 5);
    CHECK(calls == 2);

    // Mended, it is read.
    write(p, "7\n");
    REQUIRE(w.refresh(parser{&calls}, why));
    CHECK(w.value() == 7);

    // Gone, the old value stays, said once.
    std::filesystem::remove(p);
    why.clear();
    CHECK_FALSE(w.refresh(parser{&calls}, why));
    CHECK_FALSE(why.empty());
    CHECK(w.value() == 7);
    why.clear();
    CHECK(w.refresh(parser{&calls}, why));
    CHECK(w.value() == 7);

    // A new path is read at the next look, whatever was read before.
    const std::string q = d.path + "/other";
    write(q, "1\n");
    w.set_path(q);
    REQUIRE(w.refresh(parser{&calls}, why));
    CHECK(w.value() == 1);
}
