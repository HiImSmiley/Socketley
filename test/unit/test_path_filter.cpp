// Path patterns (shared/util/path_filter.h): rsync's wildmatch, which names each kind of rsync filter rule shields, and
// the sync runtime's --exclude -- every pattern it took before matching exactly as fnmatch did, and the new forms.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/util/path_filter.h"

#include <fnmatch.h>

using socketley::path_filter::exclude_list;
using socketley::path_filter::wildmatch;
using filter_list = socketley::path_filter::rule_list;

namespace
{

filter_list rules(std::initializer_list<const char*> texts)
{
    filter_list f;
    std::string why;
    for (const char* t : texts)
        REQUIRE_MESSAGE(f.add(t, why), why);
    return f;
}

}   // namespace

TEST_CASE("wildmatch: '*' and '?' stop at a slash, '**' does not, classes, ranges and quotes")
{
    CHECK(wildmatch("*.o", "a.o"));
    CHECK_FALSE(wildmatch("*.o", "d/a.o"));
    CHECK(wildmatch("**/a.o", "d/e/a.o"));
    CHECK(wildmatch("**.o", "d/e/a.o"));
    CHECK(wildmatch("a?c", "abc"));
    CHECK_FALSE(wildmatch("a?c", "a/c"));
    CHECK(wildmatch("[a-c]x", "bx"));
    CHECK_FALSE(wildmatch("[a-c]x", "dx"));
    CHECK(wildmatch("[!a-c]x", "dx"));
    CHECK(wildmatch("[^a-c]x", "dx"));
    CHECK_FALSE(wildmatch("[!a-c]x", "bx"));
    CHECK_FALSE(wildmatch("[!a]", "/"));
    CHECK(wildmatch("[[:digit:]]*", "1abc"));
    CHECK_FALSE(wildmatch("[[:digit:]]*", "abc"));
    CHECK(wildmatch("[]]", "]"));
    CHECK(wildmatch("[[:]", "["));
    CHECK(wildmatch("\\*x", "*x"));
    CHECK_FALSE(wildmatch("\\*x", "ax"));
    CHECK(wildmatch("foo/**", "foo/a/b"));
    CHECK_FALSE(wildmatch("foo/*", "foo/a/b"));
    CHECK(wildmatch("foo/*/b", "foo/a/b"));
    CHECK(wildmatch("a*b*c", "aXbYc"));
    CHECK_FALSE(wildmatch("a*b*c", "aXbY"));
    CHECK(wildmatch("*", ""));
    CHECK_FALSE(wildmatch("?", ""));
    CHECK_FALSE(wildmatch("[a", "a"));
}

TEST_CASE("an exclude shields the names it matches, and a pattern with no slash matches the last part alone")
{
    const filter_list f = rules({"- *.tmp"});
    CHECK(f.check("a/b.tmp", false, "", false) == -1);
    CHECK(f.check("b.tmp", false, "", false) == -1);
    CHECK(f.check("a/b.txt", false, "", false) == 0);
}

TEST_CASE("a leading slash anchors at the transfer's top, a trailing one matches folders alone")
{
    const filter_list f = rules({"- /top.txt", "- cache/"});
    CHECK(f.check("top.txt", false, "", false) == -1);
    CHECK(f.check("sub/top.txt", false, "", false) == 0);
    CHECK(f.check("x/cache", true, "", false) == -1);
    CHECK(f.check("x/cache", false, "", false) == 0);
}

TEST_CASE("the first rule to match decides: an include before an exclude lets its name be deleted")
{
    const filter_list f = rules({"+ important.tmp", "- *.tmp"});
    CHECK(f.check("important.tmp", false, "", false) == 1);
    CHECK(f.check("x/important.tmp", false, "", false) == 1);
    CHECK(f.check("x.tmp", false, "", false) == -1);
}

TEST_CASE("protect and risk as the client sends them (-r, +r), and dir/*** for a folder and all in it")
{
    const filter_list f = rules({"+r keep/scratch/", "-r keep/***"});
    CHECK(f.check("keep", true, "", false) == -1);
    CHECK(f.check("keep/a/b", false, "", false) == -1);
    CHECK(f.check("x/keep/a", false, "", false) == -1);
    CHECK(f.check("keep/scratch", true, "", false) == 1);
    CHECK(f.check("kept", true, "", false) == 0);
}

TEST_CASE("a slash inside a pattern matches as many trailing parts, whole parts alone")
{
    const filter_list lit = rules({"- sub/deep"});
    CHECK(lit.check("a/sub/deep", true, "", false) == -1);
    CHECK(lit.check("sub/deep", true, "", false) == -1);
    CHECK(lit.check("xsub/deep", true, "", false) == 0);
    const filter_list w = rules({"- d*/x"});
    CHECK(w.check("a/dd/x", false, "", false) == -1);
    CHECK(w.check("dd/x", false, "", false) == -1);
    CHECK(w.check("x", false, "", false) == 0);
}

TEST_CASE("a negated rule shields what it does not match")
{
    const filter_list f = rules({"-! *.txt"});
    CHECK(f.check("a.bin", false, "", false) == -1);
    CHECK(f.check("a.txt", false, "", false) == 0);
}

TEST_CASE("an absolute rule ('/' modifier) matches from the folder the transfer's top is")
{
    const filter_list f = rules({"-/ /fotos/dest/abs.txt"});
    CHECK(f.check("abs.txt", false, "fotos/dest", false) == -1);
    CHECK(f.check("abs.txt", false, "fotos/other", false) == 0);
}

TEST_CASE("-C shields rsync's default CVS names, perishably")
{
    const filter_list f = rules({"-C"});
    CHECK(f.check("main.o", false, "", false) == -1);
    CHECK(f.check("x/.git", true, "", false) == -1);
    CHECK(f.check(".git", false, "", false) == 0);
    CHECK(f.check("main.c", false, "", false) == 0);
    CHECK(f.check("main.o", false, "", true) == 0);
}

TEST_CASE("sender-side rules shield nothing here, '!' clears the list, and merge files are refused")
{
    filter_list f = rules({"H secret", "- *.tmp", "!"});
    CHECK(f.check("secret", false, "", false) == 0);
    CHECK(f.check("a.tmp", false, "", false) == 0);
    CHECK(f.empty());
    std::string why;
    CHECK_FALSE(f.add(":- .rsync-filter", why));
    CHECK_FALSE(why.empty());
    CHECK_FALSE(f.add("- ", why));
    CHECK_FALSE(f.add("-q x", why));
}

namespace
{

// sync_run::excluded as it was, on fnmatch: a pattern with no slash against each part, one with a slash against each
// leading part of the path.
bool excluded_before(const std::vector<std::string>& patterns, const std::string& rel)
{
    std::string part;
    for (const auto& pat : patterns)
    {
        const bool whole = pat.find('/') != std::string::npos;
        for (size_t from = 0;;)
        {
            const size_t slash = rel.find('/', from);
            const size_t end = slash == std::string::npos ? rel.size() : slash;
            part.assign(rel, whole ? 0 : from, whole ? end : end - from);
            if (::fnmatch(pat.c_str(), part.c_str(), 0) == 0)
                return true;
            if (slash == std::string::npos)
                break;
            from = slash + 1;
        }
    }
    return false;
}

}   // namespace

TEST_CASE("sync's --exclude: every pattern it took before matches every path as fnmatch did")
{
    // The patterns sync's tests and man page use, and the corners of fnmatch's grammar.
    const std::vector<std::string> patterns = {
        "*.tmp", "**.md*", "node_modules", ".git", "*~", "#*#", ".#*", "a?c", "[abc]*", "[!a]*", "[^a]*",
        "[[:digit:]]*", "\\*x", "a[b", "sub/b.txt", "sub/*", "src/*.o", "*/cache", "a/**/b", "a*/b*", "?/?",
        "[a-c]/x", "*", "x*y*z", "deep/c.txt", "*.TXT", "a[]]b", "a\\[b",
    };
    const std::vector<std::string> paths = {
        "a.tmp", "x/a.tmp", "README.md", "doc/notes.md.bak", "node_modules", "node_modules/x/y.js", "a/node_modules",
        ".git/config", "x.txt~", "#x#", ".#lock", "abc", "a/c", "a/b/c", "b1", "1b", "*x", "ax", "a[b", "sub/b.txt",
        "sub/a/b.txt", "src/x.o", "src/x/y.o", "x/cache", "x/y/cache", "a/b", "a/x/y/b", "ab/bc", "a/b/c/d", "b/x",
        "deep/c.txt", "z/deep/c.txt", "A.TXT", "a]b", "a[b/c", "xay/z",
    };
    for (const auto& pat : patterns)
    {
        exclude_list now;
        now.add(pat);
        for (const auto& path : paths)
            CHECK_MESSAGE(now.excluded(path) == excluded_before({pat}, path), pat << " on " << path);
    }
    // And a list of them, as --exclude 'a, b, c' gives.
    exclude_list all;
    for (const auto& pat : patterns)
        all.add(pat);
    for (const auto& path : paths)
        CHECK_MESSAGE(all.excluded(path) == excluded_before(patterns, path), path);
}

TEST_CASE("sync's --exclude, new: '/x' from the top, 'x/' folders alone, '**' across folders")
{
    exclude_list top;
    top.add("/build");
    CHECK(top.excluded("build"));
    CHECK(top.excluded("build/out.o"));
    CHECK_FALSE(top.excluded("src/build"));
    CHECK_FALSE(top.excluded("src/build/out.o"));

    exclude_list deep;
    deep.add("/src/*.o");
    CHECK(deep.excluded("src/a.o"));
    CHECK_FALSE(deep.excluded("src/x/a.o"));   // rsync's '*' stays within one part
    CHECK_FALSE(deep.excluded("lib/src/a.o"));

    exclude_list folders;
    folders.add("cache/");
    CHECK(folders.excluded("cache", true));
    CHECK(folders.excluded("x/cache/y.bin"));
    CHECK_FALSE(folders.excluded("cache"));          // a file of that name stays
    CHECK_FALSE(folders.excluded("x/cache", false));

    exclude_list across;
    across.add("/a/**/z");
    CHECK(across.excluded("a/z") == false);
    CHECK(across.excluded("a/b/z"));
    CHECK(across.excluded("a/b/c/z/w"));
    CHECK_FALSE(across.excluded("q/a/b/z"));

    exclude_list none;
    none.add("");
    none.add("/");
    CHECK(none.empty());
}
