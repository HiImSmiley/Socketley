// rsync's filter rules as a drive's rsync receiver applies them to --delete (rsync_filter.h): rsync's wildmatch, and
// which names each kind of rule shields.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "runtime/storage/sftp/rsync_filter.h"

using socketley::storage::rsync::filter_list;
using socketley::storage::rsync::wildmatch;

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
