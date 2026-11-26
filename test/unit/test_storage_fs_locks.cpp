// The file layer's write locks: who they keep from what, at which depth, for how long, and the If header that
// gives their tokens.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/storage/fs_locks.h"

using namespace socketley::fs;

namespace
{

constexpr int64_t t0 = 1'700'000'000'000;

lock_entry take(lock_table& t, std::string_view root, bool infinite, lock_scope scope, std::string who,
                fs_err want = fs_err::ok, uint32_t timeout = 0, int64_t now = t0)
{
    lock_entry e;
    REQUIRE(t.lock("b", root, infinite, scope, timeout, "<D:owner>x</D:owner>", std::move(who), now, e) == want);
    return e;
}

fs_err change(const lock_table& t, std::string_view path, std::vector<std::string> tokens, std::string_view who,
              bool tree = false, bool binding = false, int64_t now = t0)
{
    return t.may_change("b", path, tree, binding, tokens, who, now);
}

}   // namespace

TEST_CASE("a lock on a file keeps everyone but its holder with its token from changing it")
{
    lock_table t;
    CHECK(change(t, "a.txt", {}, "bob") == fs_err::ok);
    const lock_entry e = take(t, "a.txt", true, lock_scope::exclusive, "ann");
    CHECK(e.token.starts_with("opaquelocktoken:"));
    CHECK(e.token.size() == 16 + 32);
    CHECK_FALSE(e.infinite);
    CHECK(e.timeout_s == lock_table::default_timeout_s);
    CHECK(change(t, "a.txt", {}, "ann") == fs_err::lock_conflict);
    CHECK(change(t, "a.txt", {e.token}, "ann") == fs_err::ok);
    CHECK(change(t, "a.txt", {e.token}, "bob") == fs_err::lock_conflict);
    CHECK(change(t, "b.txt", {}, "bob") == fs_err::ok);
    CHECK(change(t, "a.txt.bak", {}, "bob") == fs_err::ok);
    // A second lock on it is refused, shared or not; another file's is not.
    take(t, "a.txt", false, lock_scope::exclusive, "bob", fs_err::lock_conflict);
    take(t, "a.txt", false, lock_scope::shared, "bob", fs_err::lock_conflict);
    take(t, "b.txt", false, lock_scope::exclusive, "bob");
    CHECK(t.size() == 2);
}

TEST_CASE("a folder's lock at depth infinity covers everything under it, and at depth 0 the folder and its names")
{
    lock_table t;
    const lock_entry deep = take(t, "docs/", true, lock_scope::exclusive, "ann");
    CHECK(change(t, "docs/x/y/z.txt", {}, "bob") == fs_err::lock_conflict);
    CHECK(change(t, "docs/x/y/z.txt", {deep.token}, "ann") == fs_err::ok);
    CHECK(change(t, "docsx/z.txt", {}, "bob") == fs_err::ok);
    CHECK(change(t, "other/z.txt", {}, "bob") == fs_err::ok);
    take(t, "docs/x/", false, lock_scope::shared, "bob", fs_err::lock_conflict);
    CHECK(t.covers(deep.token, "b", "docs/a/b", t0));
    CHECK_FALSE(t.covers(deep.token, "b", "other", t0));
    CHECK_FALSE(t.covers(deep.token, "c", "docs/a/b", t0));

    lock_table s;
    const lock_entry flat = take(s, "photos/", false, lock_scope::exclusive, "ann");
    // A file in it may be written over, but not made or removed, since that changes the folder.
    CHECK(change(s, "photos/1.jpg", {}, "bob") == fs_err::ok);
    CHECK(change(s, "photos/1.jpg", {}, "bob", false, true) == fs_err::lock_conflict);
    CHECK(change(s, "photos/1.jpg", {flat.token}, "ann", false, true) == fs_err::ok);
    CHECK(change(s, "photos/deeper/1.jpg", {}, "bob", false, true) == fs_err::ok);
    CHECK(change(s, "photos/", {}, "bob") == fs_err::lock_conflict);
    // Its files may be locked on their own.
    take(s, "photos/1.jpg", false, lock_scope::exclusive, "bob");

    // A folder's removal needs the token of every lock under it.
    lock_table u;
    const lock_entry inner = take(u, "a/b/c.txt", false, lock_scope::exclusive, "ann");
    CHECK(change(u, "a/", {}, "ann", true) == fs_err::lock_conflict);
    CHECK(change(u, "a/", {inner.token}, "ann", true) == fs_err::ok);
    CHECK(change(u, "a/", {}, "ann", false) == fs_err::ok);
    // And a lock to the bottom of a folder that holds a lock of another's is refused.
    take(u, "a/", true, lock_scope::exclusive, "bob", fs_err::lock_conflict);
    take(u, "a/", false, lock_scope::exclusive, "bob");
}

TEST_CASE("shared locks stand beside each other and keep out an exclusive one, and any one of them lets a change by")
{
    lock_table t;
    const lock_entry a = take(t, "f", false, lock_scope::shared, "ann");
    const lock_entry b = take(t, "f", false, lock_scope::shared, "bob");
    CHECK(a.token != b.token);
    take(t, "f", false, lock_scope::exclusive, "cat", fs_err::lock_conflict);
    CHECK(change(t, "f", {}, "ann") == fs_err::lock_conflict);
    CHECK(change(t, "f", {a.token}, "ann") == fs_err::ok);
    CHECK(change(t, "f", {b.token}, "bob") == fs_err::ok);
    CHECK(change(t, "f", {a.token}, "bob") == fs_err::lock_conflict);
    CHECK(t.locks_on("b", "f", t0).size() == 2);
}

TEST_CASE("the bucket's own lock reaches every file in it")
{
    lock_table t;
    const lock_entry e = take(t, "", true, lock_scope::exclusive, "ann");
    CHECK(change(t, "x", {}, "bob") == fs_err::lock_conflict);
    CHECK(change(t, "x/y/z", {e.token}, "ann") == fs_err::ok);
    CHECK(t.may_change("other", "x", false, false, {}, "bob", t0) == fs_err::ok);
}

TEST_CASE("a lock times out, is refreshed by its holder alone, and is given up by its holder alone")
{
    lock_table t;
    const lock_entry e = take(t, "f", false, lock_scope::exclusive, "ann", fs_err::ok, 10);
    CHECK(e.expires_ms == t0 + 10'000);
    CHECK(change(t, "f", {}, "bob", false, false, t0 + 9'999) == fs_err::lock_conflict);
    CHECK(change(t, "f", {}, "bob", false, false, t0 + 10'000) == fs_err::ok);
    // Asked for longer than the bound, given the bound.
    lock_entry r;
    CHECK(t.refresh(e.token, "ann", 999'999, t0 + 5'000, r) == fs_err::ok);
    CHECK(r.timeout_s == lock_table::max_timeout_s);
    CHECK(r.expires_ms == t0 + 5'000 + 3600'000);
    CHECK(t.refresh(e.token, "bob", 10, t0 + 5'000, r) == fs_err::access);
    CHECK(t.refresh("opaquelocktoken:nothing", "ann", 10, t0, r) == fs_err::precondition);
    CHECK(change(t, "f", {}, "bob", false, false, t0 + 20'000) == fs_err::lock_conflict);
    CHECK(t.unlock("b", "f", e.token, "bob", t0) == fs_err::access);
    CHECK(t.unlock("b", "g", e.token, "ann", t0) == fs_err::conflict);
    CHECK(t.unlock("b", "f", e.token, "ann", t0) == fs_err::ok);
    CHECK(t.size() == 0);
    CHECK(change(t, "f", {}, "bob") == fs_err::ok);
    // A lock that ran out takes no room and lets a new one be taken.
    take(t, "g", false, lock_scope::exclusive, "ann", fs_err::ok, 1);
    take(t, "g", false, lock_scope::exclusive, "bob", fs_err::ok, 0, t0 + 1'000);
    t.sweep(t0 + 1'000);
    CHECK(t.size() == 1);
    // A folder's lock is unlocked from a file it covers too.
    const lock_entry d = take(t, "dir/", true, lock_scope::exclusive, "ann");
    CHECK(t.unlock("b", "dir/f", d.token, "ann", t0) == fs_err::ok);
}

TEST_CASE("the locks of what is removed or moved go with it, and another shard's are taken in and forgotten")
{
    lock_table t;
    take(t, "a/1", false, lock_scope::exclusive, "ann");
    take(t, "a/b/2", false, lock_scope::exclusive, "ann");
    take(t, "ab", false, lock_scope::exclusive, "ann");
    t.drop("b", "a/", true);
    CHECK(t.size() == 1);
    CHECK(t.locks_on("b", "ab", t0).size() == 1);
    t.drop("b", "ab", false);
    CHECK(t.size() == 0);

    lock_table one, two;
    const lock_entry e = take(one, "x/", true, lock_scope::shared, "ann", fs_err::ok, 30);
    lock_entry back;
    REQUIRE(decode_lock(encode_lock(e), back));
    CHECK(back == e);
    two.apply(back);
    CHECK(two.may_change("b", "x/y", false, false, {}, "bob", t0) == fs_err::lock_conflict);
    CHECK(two.all(t0).size() == 1);
    two.forget(e.token);
    CHECK(two.size() == 0);
    std::string cut = encode_lock(e);
    cut.pop_back();
    CHECK_FALSE(decode_lock(cut, back));
    CHECK_FALSE(decode_lock(encode_lock(e) + "x", back));
}

TEST_CASE("one principal holds a bounded number of locks and all owners a bounded number of bytes, which leaves the "
          "others theirs (audit full-1 M3: 65,536 for everyone together, and 8 KiB of owner each)")
{
    lock_table t;
    lock_entry e;
    // Shared locks of one file stand beside each other, so one user could take the whole table with them.
    size_t taken = 0;
    while (t.lock("b", "x", false, lock_scope::shared, 600, "o", "mallory", 1000, e) == fs_err::ok && taken < 70000)
        ++taken;
    CHECK(taken == lock_table::max_locks_each);
    CHECK(t.lock("b", "x", false, lock_scope::shared, 600, "o", "mallory", 1000, e) == fs_err::busy);
    // Another user's lock is taken all the same, and mallory's again once one of hers is given up or runs out.
    CHECK(t.lock("b", "y", false, lock_scope::exclusive, 600, "o", "alice", 1000, e) == fs_err::ok);
    lock_entry hers;
    REQUIRE(t.lock("b", "z", false, lock_scope::shared, 600, "o", "bob", 1000, hers) == fs_err::ok);
    REQUIRE(t.unlock("b", "z", hers.token, "bob", 1000) == fs_err::ok);
    t.sweep(1000 + 601 * 1000);
    CHECK(t.size() == 0);
    CHECK(t.lock("b", "x", false, lock_scope::shared, 600, "o", "mallory", 700000, e) == fs_err::ok);

    // The owners' bytes together: 8 KiB each from many principals stops at max_owner_bytes, not at 512 MiB.
    lock_table big;
    const std::string owner(8192, 'o');
    size_t kept = 0;
    for (size_t i = 0; i < 5000; ++i)
        kept += big.lock("b", "x", false, lock_scope::shared, 600, owner, "user" + std::to_string(i), 1000, e) == fs_err::ok;
    CHECK(kept == lock_table::max_owner_bytes / owner.size());
    CHECK(big.lock("b", "x", false, lock_scope::shared, 600, "", "late", 1000, e) == fs_err::ok);
}

TEST_CASE("the table is given a page at a time, in the tokens' order, every live lock once (audit full-1 M3: a dump "
          "cut at 4 MiB was taken for the whole table)")
{
    lock_table t;
    lock_entry e;
    const std::string owner(4000, 'o');
    for (size_t i = 0; i < 300; ++i)
        REQUIRE(t.lock("b", "f" + std::to_string(i), false, lock_scope::exclusive, 600, owner, "u" + std::to_string(i % 7),
                       1000, e) == fs_err::ok);
    // One that ran out is in no page.
    REQUIRE(t.lock("b", "gone", false, lock_scope::exclusive, 1, "o", "u", 1000, e) == fs_err::ok);
    lock_table copy;
    std::string after;
    size_t pages = 0;
    for (bool more = true; more && pages < 100; ++pages)
    {
        const std::vector<lock_entry> some = t.page(after, 64 * 1024, 5000, more);
        REQUIRE(!some.empty());
        CHECK(some.size() <= 17);
        for (const lock_entry& one : some)
        {
            CHECK(one.token > after);
            after = one.token;
            copy.apply(one);
        }
    }
    CHECK(pages > 15);
    CHECK(copy.size() == 300);
    // Past the last token there is nothing more, and room for less than one lock still gives one.
    bool more = true;
    CHECK(t.page(after, 64 * 1024, 5000, more).empty());
    CHECK_FALSE(more);
    CHECK(t.page({}, 1, 5000, more).size() == 1);
    CHECK(more);
}

TEST_CASE("an If header gives its lists, its tokens and its ETags, and what is not one is refused")
{
    if_header h = parse_if("(<opaquelocktoken:abc>)");
    REQUIRE(h.ok);
    REQUIRE(h.lists.size() == 1);
    CHECK(h.lists[0].resource.empty());
    CHECK(h.lists[0].conditions[0].value == "opaquelocktoken:abc");
    CHECK(submitted_tokens(h) == std::vector<std::string>{"opaquelocktoken:abc"});

    h = parse_if("<http://h/~dav/b/f> (<opaquelocktoken:1> [\"e1\"]) (Not <DAV:no-lock>) <http://h/~dav/b/g> (<t2>)");
    REQUIRE(h.ok);
    REQUIRE(h.lists.size() == 3);
    CHECK(h.lists[0].resource == "http://h/~dav/b/f");
    CHECK(h.lists[0].conditions.size() == 2);
    CHECK(h.lists[0].conditions[1].etag);
    CHECK(h.lists[0].conditions[1].value == "\"e1\"");
    CHECK(h.lists[1].resource == "http://h/~dav/b/f");
    CHECK(h.lists[1].conditions[0].negated);
    CHECK(h.lists[2].resource == "http://h/~dav/b/g");
    CHECK(submitted_tokens(h) == std::vector<std::string>{"opaquelocktoken:1", "DAV:no-lock", "t2"});

    for (const char* bad : {"", "   ", "()", "(<a>", "<a>", "(x)", "(<a>) <b>", "<a> (<b>) (<c>) x", "([e)", "(Not)"})
        CHECK_FALSE_MESSAGE(parse_if(bad).ok, bad);
}

TEST_CASE("the folder a name is in")
{
    CHECK(parent_folder("a/b/c") == "a/b/");
    CHECK(parent_folder("a/b/") == "a/");
    CHECK(parent_folder("a") == "");
    CHECK(parent_folder("a/") == "");
    CHECK(parent_folder("") == "");
    CHECK(lock_covers("a/", true, "a/b"));
    CHECK_FALSE(lock_covers("a/", false, "a/b"));
    CHECK(lock_covers("a/", false, "a/"));
    CHECK_FALSE(lock_covers("a", true, "a/b"));
}
