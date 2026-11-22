#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "../../socketley/shared/ipc/request_call.h"

#include <map>
#include <string>
#include <string_view>
#include <vector>

using socketley::ipc::call_target;
using socketley::ipc::partial_failure;
using socketley::ipc::request_call;
using socketley::ipc::settle_crossing;

namespace
{

struct tag
{
    char name{'?'};
};

// Each slot as `<name><count>[part,part,...]`, so order, count and every part's bytes are all in the string.
template <class Call>
std::string rendered(const Call& c)
{
    std::string out;
    c.render(out, [&](const tag& t, const auto& parts) {
        out.push_back(t.name);
        out.append(std::to_string(parts.size()));
        out.push_back('[');
        bool first = true;
        for (const auto& p : parts)
        {
            if (!first)
                out.push_back(',');
            first = false;
            out.append(p);
        }
        out.push_back(']');
    });
    return out;
}

// A requester's calls by id, gone from the table once the requester is.
template <partial_failure Rule>
struct owner
{
    using call = request_call<tag, Rule>;
    std::map<uint64_t, call> calls;
    std::vector<uint64_t>    done;
    std::vector<std::string> failed_with;
    std::vector<uint64_t>    touched;

    // One crossing's answer, its frames given in order and `ok` false for a crossing that never reached its shard.
    void answer(const std::vector<call_target>& targets, const std::vector<std::string>& frames, bool ok = true,
                std::string_view why = "unreachable")
    {
        size_t next = 0;
        settle_crossing(
            targets, ok,
            [&](std::string_view& one) {
                if (next >= frames.size())
                    return false;
                one = frames[next++];
                return true;
            },
            why, "short",
            [&](uint64_t id) -> call* {
                const auto it = calls.find(id);
                return it == calls.end() ? nullptr : &it->second;
            },
            [&](call& c, uint32_t slot, uint32_t part, std::string_view w) {
                failed_with.emplace_back(w);
                c.fail(slot, part, [&](std::string& in) { in.append("ERR ").append(w); });
            },
            [&](uint64_t id) { done.push_back(id); }, touched);
    }
};

}   // namespace

TEST_CASE("slots answer in the order opened once every crossing is in")
{
    owner<partial_failure::in_place> o;
    auto& c = o.calls[1];
    c.answered(tag{'h'}, "here");
    CHECK(c.open(tag{'a'}, 1) == 1);
    CHECK(c.open(tag{'b'}, 2) == 2);
    c.expect();
    c.expect();
    CHECK_FALSE(c.complete());

    o.answer({{1, 1, 0}, {1, 2, 0}}, {"a0", "b0"});
    CHECK(o.done.empty());
    CHECK(c.slots[1].left == 0);
    CHECK(c.slots[2].left == 1);
    CHECK_FALSE(c.complete());

    o.answer({{1, 2, 1}}, {"b1"});
    CHECK(o.done == std::vector<uint64_t>{1});
    CHECK(c.complete());
    CHECK(c.slots[2].left == 0);
    CHECK(rendered(c) == "h1[here]a1[a0]b2[b0,b1]");
}

TEST_CASE("answers out of order land in their own places, and a part is taken once")
{
    owner<partial_failure::in_place> o;
    auto& c = o.calls[7];
    c.open(tag{'m'}, 3);
    c.open(tag{'s'}, 1);
    c.fill(1, 0, std::string("local"));
    c.expect();
    c.expect();

    o.answer({{7, 0, 2}, {7, 0, 0}}, {"third", "first"});
    CHECK(o.done.empty());
    o.answer({{7, 0, 1}, {7, 0, 0}}, {"second", "again"});
    CHECK(o.done == std::vector<uint64_t>{7});
    CHECK(rendered(c) == "m3[first,second,third]s1[local]");

    CHECK_FALSE(c.fill(0, 1, std::string_view("late")));
    CHECK_FALSE(c.fill(5, 0, std::string_view("no slot")));
    CHECK_FALSE(c.fill(0, 9, std::string_view("no part")));
    CHECK_FALSE(c.fail(0, 2, [](std::string& in) { in = "late error"; }));
    CHECK(rendered(c) == "m3[first,second,third]s1[local]");
}

TEST_CASE("a failed part, under each rule")
{
    const std::vector<call_target> targets{{1, 0, 0}, {1, 0, 1}, {1, 0, 2}, {1, 1, 0}};

    SUBCASE("in place: the error stands as the part and the merge reads it")
    {
        owner<partial_failure::in_place> o;
        auto& c = o.calls[1];
        c.open(tag{'k'}, 3);
        c.open(tag{'n'}, 1);
        c.expect();
        o.answer(targets, {"x", "y"});
        CHECK(o.done == std::vector<uint64_t>{1});
        CHECK(o.failed_with == std::vector<std::string>{"short", "short"});
        CHECK(c.slots[0].left == 0);
        CHECK(rendered(c) == "k3[x,y,ERR short]n1[ERR short]");
    }

    SUBCASE("whole: the slot's answer is its first failed part alone")
    {
        owner<partial_failure::whole> o;
        auto& c = o.calls[1];
        c.open(tag{'k'}, 3);
        c.open(tag{'n'}, 1);
        c.open(tag{'f'}, 1);
        c.fill(2, 0, std::string("fine"));
        c.expect();
        o.answer(targets, {"x", "y"});
        CHECK(o.done == std::vector<uint64_t>{1});
        CHECK(rendered(c) == "ERR shortERR shortf1[fine]");
    }

    SUBCASE("skip: the merge reads the parts that answered")
    {
        owner<partial_failure::skip> o;
        auto& c = o.calls[1];
        c.open(tag{'k'}, 3);
        c.open(tag{'n'}, 1);
        c.expect();
        o.answer({{1, 0, 0}, {1, 0, 1}, {1, 0, 2}}, {"x"});
        o.answer({{1, 1, 0}}, {}, false);
        CHECK(o.failed_with == std::vector<std::string>{"short", "short", "unreachable"});
        CHECK(c.slots[0].parts[1].empty());
        CHECK(rendered(c) == "k1[x]n0[]");
    }

    SUBCASE("a crossing that never reached its shard fails every part it carried")
    {
        owner<partial_failure::in_place> o;
        auto& c = o.calls[1];
        c.open(tag{'k'}, 3);
        c.open(tag{'n'}, 1);
        c.expect();
        o.answer(targets, {"never", "read"}, false, "gone");
        CHECK(o.done == std::vector<uint64_t>{1});
        CHECK(rendered(c) == "k3[ERR gone,ERR gone,ERR gone]n1[ERR gone]");
    }
}

TEST_CASE("a requester gone while its pieces crossed is read past")
{
    owner<partial_failure::in_place> o;
    o.calls[1].open(tag{'a'}, 2);
    o.calls[1].expect();
    o.calls[2].open(tag{'b'}, 1);
    o.calls[2].expect();
    o.calls[3].open(tag{'c'}, 1);
    o.calls[3].expect();

    // Call 2's requester left: its frame is still read, so call 3's lines up.
    o.calls.erase(2);
    o.answer({{1, 0, 0}, {1, 0, 1}, {2, 0, 0}, {3, 0, 0}}, {"a0", "a1", "b0", "c0"});
    CHECK(o.touched == std::vector<uint64_t>{1, 3});
    CHECK(o.done == std::vector<uint64_t>{1, 3});
    CHECK(rendered(o.calls[1]) == "a2[a0,a1]");
    CHECK(rendered(o.calls[3]) == "c1[c0]");
}

TEST_CASE("a call another call's completion drops is not told")
{
    owner<partial_failure::in_place> o;
    o.calls[1].open(tag{'a'}, 1);
    o.calls[1].expect();
    o.calls[2].open(tag{'b'}, 1);
    o.calls[2].expect();

    size_t next = 0;
    const std::vector<std::string> frames{"a0", "b0"};
    const std::vector<call_target> targets{{1, 0, 0}, {2, 0, 0}};
    std::vector<uint64_t> done;
    settle_crossing(
        targets, true,
        [&](std::string_view& one) {
            if (next >= frames.size())
                return false;
            one = frames[next++];
            return true;
        },
        "", "",
        [&](uint64_t id) -> owner<partial_failure::in_place>::call* {
            const auto it = o.calls.find(id);
            return it == o.calls.end() ? nullptr : &it->second;
        },
        [](auto&, uint32_t, uint32_t, std::string_view) {},
        [&](uint64_t id) {
            done.push_back(id);
            o.calls.erase(2);
        },
        o.touched);
    CHECK(done == std::vector<uint64_t>{1});
    CHECK(o.calls.count(2) == 0);
}
