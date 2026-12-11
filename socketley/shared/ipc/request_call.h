#pragma once
// The replies of one request fanned out to several shards, kept slot by slot in the order the requester asked and put
// back together once every crossing it waits on has answered.
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace socketley::ipc
{

// What a part whose shard failed makes of its slot's answer.
enum class partial_failure : uint8_t
{
    in_place,   // the part holds its error and the merge reads it beside the others
    whole,      // the first failed part's error is the slot's whole answer
    skip,       // the part is left out and the merge reads the others
};

// A short vector with its first element inline, because nearly every slot has one part and two vectors each were most
// of what a crossed pipeline allocated.
template <class T>
struct first_inline
{
    T              first{};
    std::vector<T> rest;
    uint32_t       n{0};

    size_t size() const { return n; }
    bool empty() const { return n == 0; }
    T&       operator[](size_t i)       { return i == 0 ? first : rest[i - 1]; }
    const T& operator[](size_t i) const { return i == 0 ? first : rest[i - 1]; }
    void assign(size_t count, const T& v)
    {
        n     = static_cast<uint32_t>(count);
        first = v;
        rest.assign(count > 1 ? count - 1 : 0, v);
    }
    void push_back(T v)
    {
        if (n == 0)
            first = std::move(v);
        else
            rest.push_back(std::move(v));
        ++n;
    }

    template <class Q, class E>
    struct iter
    {
        Q*     q;
        size_t i;
        E& operator*() const { return (*q)[i]; }
        iter& operator++() { ++i; return *this; }
        bool operator!=(const iter& o) const { return i != o.i; }
    };
    iter<first_inline, T>             begin()       { return {this, 0}; }
    iter<first_inline, T>             end()         { return {this, n}; }
    iter<const first_inline, const T> begin() const { return {this, 0}; }
    iter<const first_inline, const T> end()   const { return {this, n}; }
};

// One piece of a crossing: the call it answers, the slot of that call and the part of the slot.
struct call_target
{
    uint64_t call{0};
    uint32_t slot{0};
    uint32_t part{0};
};

// A request's slots, one per command in the order the requester gave them, each with the parts its answer needs, and
// the crossings still owed an answer; `Tag` is what the owner keeps per slot to merge its parts by.
template <class Tag, partial_failure Rule>
struct request_call
{
    enum part_state : uint8_t
    {
        part_owed,
        part_answered,
        part_failed,
    };

    struct slot
    {
        first_inline<std::string> parts;
        first_inline<uint8_t>     state;
        uint32_t                  left{0};
        Tag                       tag{};
        bool                      any_failed{false};
    };

    // The parts of a slot that answered, which is what a merge reads under skip.
    struct answered_parts
    {
        const slot* s;

        struct iter
        {
            const slot* s;
            size_t      i;
            void next_answered() { while (i < s->parts.size() && s->state[i] == part_failed) ++i; }
            const std::string& operator*() const { return s->parts[i]; }
            iter& operator++() { ++i; next_answered(); return *this; }
            bool operator!=(const iter& o) const { return i != o.i; }
        };
        iter begin() const { iter it{s, 0}; it.next_answered(); return it; }
        iter end() const { return {s, s->parts.size()}; }
        size_t size() const
        {
            size_t k = 0;
            for (size_t i = 0; i < s->parts.size(); ++i)
                k += s->state[i] != part_failed;
            return k;
        }
        bool empty() const { return size() == 0; }
        const std::string& operator[](size_t k) const
        {
            iter it = begin();
            while (k-- > 0)
                ++it;
            return *it;
        }
    };

    std::vector<slot> slots;
    uint32_t          outstanding{0};

    // A slot whose answer needs `parts` pieces, returning its index.
    uint32_t open(Tag tag, uint32_t parts)
    {
        const auto idx = static_cast<uint32_t>(slots.size());
        slot& s = slots.emplace_back();
        s.tag = std::move(tag);
        // A fresh slot already holds one empty part, so one part is only counted.
        if (parts == 1)
        {
            s.parts.n = 1;
            s.state.n = 1;
            s.state.first = part_owed;
        }
        else
        {
            s.parts.assign(parts, std::string{});
            s.state.assign(parts, part_owed);
        }
        s.left = parts;
        return idx;
    }

    // A slot answered on the spot, holding its place in the order with what was answered.
    void answered(Tag tag, std::string&& reply)
    {
        slot& s = slots.emplace_back();
        s.tag = std::move(tag);
        s.parts.push_back(std::move(reply));
        s.state.push_back(part_answered);
        s.left = 0;
    }

    // A part's answer, taken once: false for a slot or part out of range or one already settled.
    bool fill(uint32_t si, uint32_t part, std::string_view reply)
    {
        slot* s = settle(si, part, part_answered);
        if (!s)
            return false;
        s->parts[part].assign(reply);
        return true;
    }
    bool fill(uint32_t si, uint32_t part, std::string&& reply)
    {
        slot* s = settle(si, part, part_answered);
        if (!s)
            return false;
        s->parts[part] = std::move(reply);
        return true;
    }

    // A part whose shard failed, settled once under the rule: `write(std::string&)` puts its error in the part's
    // place, which skip does not keep.
    template <class Write>
    bool fail(uint32_t si, uint32_t part, Write&& write)
    {
        slot* s = settle(si, part, part_failed);
        if (!s)
            return false;
        s->any_failed = true;
        if constexpr (Rule != partial_failure::skip)
        {
            s->parts[part].clear();
            write(s->parts[part]);
        }
        return true;
    }

    // One more crossing owed an answer.
    void expect() { ++outstanding; }
    // One more crossing answered, true once none is owed.
    bool arrive()
    {
        if (outstanding > 0)
            --outstanding;
        return outstanding == 0;
    }
    bool complete() const { return outstanding == 0; }

    // Every slot in the order opened, merged by `merge(tag, parts)`; under whole a slot with a failed part is that
    // part's error instead, and under skip `parts` holds only the parts that answered.
    template <class Merge>
    void render(std::string& out, Merge&& merge) const
    {
        for (const slot& s : slots)
        {
            if constexpr (Rule == partial_failure::whole)
            {
                if (s.any_failed)
                {
                    for (size_t i = 0; i < s.parts.size(); ++i)
                        if (s.state[i] == part_failed)
                        {
                            out.append(s.parts[i]);
                            break;
                        }
                    continue;
                }
            }
            if constexpr (Rule == partial_failure::skip)
                merge(s.tag, answered_parts{&s});
            else
                merge(s.tag, s.parts);
        }
    }

private:
    slot* settle(uint32_t si, uint32_t part, uint8_t to)
    {
        if (si >= slots.size())
            return nullptr;
        slot& s = slots[si];
        if (part >= s.parts.size() || s.state[part] != part_owed)
            return nullptr;
        s.state[part] = to;
        if (s.left > 0)
            --s.left;
        return &s;
    }
};

// A crossing's answer laid frame by frame (`take`) into the calls its targets name, a call `find` no longer has (its
// requester gone) read past, the targets past the last frame failed with `why` (`short_why` when an ok answer ran
// short), and each call met told once after every fill that a crossing is in, `done(id)` for each that completed.
// Storage's collectors and a search fan-out get one reply per sibling from each_peer and reach a call through fill
// and fail, not through this.
template <class Take, class Find, class Fail, class Done>
void settle_crossing(std::span<const call_target> targets, bool ok, Take&& take, std::string_view why,
                     std::string_view short_why, Find&& find, Fail&& fail, Done&& done, std::vector<uint64_t>& touched)
{
    touched.clear();
    using call_ptr = decltype(find(uint64_t{}));
    uint64_t cur_id = 0;
    call_ptr cur    = nullptr;
    auto call_of = [&](uint64_t id) -> call_ptr {
        if (id != cur_id || touched.empty())
        {
            cur_id = id;
            cur    = find(id);
            if (cur)
                touched.push_back(id);
        }
        return cur;
    };

    size_t i = 0;
    if (ok)
    {
        for (; i < targets.size(); ++i)
        {
            std::string_view one;
            if (!take(one))
                break;
            const call_target& t = targets[i];
            if (const call_ptr c = call_of(t.call))
                c->fill(t.slot, t.part, one);
        }
        if (i < targets.size())
            why = short_why;
    }
    for (; i < targets.size(); ++i)
    {
        const call_target& t = targets[i];
        if (const call_ptr c = call_of(t.call))
            fail(*c, t.slot, t.part, why);
    }

    // After every fill, because what `done` runs may drop another call this crossing also answered.
    for (const uint64_t id : touched)
        if (const call_ptr c = find(id); c && c->arrive())
            done(id);
}

}   // namespace socketley::ipc
