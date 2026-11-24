#pragma once
// A source's answer to a search runtime's `{"cdc":{...}}` call (a db's, an idp's, a mail or storage runtime's change
// feed) read apart from the runtime: whether it was a page of changes, the events in their order -- a reset, a put,
// a delete, a synced, which a stream::cdc_reader takes, and a live field's value, which the index sets at once --
// and where to ask from next.  Fuzzed by test/fuzz/fuzz_search_cdc.cpp.
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/http/sse.h"

namespace socketley::search
{

struct source_event
{
    socketley::http::sse::received ev;   // its id (the change number), name and data as JSON text
    // A live event (x-socketley-live): one document's field, or every document's (`every`), set to a string, a
    // boolean's text, or nothing; `snapshot` where it speaks for every live value as of its number.
    bool live{false};
    bool every{false}, snapshot{false};
    uint64_t at{0};
    std::string id, field;
    std::optional<std::string> value;
    bool usable{false};   // a live event with an id (or every) and a field
};

struct source_reply
{
    // Why the answer is not a page of changes, as the source's state says it: "" for a page.
    enum class kind : uint8_t { page, not_json, refused } k{kind::page};
    std::string status, message;   // a refusal's
    std::optional<uint32_t> shards;   // the shards a source that keeps one feed each says it has (1..256)
    std::vector<source_event> events;
    std::string after;   // the next page of a copy starts after this id
    uint64_t at{0};      // ... of the copy made at this change number
    bool more{false};    // the next page is there at once
};

// The answer read; never fails, `out.k` says what it was.
void read_source_reply(std::string_view reply, source_reply& out);

}   // namespace socketley::search
