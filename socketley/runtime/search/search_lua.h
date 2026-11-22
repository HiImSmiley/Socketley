#pragma once
// A search runtime's script: on_index(index, doc) changes a document before it is analysed, nil dropping it;
// on_search(index, query, who) changes a search before it runs, nil keeping it; on_results(index, query, r) changes
// what a search answers; on_task(task) is told each task done.  The first three run inline, on the path of each
// document and each search, so they cannot wait; on_task runs on a coroutine and may.  Each is looked up among the
// script's globals when it is called.
#include <cstdint>
#include <string>

#include "../../shared/json/json_doc.h"

class search_instance;

namespace socketley::search
{

class search_lua
{
public:
    explicit search_lua(search_instance& owner) : m_owner(owner) {}

    enum class verdict : uint8_t
    {
        keep,      // as it was
        changed,   // replaced by what the script answered
        drop,      // on_index answered nil
        failed,    // the script raised or answered what is not a table; `why` says which
    };

    bool wants_index();
    bool wants_search();
    bool wants_results();
    bool wants_task();

    verdict index_doc(const std::string& index, json::jvalue& doc, std::string& why);
    // `who` is the asker as a JSON object.
    verdict search(const std::string& index, json::jvalue& query, const std::string& who, std::string& why);
    // `result` is the search's JSON answer, replaced when the script changes it.
    verdict results(const std::string& index, const json::jvalue& query, std::string& result, std::string& why);
    void task(const std::string& task_json);

private:
    search_instance& m_owner;
};

}   // namespace socketley::search
