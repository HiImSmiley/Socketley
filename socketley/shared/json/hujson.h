#pragma once
// HuJSON, the JSON with comments and trailing commas that Tailscale's policy files are written in, read as strict JSON:
// each comment and each trailing comma becomes blanks of its length (line breaks kept), so the strict reader's error
// offset is the file's own, then json_reader reads it with its rules (shortest UTF-8, no name twice, bounded depth).
#include <cstddef>
#include <string>
#include <string_view>

#include "json_doc.h"

namespace socketley::json
{

struct hujson_error
{
    size_t line{0};
    size_t column{0};
    std::string why;
    // "line 3, column 7: why", the form a log line and an answer give it in.
    std::string text() const;
};

// The text with its comments and trailing commas blanked; false at a comment never closed, with `at` its offset.
bool standardize(std::string_view in, std::string& out, size_t& at);

// The document of `in`; false with `err` naming where, 1-based.
bool read_hujson(std::string_view in, jvalue& out, hujson_error& err, json_policy policy = {});

}   // namespace socketley::json
