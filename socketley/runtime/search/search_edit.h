#pragma once
// The function POST /indexes/<uid>/documents/edit runs over each document (Meilisearch's editDocumentsByFunction):
// the part of Rhai such a function is written in, read once and then run over every document the filter leaves.
//
// What it reads: statements apart by `;` or by line; `let` and `const`; `if` / `else if` / `else`; assignment (`=`,
// `+=`, `-=`, `*=`, `/=`, `%=`) to a variable, to `a.b` or to `a["b"]` / `a[0]`; `doc = ()`, which deletes the
// document; literals -- integers, floats, "strings", `templates with ${expressions}`, true, false, (), [arrays] and
// #{maps}; `||`, `&&`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `+`, `-`, `*`, `/`, `%`, unary `!` and `-`; and the methods
// of strings (len, is_empty, to_upper, to_lower, contains, starts_with, ends_with, index_of, sub_string, trim,
// replace, split, to_string), maps (len, is_empty, contains, remove, keys, values), arrays (len, is_empty, contains,
// push, pop) and numbers (to_string, to_int, to_float, abs, floor, ceiling, round), with parse_int, parse_float and
// type_of.  No loops and no functions of the script's own, so a run ends after as many steps as the function has.
//
// As Rhai does: a map's missing property is (), values of two types compare unequal (and `<` and the like false),
// an integer and a float compare and add as numbers, a string added to anything is the two joined.
#include <memory>
#include <string>
#include <string_view>

#include "../../shared/json/json_doc.h"

namespace socketley::search
{

class doc_function
{
public:
    doc_function();
    ~doc_function();
    doc_function(doc_function&&) noexcept;
    doc_function& operator=(doc_function&&) noexcept;

    // Reads `source`; false, with `why`, for a function that is not of the part of Rhai above.
    bool compile(std::string_view source, std::string& why);

    enum class outcome : unsigned char { kept, edited, deleted, failed };
    // Runs over `doc` (an object), `context` bound as `context`; `doc` is left as the function made it.
    outcome run(json::jvalue& doc, const json::jvalue& context, std::string& why) const;

    struct program;

private:
    std::unique_ptr<program> m_p;
};

}   // namespace socketley::search
