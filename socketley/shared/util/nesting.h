#pragma once
// How deep anything read from a request may nest, decided once: a recursive parser counts its depth with a
// nesting_guard and refuses past its bound, so the stack is never what ends a recursion.  A grammar whose API names a
// bound keeps that one on the same guard (Elasticsearch's queries 20, Meilisearch's filter 150); one with none of its
// own takes max_nesting.  A document is held to it as well (json::document_depth), and every reader of a document --
// from a request, from the journal, from a segment -- reads that deep, so nothing taken in is unreadable after.
//
// 128 is serde_json's recursion limit, so what Meilisearch takes; at 128 the deepest recursion over a document or a
// grammar stays far inside a worker's stack (a stack overflow at a few thousand levels was the bug this replaces:
// query_string's groups, a template's tags).

namespace socketley
{

inline constexpr int max_nesting = 128;

// One level deeper for the life of the guard; false (and nothing to undo) past `limit`.
class nesting_guard
{
public:
    explicit nesting_guard(int& depth, int limit = max_nesting) : m_depth(depth), m_ok(depth < limit)
    {
        if (m_ok)
            ++m_depth;
    }
    ~nesting_guard()
    {
        if (m_ok)
            --m_depth;
    }
    nesting_guard(const nesting_guard&) = delete;
    nesting_guard& operator=(const nesting_guard&) = delete;
    explicit operator bool() const { return m_ok; }

private:
    int& m_depth;
    bool m_ok;
};

}   // namespace socketley
