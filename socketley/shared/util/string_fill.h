#pragma once

#include <cstddef>
#include <string>
#include <utility>

// The one place std::string::resize_and_overwrite is called, because libstdc++ 12, which the packages are built with,
// hands the operation the capacity the string grew to instead of the size asked for (fixed in GCC 13).

namespace socketley
{

// The string `n` long with `op(p, n)` writing it from `p`, its first size() bytes as they were; `op` returns the
// length the string keeps, at most `n`.
template <class Op>
inline void string_fill(std::string& s, size_t n, Op&& op)
{
    s.resize_and_overwrite(n, [&](char* p, size_t) -> size_t { return static_cast<size_t>(std::forward<Op>(op)(p, n)); });
}

// The string `n` long, its first size() bytes as they were and the rest left for a read to write.
inline void string_room(std::string& s, size_t n)
{
    s.resize_and_overwrite(n, [n](char*, size_t) { return n; });
}

}   // namespace socketley
