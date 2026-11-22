#pragma once
// HTML as a mail part carries it, read as text: what the spam filter learns from and what a preview shows.  Tags go
// (a style or a script with what it holds), character references are read -- the five XML names and numeric ones
// through xml::unescape, and the names mail writes most (&nbsp; and the like) -- and whitespace stays as written.
#include <string>
#include <string_view>

namespace socketley::mail::html
{

// The text of `h`, each tag a space.
std::string text(std::string_view h);

// The character reference starting at `at` (an '&'): its text in `out` and its length in `len`; false for none.
bool reference(std::string_view h, size_t at, std::string& out, size_t& len);

}   // namespace socketley::mail::html
