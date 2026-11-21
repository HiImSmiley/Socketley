#pragma once

#include <string>
#include <string_view>
#include "call_markers.h"

namespace socketley
{

// `command`, verbatim, under the marker.
inline std::string one_command(std::string_view command)
{
    std::string out;
    out.reserve(one_command_marker.size() + command.size());
    out.append(one_command_marker);
    out.append(command);
    return out;
}

} // namespace socketley
