#pragma once
// A call of socketley.db on a db runtime: socketley::db::call_marker (shared/ipc/call_markers.h), then a JSON object
// {"method":..,"path":..[,"body":..][,"if_match":..][,"if_none_match":..]}, answered {"status":..,"body":..}.
#include "../ipc/call_markers.h"
