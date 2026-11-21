#pragma once
// A call of socketley.search on a search runtime: socketley::search::call_marker (shared/ipc/call_markers.h), then a
// JSON object {"method":..,"path":..[,"body":"<the request body as text>"][,"wait":true]}, answered
// {"status":..,"body":..} as the Meilisearch API answers the same request.
#include "../ipc/call_markers.h"
