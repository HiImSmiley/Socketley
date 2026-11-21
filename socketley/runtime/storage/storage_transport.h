#pragma once
// A storage shard's requests to its siblings, carried by the worker's request channel (shared/ipc/shard_call.h).
#include "shard_node.h"
#include "../../shared/ipc/shard_call.h"

namespace socketley::storage
{

using ipc::channel_transport;

}   // namespace socketley::storage
