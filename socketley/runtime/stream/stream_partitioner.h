#pragma once
// The partition of a keyed record as the Java client's default partitioner picks it (murmur2 of the key, sign bit
// cleared), so a record written by the CLI, a bridge or a script lands where a Java producer would put the same key.
// librdkafka's default is consistent_random (CRC32), which a client that mixes the two must set to murmur2_random.
// Both live in shared/ipc/stream_partition_map.h, which other runtimes' processes read.
#include "../../shared/ipc/stream_partition_map.h"
