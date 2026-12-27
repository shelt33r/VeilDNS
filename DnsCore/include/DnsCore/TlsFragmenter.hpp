#pragma once

#include <cstddef>
#include <cstdint>

namespace veildns {

struct FragmentChunk {
    size_t offset = 0;
    size_t length = 0;
};

// Detects whether the given TCP payload begins with a TLS ClientHello record:
// ContentType = 0x16 (Handshake), LegacyMajor = 0x03, HandshakeType = 0x01 (ClientHello).
bool isTlsClientHello(const uint8_t* data, size_t len);

// Computes zero-allocation slice ranges for sending a TCP buffer.
// If the buffer is a TLS ClientHello and chunkSize > 0, splits into chunkSize-byte slices (default 3).
// Otherwise emits a single slice covering [0, len).
// Returns the total number of slices needed (may exceed maxChunks if buffer is large).
size_t computeClientHelloChunks(const uint8_t* data,
                                size_t len,
                                size_t chunkSize,
                                FragmentChunk* outChunks,
                                size_t maxChunks);

} // namespace veildns
