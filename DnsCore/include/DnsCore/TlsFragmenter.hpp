#pragma once

#include <cstddef>
#include <cstdint>

namespace veildns {

struct FragmentChunk {
    size_t offset = 0;
    size_t length = 0;
    uint16_t delayMs = 0;
};

// Detects whether the given TCP payload begins with a TLS ClientHello record:
// ContentType = 0x16 (Handshake), LegacyMajor = 0x03, HandshakeType = 0x01 (ClientHello).
bool isTlsClientHello(const uint8_t* data, size_t len);

// Computes zero-allocation adaptive/randomized slice ranges for sending a TCP buffer.
// If the buffer is a TLS ClientHello and chunkSize > 0:
//   - first chunk: random 1-2 bytes (splits TLS record header / SNI path)
//   - next 2-3 chunks: random 2-5 bytes each with 1-3 ms delay hint
//   - final chunk: remainder of the buffer (delayMs = 0)
// Otherwise emits a single slice covering [0, len) with delayMs = 0.
// If seed == 0, uses a lock-free xorshift64* PRNG mixed with counter/pointer/length.
// Returns the total number of slices needed (may exceed maxChunks if buffer is large).
size_t computeClientHelloChunks(const uint8_t* data,
                                size_t len,
                                size_t chunkSize,
                                FragmentChunk* outChunks,
                                size_t maxChunks,
                                uint64_t seed = 0);

} // namespace veildns
