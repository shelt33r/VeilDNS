#include "DnsCore/TlsFragmenter.hpp"

#include <atomic>

namespace veildns {
namespace {

uint64_t nextRand(uint64_t& state) {
    uint64_t x = state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

uint64_t initPrngState(const uint8_t* data, size_t len, uint64_t seed) {
    if (seed != 0) {
        return seed ^ 0x9E3779B97F4A7C15ULL;
    }
    static std::atomic<uint64_t> s_counter{0xA5A5A5A55A5A5A5AULL};
    const uint64_t ctr = s_counter.fetch_add(0x9E3779B97F4A7C15ULL, std::memory_order_relaxed);
    const uint64_t ptrMix = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(data));
    uint64_t st = ctr ^ (ptrMix << 13) ^ (static_cast<uint64_t>(len) * 0xBF58476D1CE4E5B9ULL);
    if (st == 0) {
        st = 0xD1B54A32D192ED03ULL;
    }
    return st;
}

} // namespace

bool isTlsClientHello(const uint8_t* data, size_t len) {
    // TLS record header (5 bytes) + Handshake header (at least 1 byte type):
    // byte 0: 0x16 (Handshake)
    // byte 1: 0x03 (TLS major version 3.x)
    // byte 2: 0x00..0x04 (SSL 3.0 .. TLS 1.3 legacy)
    // byte 5: 0x01 (ClientHello)
    if (!data || len < 6) {
        return false;
    }
    return data[0] == 0x16u &&
           data[1] == 0x03u &&
           data[2] <= 0x04u &&
           data[5] == 0x01u;
}

size_t computeClientHelloChunks(const uint8_t* data,
                                size_t len,
                                size_t chunkSize,
                                FragmentChunk* outChunks,
                                size_t maxChunks,
                                uint64_t seed) {
    if (!data || len == 0) {
        return 0;
    }

    if (chunkSize == 0 || !isTlsClientHello(data, len)) {
        if (outChunks && maxChunks > 0) {
            outChunks[0].offset = 0;
            outChunks[0].length = len;
            outChunks[0].delayMs = 0;
        }
        return 1;
    }

    uint64_t rng = initPrngState(data, len, seed);
    size_t count = 0;
    size_t offset = 0;

    // 1. First fragment: 1-2 bytes to split TLS record header / SNI path.
    const size_t firstLen = 1u + static_cast<size_t>(nextRand(rng) % 2u);
    const size_t seg0 = len < firstLen ? len : firstLen;
    if (outChunks && count < maxChunks) {
        outChunks[count].offset = 0;
        outChunks[count].length = seg0;
        outChunks[count].delayMs = (seg0 < len)
            ? static_cast<uint16_t>(1u + (nextRand(rng) % 3u))
            : 0u;
    }
    ++count;
    offset += seg0;

    // 2. Next 2-3 fragments: random length in [2, 5] bytes with 1-3 ms delay hint.
    const size_t midCount = 2u + static_cast<size_t>(nextRand(rng) % 2u);
    for (size_t i = 0; i < midCount && offset < len; ++i) {
        const size_t remaining = len - offset;
        const size_t randLen = 2u + static_cast<size_t>(nextRand(rng) % 4u);
        const size_t segLen = remaining < randLen ? remaining : randLen;
        const bool hasMore = (offset + segLen) < len;
        if (outChunks && count < maxChunks) {
            outChunks[count].offset = offset;
            outChunks[count].length = segLen;
            outChunks[count].delayMs = hasMore
                ? static_cast<uint16_t>(1u + (nextRand(rng) % 3u))
                : 0u;
        }
        ++count;
        offset += segLen;
    }

    // 3. Remainder of the ClientHello packet sent in a single chunk with no delay.
    if (offset < len) {
        if (outChunks && count < maxChunks) {
            outChunks[count].offset = offset;
            outChunks[count].length = len - offset;
            outChunks[count].delayMs = 0;
        }
        ++count;
    }

    return count;
}

} // namespace veildns
