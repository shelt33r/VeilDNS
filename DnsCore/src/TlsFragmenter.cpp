#include "DnsCore/TlsFragmenter.hpp"

namespace veildns {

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
                                size_t maxChunks) {
    if (!data || len == 0) {
        return 0;
    }

    if (chunkSize == 0 || !isTlsClientHello(data, len)) {
        if (outChunks && maxChunks > 0) {
            outChunks[0].offset = 0;
            outChunks[0].length = len;
        }
        return 1;
    }

    size_t count = 0;
    size_t offset = 0;
    while (offset < len) {
        const size_t remaining = len - offset;
        const size_t segLen = remaining < chunkSize ? remaining : chunkSize;
        if (outChunks && count < maxChunks) {
            outChunks[count].offset = offset;
            outChunks[count].length = segLen;
        }
        ++count;
        offset += segLen;
    }
    return count;
}

} // namespace veildns
