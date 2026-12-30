#include "DnsCore/PacketParser.hpp"
#include "DnsCore/SplitRouter.hpp"
#include "DnsCore/TlsFragmenter.hpp"

#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size == 0) {
        return 0;
    }

    // 1. Raw DNS message parser
    veildns::DnsQueryInfo info;
    (void)veildns::parseDnsMessage(data, size, info);

    // 2. IPv4/IPv6 + UDP/53 packet parser
    (void)veildns::parseIpUdpDnsQuery(data, size, info);

    // 3. EDNS0 Client Subnet scrubber
    uint8_t scrubbed[2048];
    size_t scrubbedLen = 0;
    bool modified = false;
    if (size <= sizeof(scrubbed)) {
        (void)veildns::stripEdnsClientSubnet(data, size, scrubbed, sizeof(scrubbed), scrubbedLen, &modified);
    }

    // 4. DNS answer inspection & rebinding detection
    (void)veildns::extractMinTtl(data, size, 60, 3600);
    uint32_t ips[8] = {};
    uint32_t minTtl = 0;
    (void)veildns::extractIpv4Answers(data, size, ips, 8, minTtl);
    (void)veildns::responseContainsPrivateIp(data, size);

    // 5. TLS ClientHello fragmentation
    veildns::FragmentChunk chunks[16];
    (void)veildns::computeClientHelloChunks(data, size, 3, chunks, 16, static_cast<uint64_t>(size) | 1ULL);

    // 6. Full SplitRouter IP packet pipeline (with static instance to avoid repeated setup)
    static veildns::SplitRouter s_router(64);
    uint8_t outPkt[2048];
    size_t outLen = 0;
    (void)s_router.processIpPacket(data, size, 1000, outPkt, sizeof(outPkt), outLen);

    return 0;
}
