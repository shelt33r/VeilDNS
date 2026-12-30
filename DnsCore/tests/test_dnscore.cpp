#include "DnsCore/DnsCore_CAPI.h"
#include "DnsCore/LruCache.hpp"
#include "DnsCore/PacketParser.hpp"
#include "DnsCore/RadixFilter.hpp"
#include "DnsCore/SplitRouter.hpp"
#include "DnsCore/TlsFragmenter.hpp"
#include "DnsCore/WarpSession.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

int g_failed = 0;
int g_passed = 0;

void check(bool cond, const char* expr, int line) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::fprintf(stderr, "[FAIL] line %d: %s\n", line, expr);
    }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

size_t buildDnsQuery(uint8_t* buf, uint16_t txId, const char* domain, uint16_t qtype) {
    std::memset(buf, 0, 12);
    buf[0] = static_cast<uint8_t>((txId >> 8) & 0xFFu);
    buf[1] = static_cast<uint8_t>(txId & 0xFFu);
    buf[2] = 0x01; // RD=1
    buf[5] = 0x01; // QDCOUNT=1

    size_t pos = 12;
    const char* p = domain;
    while (*p) {
        const char* dot = std::strchr(p, '.');
        const size_t len = dot ? static_cast<size_t>(dot - p) : std::strlen(p);
        buf[pos++] = static_cast<uint8_t>(len);
        std::memcpy(buf + pos, p, len);
        pos += len;
        if (!dot) break;
        p = dot + 1;
    }
    buf[pos++] = 0x00;
    buf[pos++] = static_cast<uint8_t>((qtype >> 8) & 0xFFu);
    buf[pos++] = static_cast<uint8_t>(qtype & 0xFFu);
    buf[pos++] = 0x00;
    buf[pos++] = 0x01; // IN
    return pos;
}

size_t buildIpv4UdpDnsPacket(uint8_t* pkt, uint16_t txId, const char* domain, uint16_t qtype) {
    uint8_t dns[256];
    const size_t dnsLen = buildDnsQuery(dns, txId, domain, qtype);
    const size_t udpLen = 8 + dnsLen;
    const size_t totalLen = 20 + udpLen;

    std::memset(pkt, 0, 20);
    pkt[0] = 0x45;
    pkt[2] = static_cast<uint8_t>((totalLen >> 8) & 0xFFu);
    pkt[3] = static_cast<uint8_t>(totalLen & 0xFFu);
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12] = 10; pkt[13] = 111; pkt[14] = 111; pkt[15] = 2; // src
    pkt[16] = 10; pkt[17] = 111; pkt[18] = 111; pkt[19] = 1; // dst
    const uint16_t cs = veildns::computeIpv4Checksum(pkt, 20);
    pkt[10] = static_cast<uint8_t>((cs >> 8) & 0xFFu);
    pkt[11] = static_cast<uint8_t>(cs & 0xFFu);

    uint8_t* udp = pkt + 20;
    udp[0] = 0xD4; udp[1] = 0x31; // src port 54321
    udp[2] = 0x00; udp[3] = 53;   // dst port 53
    udp[4] = static_cast<uint8_t>((udpLen >> 8) & 0xFFu);
    udp[5] = static_cast<uint8_t>(udpLen & 0xFFu);
    std::memcpy(udp + 8, dns, dnsLen);
    return totalLen;
}

size_t buildIpv6UdpDnsPacket(uint8_t* pkt, uint16_t txId, const char* domain, uint16_t qtype) {
    uint8_t dns[256];
    const size_t dnsLen = buildDnsQuery(dns, txId, domain, qtype);
    const size_t udpLen = 8 + dnsLen;

    std::memset(pkt, 0, 40);
    pkt[0] = 0x60;
    pkt[4] = static_cast<uint8_t>((udpLen >> 8) & 0xFFu);
    pkt[5] = static_cast<uint8_t>(udpLen & 0xFFu);
    pkt[6] = 17; // UDP
    pkt[7] = 64;
    pkt[23] = 2; // ::2
    pkt[39] = 1; // ::1

    uint8_t* udp = pkt + 40;
    udp[0] = 0xC0; udp[1] = 0x01; // src port 49153
    udp[2] = 0x00; udp[3] = 53;   // dst port 53
    udp[4] = static_cast<uint8_t>((udpLen >> 8) & 0xFFu);
    udp[5] = static_cast<uint8_t>(udpLen & 0xFFu);
    std::memcpy(udp + 8, dns, dnsLen);
    return 40 + udpLen;
}

void testWildcardAndSyntax() {
    veildns::RadixFilter filter;
    filter.addRawRulesText(
        "# Comment line\n"
        "! AdGuard comment\n"
        "*.openai.com\n"
        "0.0.0.0 ads.example.com\n"
        "127.0.0.1 tracker.example.org # inline\n"
        "||telemetry.vendor.io^$important\n"
        "gemini.google.com\n"
        "full:exact.ai.example.com @cn # v2fly full rule\n"
        "domain:v2fly-ai.example.org\n"
        "include:other-category\n"
        "regexp:^foo.*bar$\n"
    );
    filter.finalize();

    CHECK(filter.matches("openai.com"));
    CHECK(filter.matches("api.openai.com"));
    CHECK(filter.matches("a.b.c.OPENAI.COM."));
    CHECK(!filter.matches("notopenai.com"));
    CHECK(!filter.matches("openai.com.evil.net"));

    CHECK(filter.matches("ads.example.com"));
    CHECK(filter.matches("sub.ads.example.com"));
    CHECK(filter.matches("tracker.example.org"));
    CHECK(filter.matches("telemetry.vendor.io"));
    CHECK(filter.matches("metrics.telemetry.vendor.io"));
    CHECK(filter.matches("gemini.google.com"));
    CHECK(!filter.matches("google.com"));
    CHECK(filter.matches("exact.ai.example.com"));
    CHECK(!filter.matches("sub.exact.ai.example.com"));
    CHECK(filter.matches("v2fly-ai.example.org"));
    CHECK(filter.matches("api.v2fly-ai.example.org"));
}

void testMemoryBudget100kDomains() {
    veildns::RadixFilter filter;
    std::string bulk;
    bulk.reserve(2500000);
    for (int i = 0; i < 105000; ++i) {
        bulk += "0.0.0.0 ad";
        bulk += std::to_string(i);
        bulk += ".example.com\n";
    }
    const size_t added = filter.addRawRulesText(bulk);
    filter.finalize();

    CHECK(added == 105000);
    CHECK(filter.entryCount() == 105000);
    const size_t memBytes = filter.memoryUsageBytes();
    std::printf("105,000 domains RAM usage: %.2f MB\n", static_cast<double>(memBytes) / (1024.0 * 1024.0));
    CHECK(memBytes < 15u * 1024u * 1024u);
    CHECK(filter.matches("ad54321.example.com"));
    CHECK(filter.matches("sub.ad99999.example.com"));
    CHECK(!filter.matches("ad105001.example.com"));
}

void testAiSplitAndAntiLeak() {
    veildns::SplitRouter router;
    uint8_t inPkt[512];
    uint8_t outPkt[512];
    size_t outLen = 0;

    // A query for api.openai.com -> ForwardAi
    size_t inLen = buildIpv4UdpDnsPacket(inPkt, 0x1111, "api.openai.com", veildns::kDnsTypeA);
    CHECK(router.processIpPacket(inPkt, inLen, 100, outPkt, sizeof(outPkt), outLen) == veildns::RouteAction::ForwardAi);
    CHECK(outLen == 0);

    // AAAA (28) for gemini.google.com -> BlockAntiLeak (NOERROR, 0 answers)
    inLen = buildIpv4UdpDnsPacket(inPkt, 0x2222, "gemini.google.com", veildns::kDnsTypeAAAA);
    CHECK(router.processIpPacket(inPkt, inLen, 100, outPkt, sizeof(outPkt), outLen) == veildns::RouteAction::BlockAntiLeak);
    CHECK(outLen > 28);
    CHECK(veildns::computeIpv4Checksum(outPkt, 20) == 0);
    const uint8_t* dns = outPkt + 28;
    CHECK(((dns[2] << 8) | dns[3]) == 0x8180); // QR=1, RD=1, RA=1, NOERROR
    CHECK(((dns[6] << 8) | dns[7]) == 0);      // ANCOUNT=0

    // SVCB (64) for chatgpt.com -> BlockAntiLeak
    inLen = buildIpv6UdpDnsPacket(inPkt, 0x3333, "chatgpt.com", veildns::kDnsTypeSVCB);
    CHECK(router.processIpPacket(inPkt, inLen, 100, outPkt, sizeof(outPkt), outLen) == veildns::RouteAction::BlockAntiLeak);
    CHECK(outLen > 48);
    const uint8_t* dns6 = outPkt + 48;
    CHECK(((dns6[6] << 8) | dns6[7]) == 0); // ANCOUNT=0

    // HTTPS (65) for claude.ai -> BlockAntiLeak
    inLen = buildIpv4UdpDnsPacket(inPkt, 0x4444, "sub.claude.ai", veildns::kDnsTypeHTTPS);
    CHECK(router.processIpPacket(inPkt, inLen, 100, outPkt, sizeof(outPkt), outLen) == veildns::RouteAction::BlockAntiLeak);
    CHECK(outLen > 28);

    // Regular domain AAAA -> ForwardDefault
    inLen = buildIpv4UdpDnsPacket(inPkt, 0x5555, "example.com", veildns::kDnsTypeAAAA);
    CHECK(router.processIpPacket(inPkt, inLen, 100, outPkt, sizeof(outPkt), outLen) == veildns::RouteAction::ForwardDefault);
}

void testAdBlockAndWhitelist() {
    veildns::SplitRouter router;
    router.addAdBlockRulesText("||doubleclick.net^\n0.0.0.0 ads.openai.com\n");
    router.finalizeAdBlock();

    uint8_t inPkt[512];
    uint8_t outPkt[512];
    size_t outLen = 0;

    // AdBlock A -> 0.0.0.0 sinkhole
    size_t inLen = buildIpv4UdpDnsPacket(inPkt, 0xAAAA, "ad.doubleclick.net", veildns::kDnsTypeA);
    CHECK(router.processIpPacket(inPkt, inLen, 200, outPkt, sizeof(outPkt), outLen) == veildns::RouteAction::BlockAd);
    CHECK(outLen > 28 + 16);
    const uint8_t* dns = outPkt + 28;
    CHECK(((dns[6] << 8) | dns[7]) == 1); // ANCOUNT=1
    CHECK(outPkt[outLen - 4] == 0 && outPkt[outLen - 3] == 0 &&
          outPkt[outLen - 2] == 0 && outPkt[outLen - 1] == 0);

    // AdBlock AAAA -> empty NOERROR
    inLen = buildIpv4UdpDnsPacket(inPkt, 0xAAAB, "ad.doubleclick.net", veildns::kDnsTypeAAAA);
    CHECK(router.processIpPacket(inPkt, inLen, 200, outPkt, sizeof(outPkt), outLen) == veildns::RouteAction::BlockAd);
    CHECK(((outPkt[28 + 6] << 8) | outPkt[28 + 7]) == 0);

    // Whitelist overrides both AdBlock and AI split
    router.addWhitelistDomain("ads.openai.com");
    inLen = buildIpv4UdpDnsPacket(inPkt, 0xAAAC, "ads.openai.com", veildns::kDnsTypeA);
    CHECK(router.processIpPacket(inPkt, inLen, 200, outPkt, sizeof(outPkt), outLen) == veildns::RouteAction::ForwardDefault);
}

void testTlsClientHelloFragmentation() {
    uint8_t clientHello[48] = {
        0x16, 0x03, 0x01, 0x00, 0x2B,
        0x01, 0x00, 0x00, 0x27, 0x03, 0x03
    };
    for (size_t i = 11; i < sizeof(clientHello); ++i) {
        clientHello[i] = static_cast<uint8_t>(i);
    }
    CHECK(veildns::isTlsClientHello(clientHello, sizeof(clientHello)));

    veildns::FragmentChunk chunks[16];
    const size_t n = veildns::computeClientHelloChunks(clientHello, sizeof(clientHello), 3, chunks, 16, 12345ULL);
    // 1 first chunk (1-2B) + 2..3 middle chunks (2-5B) + 1 remainder chunk
    CHECK(n >= 4 && n <= 5);
    CHECK(chunks[0].offset == 0);
    CHECK(chunks[0].length >= 1 && chunks[0].length <= 2);
    CHECK(chunks[0].delayMs >= 1 && chunks[0].delayMs <= 3);

    size_t covered = chunks[0].length;
    for (size_t i = 1; i + 1 < n; ++i) {
        CHECK(chunks[i].offset == covered);
        CHECK(chunks[i].length >= 2 && chunks[i].length <= 5);
        CHECK(chunks[i].delayMs >= 1 && chunks[i].delayMs <= 3);
        covered += chunks[i].length;
    }
    CHECK(chunks[n - 1].offset == covered);
    CHECK(covered + chunks[n - 1].length == sizeof(clientHello));
    CHECK(chunks[n - 1].delayMs == 0);

    // Non-ClientHello TLS Application Data (0x17) -> single chunk, no delay
    uint8_t appData[10] = { 0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5 };
    CHECK(!veildns::isTlsClientHello(appData, sizeof(appData)));
    CHECK(veildns::computeClientHelloChunks(appData, sizeof(appData), 3, chunks, 16, 12345ULL) == 1);
    CHECK(chunks[0].offset == 0 && chunks[0].length == sizeof(appData) && chunks[0].delayMs == 0);
}

size_t buildDnsQueryWithEcs(uint8_t* buf, const char* domain, uint16_t family, uint8_t srcPrefix, const uint8_t* ipBytes, size_t ipLen) {
    size_t pos = buildDnsQuery(buf, 0x4242, domain, veildns::kDnsTypeA);
    buf[10] = 0x00; buf[11] = 0x01; // ARCOUNT = 1 (OPT RR)
    buf[pos++] = 0x00; // Root owner name
    buf[pos++] = 0x00; buf[pos++] = 41; // TYPE = OPT (41)
    buf[pos++] = 0x04; buf[pos++] = 0xD0; // UDP payload size 1232
    buf[pos++] = 0x00; buf[pos++] = 0x00; buf[pos++] = 0x00; buf[pos++] = 0x00; // EXT RCODE/Flags

    const uint16_t ecsOptLen = static_cast<uint16_t>(4 + ipLen);
    // Keep a second option (cookie code 10, len 4) to verify preservation
    const uint16_t rdLen = static_cast<uint16_t>((4 + ecsOptLen) + (4 + 4));
    buf[pos++] = static_cast<uint8_t>((rdLen >> 8) & 0xFFu);
    buf[pos++] = static_cast<uint8_t>(rdLen & 0xFFu);

    // ECS option (code 8)
    buf[pos++] = 0x00; buf[pos++] = 0x08;
    buf[pos++] = static_cast<uint8_t>((ecsOptLen >> 8) & 0xFFu);
    buf[pos++] = static_cast<uint8_t>(ecsOptLen & 0xFFu);
    buf[pos++] = static_cast<uint8_t>((family >> 8) & 0xFFu);
    buf[pos++] = static_cast<uint8_t>(family & 0xFFu);
    buf[pos++] = srcPrefix;
    buf[pos++] = 0x00; // scope prefix
    if (ipLen > 0 && ipBytes) {
        std::memcpy(buf + pos, ipBytes, ipLen);
        pos += ipLen;
    }

    // Trailing EDNS option (code 10 = Cookie, len 4)
    buf[pos++] = 0x00; buf[pos++] = 0x0A;
    buf[pos++] = 0x00; buf[pos++] = 0x04;
    buf[pos++] = 0xDE; buf[pos++] = 0xAD; buf[pos++] = 0xBE; buf[pos++] = 0xEF;
    return pos;
}

size_t buildDnsAResponse(uint8_t* buf, const char* domain, const uint8_t ip4[4], uint32_t ttl = 60) {
    size_t pos = buildDnsQuery(buf, 0x5151, domain, veildns::kDnsTypeA);
    buf[2] = 0x81; buf[3] = 0x80; // QR=1, RD=1, RA=1, NOERROR
    buf[6] = 0x00; buf[7] = 0x01; // ANCOUNT = 1
    buf[pos++] = 0xC0; buf[pos++] = 0x0C; // ptr to qname
    buf[pos++] = 0x00; buf[pos++] = 0x01; // TYPE A
    buf[pos++] = 0x00; buf[pos++] = 0x01; // CLASS IN
    buf[pos++] = static_cast<uint8_t>((ttl >> 24) & 0xFFu);
    buf[pos++] = static_cast<uint8_t>((ttl >> 16) & 0xFFu);
    buf[pos++] = static_cast<uint8_t>((ttl >> 8) & 0xFFu);
    buf[pos++] = static_cast<uint8_t>(ttl & 0xFFu);
    buf[pos++] = 0x00; buf[pos++] = 0x04; // RDLENGTH = 4
    std::memcpy(buf + pos, ip4, 4);
    pos += 4;
    return pos;
}

size_t buildDnsAAAAResponse(uint8_t* buf, const char* domain, const uint8_t ip6[16], uint32_t ttl = 60) {
    size_t pos = buildDnsQuery(buf, 0x5152, domain, veildns::kDnsTypeAAAA);
    buf[2] = 0x81; buf[3] = 0x80;
    buf[6] = 0x00; buf[7] = 0x01;
    buf[pos++] = 0xC0; buf[pos++] = 0x0C;
    buf[pos++] = 0x00; buf[pos++] = 28; // TYPE AAAA
    buf[pos++] = 0x00; buf[pos++] = 0x01;
    buf[pos++] = static_cast<uint8_t>((ttl >> 24) & 0xFFu);
    buf[pos++] = static_cast<uint8_t>((ttl >> 16) & 0xFFu);
    buf[pos++] = static_cast<uint8_t>((ttl >> 8) & 0xFFu);
    buf[pos++] = static_cast<uint8_t>(ttl & 0xFFu);
    buf[pos++] = 0x00; buf[pos++] = 16;
    std::memcpy(buf + pos, ip6, 16);
    pos += 16;
    return pos;
}

void testEdnsClientSubnetStrip() {
    uint8_t q[512] = {};
    uint8_t out[512] = {};
    size_t outLen = 0;
    bool modified = false;

    // IPv4 ECS /24 -> 0.0.0.0/0, cookie preserved
    const uint8_t v4Subnet[3] = { 203, 0, 113 };
    size_t qLen = buildDnsQueryWithEcs(q, "api.openai.com", 1, 24, v4Subnet, sizeof(v4Subnet));
    CHECK(veildns::stripEdnsClientSubnet(q, qLen, out, sizeof(out), outLen, &modified));
    CHECK(modified);
    CHECK(outLen == qLen - 3);
    // Find OPT RDLENGTH at end - 18 (16 bytes of options + 2 bytes rdlen)
    const size_t optStart = outLen - 16;
    CHECK(out[optStart - 2] == 0x00 && out[optStart - 1] == 16); // RDLENGTH = 8 (ECS) + 8 (Cookie)
    CHECK(out[optStart + 0] == 0x00 && out[optStart + 1] == 0x08); // ECS code
    CHECK(out[optStart + 2] == 0x00 && out[optStart + 3] == 0x04); // ECS optLen = 4
    CHECK(out[optStart + 4] == 0x00 && out[optStart + 5] == 0x01); // family IPv4
    CHECK(out[optStart + 6] == 0x00 && out[optStart + 7] == 0x00); // /0 prefix & scope
    CHECK(out[optStart + 8] == 0x00 && out[optStart + 9] == 0x0A); // Cookie preserved
    CHECK(out[optStart + 12] == 0xDE && out[optStart + 15] == 0xEF);

    // IPv6 ECS /56 -> ::/0
    const uint8_t v6Subnet[7] = { 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x02 };
    qLen = buildDnsQueryWithEcs(q, "claude.ai", 2, 56, v6Subnet, sizeof(v6Subnet));
    CHECK(veildns::stripEdnsClientSubnet(q, qLen, out, sizeof(out), outLen, &modified));
    CHECK(modified);
    CHECK(outLen == qLen - 7);
    const size_t optStart6 = outLen - 16;
    CHECK(out[optStart6 + 4] == 0x00 && out[optStart6 + 5] == 0x02); // family IPv6
    CHECK(out[optStart6 + 6] == 0x00 && out[optStart6 + 7] == 0x00); // /0 prefix & scope

    // Already scrubbed -> modified == false
    uint8_t out2[512] = {};
    size_t outLen2 = 0;
    CHECK(veildns::stripEdnsClientSubnet(out, outLen, out2, sizeof(out2), outLen2, &modified));
    CHECK(!modified);
    CHECK(outLen2 == outLen);

    // Plain DNS query without OPT RR -> copied verbatim
    qLen = buildDnsQuery(q, 0x1010, "example.com", veildns::kDnsTypeA);
    CHECK(veildns::stripEdnsClientSubnet(q, qLen, out, sizeof(out), outLen, &modified));
    CHECK(!modified);
    CHECK(outLen == qLen);
}

void testDnsRebindingProtection() {
    veildns::SplitRouter router(64);
    uint8_t query[256] = {};
    uint8_t resp[256] = {};
    uint8_t refused[256] = {};
    size_t refusedLen = 0;

    // External domain returning 127.0.0.1 -> blocked with REFUSED
    const size_t qLen = buildDnsQuery(query, 0x5151, "evil.example.com", veildns::kDnsTypeA);
    const uint8_t ipLoopback[4] = { 127, 0, 0, 1 };
    const size_t rLenLoop = buildDnsAResponse(resp, "evil.example.com", ipLoopback);
    CHECK(router.checkAndBlockRebinding("evil.example.com", 1, query, qLen, resp, rLenLoop, 100,
                                        refused, sizeof(refused), refusedLen));
    CHECK(refusedLen >= 12);
    CHECK((refused[3] & 0x0Fu) == 5u); // RCODE = REFUSED
    CHECK(router.getStats().rebindBlocked == 1);

    // RFC1918 IPv4 addresses
    const uint8_t ip10[4] = { 10, 0, 0, 5 };
    const uint8_t ip172[4] = { 172, 16, 1, 2 };
    const uint8_t ip192[4] = { 192, 168, 1, 1 };
    const uint8_t ipPub[4] = { 1, 1, 1, 1 };
    CHECK(veildns::responseContainsPrivateIp(resp, buildDnsAResponse(resp, "a.example.com", ip10)));
    CHECK(veildns::responseContainsPrivateIp(resp, buildDnsAResponse(resp, "b.example.com", ip172)));
    CHECK(veildns::responseContainsPrivateIp(resp, buildDnsAResponse(resp, "c.example.com", ip192)));
    CHECK(!veildns::responseContainsPrivateIp(resp, buildDnsAResponse(resp, "d.example.com", ipPub)));

    // IPv6 ::1 and fc00::/7
    uint8_t ip6Loop[16] = {};
    ip6Loop[15] = 1;
    uint8_t ip6Ula[16] = { 0xFD, 0x12, 0x34 };
    uint8_t ip6Pub[16] = { 0x26, 0x06, 0x47, 0x00 };
    CHECK(veildns::responseContainsPrivateIp(resp, buildDnsAAAAResponse(resp, "e.example.com", ip6Loop)));
    CHECK(veildns::responseContainsPrivateIp(resp, buildDnsAAAAResponse(resp, "f.example.com", ip6Ula)));
    CHECK(!veildns::responseContainsPrivateIp(resp, buildDnsAAAAResponse(resp, "g.example.com", ip6Pub)));

    // Local domain (.local) and whitelisted domain must NOT be blocked
    CHECK(!router.checkAndBlockRebinding("printer.local", 1, query, qLen, resp,
                                         buildDnsAResponse(resp, "printer.local", ip192), 101,
                                         refused, sizeof(refused), refusedLen));
    router.addWhitelistDomain("intranet.example.com");
    CHECK(!router.checkAndBlockRebinding("intranet.example.com", 1, query, qLen, resp,
                                         buildDnsAResponse(resp, "intranet.example.com", ip10), 102,
                                         refused, sizeof(refused), refusedLen));

    // Verify log ring recorded BlockRebind
    veildns::LogEntry logs[4] = {};
    CHECK(router.getRecentLogs(logs, 4) >= 1);
    CHECK(logs[0].action == veildns::RouteAction::BlockRebind);
}

void testMalformedPacketEdgeCases() {
    veildns::DnsQueryInfo info;
    // Compression pointer loop
    uint8_t loopDns[20] = { 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0,0,0,0,0,0, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01 };
    CHECK(!veildns::parseDnsMessage(loopDns, sizeof(loopDns), info));

    // Truncated OPT RR in stripEdnsClientSubnet must copy safely unchanged
    uint8_t truncOpt[32] = {};
    size_t qLen = buildDnsQuery(truncOpt, 0x3333, "ok.com", veildns::kDnsTypeA);
    truncOpt[10] = 0x00; truncOpt[11] = 0x01; // ARCOUNT=1, but no OPT bytes
    uint8_t out[64] = {};
    size_t outLen = 0;
    bool mod = true;
    CHECK(veildns::stripEdnsClientSubnet(truncOpt, qLen, out, sizeof(out), outLen, &mod));
    CHECK(!mod && outLen == qLen);

    // Truncated UDP/IPv4 length
    uint8_t shortPkt[32] = { 0x45, 0x00, 0x00, 0xFF, 0,0,0,0, 64, 17 };
    CHECK(!veildns::parseIpUdpDnsQuery(shortPkt, sizeof(shortPkt), info));

    // Null / zero-length inputs
    CHECK(!veildns::responseContainsPrivateIp(nullptr, 0));
    CHECK(!veildns::responseContainsPrivateIp(loopDns, 5));
}

void testLruCacheTtlAndEviction() {
    veildns::LruCache cache(2);
    uint8_t resp1[32] = { 0x12, 0x34, 0x81, 0x80 };
    uint8_t resp2[32] = { 0x56, 0x78, 0x81, 0x80 };
    uint8_t resp3[32] = { 0x9A, 0xBC, 0x81, 0x80 };
    uint8_t out[64] = {};
    size_t outLen = 0;

    CHECK(cache.put("a.com", 1, 1, resp1, sizeof(resp1), 10, 100));
    CHECK(cache.put("b.com", 1, 1, resp2, sizeof(resp2), 10, 100));
    CHECK(cache.size() == 2);

    // Touch a.com so b.com becomes LRU
    CHECK(cache.get("A.COM", 1, 1, 0xFEED, 105, out, sizeof(out), outLen));
    CHECK(outLen == sizeof(resp1));
    CHECK(out[0] == 0xFE && out[1] == 0xED);

    // Insert c.com -> evicts b.com
    CHECK(cache.put("c.com", 1, 1, resp3, sizeof(resp3), 10, 105));
    CHECK(!cache.get("b.com", 1, 1, 0x0001, 106, out, sizeof(out), outLen));
    CHECK(cache.get("a.com", 1, 1, 0x0002, 106, out, sizeof(out), outLen));

    // Expiry check (a.com expires at 110)
    CHECK(!cache.get("a.com", 1, 1, 0x0003, 110, out, sizeof(out), outLen));

    cache.clear();
    CHECK(cache.size() == 0);
}

void testCApiRoundTrip() {
    VeilDnsHandle h = veildns_create(64);
    CHECK(h != nullptr);
    CHECK(veildns_default_ai_domain_count() >= 37);

    veildns_set_flags(h, 1, 1, 1, 1, 3);
    veildns_add_quick_rule(h, VEILDNS_LIST_ADBLOCK, "ads.test.local");

    uint8_t pkt[512];
    uint8_t out[512];
    size_t outLen = 0;
    char dom[256] = {};
    uint16_t qtype = 0;

    size_t pktLen = buildIpv4UdpDnsPacket(pkt, 0x7777, "ads.test.local", veildns::kDnsTypeA);
    int32_t act = veildns_process_ip_packet(h, pkt, pktLen, 500, out, sizeof(out), &outLen, dom, sizeof(dom), &qtype);
    CHECK(act == VEILDNS_ACTION_BLOCK_AD);
    CHECK(std::strcmp(dom, "ads.test.local") == 0);
    CHECK(qtype == 1);
    CHECK(outLen > 0);

    VeilDnsStatsC stats{};
    veildns_get_stats(h, &stats);
    CHECK(stats.total_queries == 1);
    CHECK(stats.ads_blocked == 1);

    VeilDnsLogEntryC logs[8]{};
    CHECK(veildns_get_recent_logs(h, logs, 8) == 1);
    CHECK(std::strcmp(logs[0].domain, "ads.test.local") == 0);

    // Disable logging: counters keep incrementing, no new log entries recorded
    veildns_clear_logs(h);
    veildns_set_logging_enabled(h, 0);
    act = veildns_process_ip_packet(h, pkt, pktLen, 501, out, sizeof(out), &outLen, dom, sizeof(dom), &qtype);
    CHECK(act == VEILDNS_ACTION_BLOCK_AD);
    veildns_get_stats(h, &stats);
    CHECK(stats.total_queries == 2);
    CHECK(stats.ads_blocked == 2);
    CHECK(veildns_get_recent_logs(h, logs, 8) == 0);

    veildns_destroy(h);
}

void testEdgeCasesAndWarpGuards() {
    // 1. DNS response (QR=1) must be rejected as a query
    uint8_t dnsResp[32] = { 0x12, 0x34, 0x81, 0x80, 0x00, 0x01 };
    veildns::DnsQueryInfo info;
    CHECK(!veildns::parseDnsMessage(dnsResp, sizeof(dnsResp), info));

    // 2. Fragmented IPv4 packet (MF bit set) must be rejected
    uint8_t pkt[512];
    size_t pktLen = buildIpv4UdpDnsPacket(pkt, 0x1111, "example.com", veildns::kDnsTypeA);
    pkt[6] = 0x20; // MF=1
    CHECK(!veildns::parseIpUdpDnsQuery(pkt, pktLen, info));

    // 3. QTYPE = ANY (255) on AI domain must trigger BlockAntiLeak
    veildns::SplitRouter router(64);
    router.loadDefaultAiDomains();
    veildns::RouterConfig cfg;
    cfg.aiSplitEnabled = true;
    cfg.antiLeakEnabled = true;
    router.setConfig(cfg);
    pktLen = buildIpv4UdpDnsPacket(pkt, 0x2222, "chatgpt.com", veildns::kDnsTypeANY);
    uint8_t out[512] = {};
    size_t outLen = 0;
    CHECK(router.processIpPacket(pkt, pktLen, 1000, out, sizeof(out), outLen, &info) == veildns::RouteAction::BlockAntiLeak);
    CHECK(outLen > 0);

    // 4. Null-handle C API safely zeroes out-params
    outLen = 999;
    uint16_t qtype = 99;
    char dom[64] = "stale";
    CHECK(veildns_process_ip_packet(nullptr, pkt, pktLen, 1000, out, sizeof(out), &outLen, dom, sizeof(dom), &qtype) == VEILDNS_ACTION_DROP);
    CHECK(outLen == 0);
    CHECK(qtype == 0);
    CHECK(dom[0] == '\0');

    // 5. WARP keygen clamping & encryptTransport null-input safety
    uint8_t seed[32] = {};
    for (int i = 0; i < 32; ++i) seed[i] = static_cast<uint8_t>(i + 1);
    uint8_t priv[32] = {}, pub[32] = {}, peer[32] = {}, res[3] = {0, 0, 0};
    veildns_warp_generate_keypair(seed, priv, pub);
    CHECK((priv[0] & 7u) == 0);
    CHECK((priv[31] & 128u) == 0);
    CHECK((priv[31] & 64u) != 0);
    std::memcpy(peer, pub, 32);
    VeilWarpHandle wh = veildns_warp_create(priv, peer, res);
    CHECK(wh != nullptr);
    uint8_t wgOut[256] = {};
    CHECK(veildns_warp_encrypt_transport(wh, nullptr, 32, wgOut, sizeof(wgOut)) == 0);
    uint8_t psk[32] = {};
    psk[0] = 0x42;
    veildns_warp_set_psk(wh, psk);
    veildns_warp_destroy(wh);

    // 6. Standard WireGuard .conf parser
    const char* wgConf =
        "# Sample VPS config\n"
        "[Interface]\n"
        "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address = 10.7.0.2/32, fd00::2/128\n"
        "MTU = 1380\n"
        "\n"
        "[Peer]\n"
        "PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
        "PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        "Endpoint = vps.example.com:51820\n";
    veildns::warp::WireGuardConfig parsed;
    CHECK(veildns::warp::parseWireGuardConfig(wgConf, parsed));
    CHECK(parsed.privateKey == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    CHECK(parsed.publicKey == "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=");
    CHECK(parsed.presharedKey == "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=");
    CHECK(parsed.addressIpv4 == "10.7.0.2");
    CHECK(parsed.addressIpv6 == "fd00::2");
    CHECK(parsed.endpointHost == "vps.example.com");
    CHECK(parsed.endpointPort == 51820);
    CHECK(parsed.mtu == 1380);
    CHECK(parsed.allowedIps == "0.0.0.0/0, ::/0");
    CHECK(!veildns::warp::parseWireGuardConfig("[Interface]\nPrivateKey = only\n", parsed));
}

} // namespace

int main() {
    testWildcardAndSyntax();
    testMemoryBudget100kDomains();
    testAiSplitAndAntiLeak();
    testAdBlockAndWhitelist();
    testTlsClientHelloFragmentation();
    testEdnsClientSubnetStrip();
    testDnsRebindingProtection();
    testMalformedPacketEdgeCases();
    testLruCacheTtlAndEviction();
    testCApiRoundTrip();
    testEdgeCasesAndWarpGuards();

    std::printf("DnsCore unit tests: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
