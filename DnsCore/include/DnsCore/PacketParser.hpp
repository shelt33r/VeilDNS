#pragma once

#include <cstddef>
#include <cstdint>

namespace veildns {

static constexpr uint16_t kDnsTypeA     = 1;
static constexpr uint16_t kDnsTypeAAAA  = 28;
static constexpr uint16_t kDnsTypeOPT   = 41;
static constexpr uint16_t kDnsTypeSVCB  = 64;
static constexpr uint16_t kDnsTypeHTTPS = 65;
static constexpr uint16_t kDnsTypeANY   = 255;

static constexpr uint16_t kEdnsOptClientSubnet = 8;

static constexpr uint16_t kDnsClassIN   = 1;
static constexpr uint16_t kDnsPort      = 53;

static constexpr size_t kMaxDnsNameLen  = 256;
static constexpr size_t kMaxDnsMsgLen   = 512;

struct DnsQueryInfo {
    uint8_t  ipVersion = 0;           // 4 or 6
    uint8_t  srcIp[16] = {};
    uint8_t  dstIp[16] = {};
    uint16_t srcPort = 0;
    uint16_t dstPort = 0;
    size_t   ipHeaderLen = 0;
    size_t   dnsOffset = 0;
    size_t   dnsLen = 0;

    uint16_t txId = 0;
    uint16_t flags = 0;
    uint16_t qtype = 0;
    uint16_t qclass = 0;
    char     qname[kMaxDnsNameLen] = {};
    size_t   qnameLen = 0;
    size_t   questionEndOffset = 0;   // Relative to DNS message start
};

// Parses a raw DNS message (starting at dnsData) without heap allocation.
// Normalizes qname to lowercase ASCII without trailing dot.
bool parseDnsMessage(const uint8_t* dnsData, size_t dnsLen, DnsQueryInfo& outInfo);

// Parses a raw IPv4 or IPv6 packet containing UDP/53 DNS query without heap allocation.
bool parseIpUdpDnsQuery(const uint8_t* packet, size_t packetLen, DnsQueryInfo& outInfo);

// Builds a NOERROR DNS response with 0 answers (used for anti-leak AAAA/SVCB/HTTPS and AAAA adblock).
bool buildNoErrorEmptyDnsResponse(const uint8_t* queryDns,
                                  size_t queryDnsLen,
                                  const DnsQueryInfo& info,
                                  uint8_t* outDns,
                                  size_t outDnsCap,
                                  size_t& outDnsLen);

// Builds a REFUSED (RCODE=5) DNS response with 0 answers (used for DNS Rebinding protection).
bool buildRefusedDnsResponse(const uint8_t* queryDns,
                             size_t queryDnsLen,
                             const DnsQueryInfo& info,
                             uint8_t* outDns,
                             size_t outDnsCap,
                             size_t& outDnsLen);

// Zeroes out any EDNS0 Client Subnet (ECS, option code 8) in the OPT RR to 0.0.0.0/0 or ::/0
// while preserving all other EDNS0 options and resource records verbatim (zero heap allocation).
// If input is malformed, copies it unchanged to outDns and returns true with *outModified = false.
bool stripEdnsClientSubnet(const uint8_t* inDns,
                           size_t inLen,
                           uint8_t* outDns,
                           size_t outCap,
                           size_t& outLen,
                           bool* outModified = nullptr);

// Returns true if the host-order IPv4 address belongs to loopback, private, unspecified, or link-local ranges.
bool isPrivateOrLoopbackIpv4(uint32_t ipHostOrder);

// Returns true if the IPv6 address belongs to ::1, ::, fc00::/7, fe80::/10, or private IPv4-mapped ::ffff:0:0/96.
bool isPrivateOrLoopbackIpv6(const uint8_t ip[16]);

// Returns true if any A or AAAA answer record in the DNS response contains a private or loopback IP.
bool responseContainsPrivateIp(const uint8_t* dnsResp, size_t dnsRespLen);

// Builds a sinkhole DNS response: 0.0.0.0 (TTL 60) for A queries, empty NOERROR for AAAA/other.
bool buildSinkholeDnsResponse(const uint8_t* queryDns,
                              size_t queryDnsLen,
                              const DnsQueryInfo& info,
                              uint8_t* outDns,
                              size_t outDnsCap,
                              size_t& outDnsLen,
                              uint32_t ttlSeconds = 60);

// Wraps a DNS response payload into a raw IPv4/IPv6 + UDP packet, reversing src/dst IP and ports.
bool wrapUdpIpResponse(const DnsQueryInfo& reqInfo,
                       const uint8_t* dnsResp,
                       size_t dnsRespLen,
                       uint8_t* outPacket,
                       size_t outPacketCap,
                       size_t& outPacketLen);

// Extracts the minimum TTL across answer records in a DNS response (clamped to [minTtl, maxTtl]).
uint32_t extractMinTtl(const uint8_t* dnsResp, size_t dnsRespLen, uint32_t defaultTtl = 60, uint32_t maxTtl = 3600);

// Extracts IPv4 A answer records (host-order uint32) and minimum TTL without heap allocation.
size_t extractIpv4Answers(const uint8_t* dnsResp,
                          size_t dnsRespLen,
                          uint32_t* outIps,
                          size_t maxIps,
                          uint32_t& outMinTtl);

// Helper to verify IPv4 header checksum (used by tests and diagnostics).
uint16_t computeIpv4Checksum(const uint8_t* header, size_t headerLen);

// Helper to verify UDP checksum for IPv4 or IPv6.
uint16_t computeUdpChecksum(uint8_t ipVersion,
                            const uint8_t* srcIp,
                            const uint8_t* dstIp,
                            const uint8_t* udpSegment,
                            size_t udpLen);

} // namespace veildns
