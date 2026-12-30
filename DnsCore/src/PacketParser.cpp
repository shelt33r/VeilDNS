#include "DnsCore/PacketParser.hpp"

#include <cstring>

namespace veildns {
namespace {

inline uint16_t readBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline void writeBe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

inline void writeBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

inline char toLowerAscii(uint8_t c) {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return static_cast<char>(c);
}

bool decodeDnsName(const uint8_t* msg,
                   size_t msgLen,
                   size_t startOffset,
                   char* outName,
                   size_t outCap,
                   size_t& outNameLen,
                   size_t& outNextOffset) {
    if (!msg || !outName || outCap < 2 || startOffset >= msgLen) {
        return false;
    }

    size_t offset = startOffset;
    size_t writePos = 0;
    size_t nextOffset = 0;
    bool jumped = false;
    int jumps = 0;
    constexpr int kMaxJumps = 16;

    while (offset < msgLen) {
        const uint8_t len = msg[offset];
        if (len == 0) {
            if (!jumped) {
                nextOffset = offset + 1;
            }
            outName[writePos] = '\0';
            outNameLen = writePos;
            outNextOffset = nextOffset;
            return true;
        }

        // Compression pointer (top two bits = 11)
        if ((len & 0xC0u) == 0xC0u) {
            if (offset + 1 >= msgLen || ++jumps > kMaxJumps) {
                return false;
            }
            const uint16_t ptr = static_cast<uint16_t>(((len & 0x3Fu) << 8) | msg[offset + 1]);
            if (ptr >= msgLen) {
                return false;
            }
            if (!jumped) {
                nextOffset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            continue;
        }

        // Reserved label types (01 or 10)
        if ((len & 0xC0u) != 0) {
            return false;
        }

        ++offset;
        if (offset + len > msgLen) {
            return false;
        }

        if (writePos > 0) {
            if (writePos + 1 >= outCap) {
                return false;
            }
            outName[writePos++] = '.';
        }

        if (writePos + len >= outCap) {
            return false;
        }

        for (size_t i = 0; i < len; ++i) {
            outName[writePos++] = toLowerAscii(msg[offset + i]);
        }
        offset += len;
    }

    return false;
}

bool skipDnsName(const uint8_t* msg, size_t msgLen, size_t& offset) {
    int steps = 0;
    while (offset < msgLen && ++steps <= 128) {
        const uint8_t len = msg[offset];
        if (len == 0) {
            ++offset;
            return true;
        }
        if ((len & 0xC0u) == 0xC0u) {
            if (offset + 1 >= msgLen) {
                return false;
            }
            offset += 2;
            return true;
        }
        if ((len & 0xC0u) != 0) {
            return false;
        }
        offset += 1 + len;
    }
    return false;
}

uint16_t finalizeOnesComplement(uint32_t sum) {
    while ((sum >> 16) != 0) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

uint32_t sumWords(const uint8_t* data, size_t len) {
    uint32_t sum = 0;
    size_t i = 0;
    for (; i + 1 < len; i += 2) {
        sum += readBe16(data + i);
    }
    if (i < len) {
        sum += static_cast<uint32_t>(data[i]) << 8;
    }
    return sum;
}

} // namespace

bool parseDnsMessage(const uint8_t* dnsData, size_t dnsLen, DnsQueryInfo& outInfo) {
    if (!dnsData || dnsLen < 12) {
        return false;
    }

    const uint16_t flags = readBe16(dnsData + 2);
    if ((flags & 0x8000u) != 0) {
        return false; // Reject DNS responses passed as queries
    }
    const uint16_t qdCount = readBe16(dnsData + 4);
    if (qdCount == 0) {
        return false;
    }

    outInfo.txId = readBe16(dnsData);
    outInfo.flags = flags;

    size_t nextOffset = 0;
    if (!decodeDnsName(dnsData, dnsLen, 12, outInfo.qname, kMaxDnsNameLen, outInfo.qnameLen, nextOffset)) {
        return false;
    }
    if (nextOffset + 4 > dnsLen) {
        return false;
    }

    outInfo.qtype = readBe16(dnsData + nextOffset);
    outInfo.qclass = readBe16(dnsData + nextOffset + 2);
    outInfo.questionEndOffset = nextOffset + 4;
    outInfo.dnsLen = dnsLen;
    return true;
}

bool parseIpUdpDnsQuery(const uint8_t* packet, size_t packetLen, DnsQueryInfo& outInfo) {
    if (!packet || packetLen < 28) {
        return false;
    }

    outInfo = DnsQueryInfo{};
    const uint8_t version = static_cast<uint8_t>((packet[0] >> 4) & 0x0Fu);
    if (version == 4) {
        const size_t ihl = static_cast<size_t>(packet[0] & 0x0Fu) * 4;
        if (ihl < 20 || packetLen < ihl + 8) {
            return false;
        }
        const uint16_t totalLen = readBe16(packet + 2);
        if (totalLen > 0 && (totalLen < ihl + 8 || totalLen > packetLen)) {
            return false; // Truncated or malformed IPv4 packet
        }
        const uint16_t fragField = readBe16(packet + 6);
        if ((fragField & 0x3FFFu) != 0) {
            return false; // Reject fragmented IPv4 packets (MF bit or non-zero offset)
        }
        const size_t effectiveLen = (totalLen >= ihl + 8) ? totalLen : packetLen;
        if (packet[9] != 17) { // UDP
            return false;
        }
        outInfo.ipVersion = 4;
        outInfo.ipHeaderLen = ihl;
        std::memcpy(outInfo.srcIp, packet + 12, 4);
        std::memcpy(outInfo.dstIp, packet + 16, 4);

        const uint8_t* udp = packet + ihl;
        outInfo.srcPort = readBe16(udp);
        outInfo.dstPort = readBe16(udp + 2);
        const uint16_t udpLen = readBe16(udp + 4);
        if (outInfo.dstPort != kDnsPort || udpLen < 8 || ihl + udpLen > effectiveLen) {
            return false;
        }

        outInfo.dnsOffset = ihl + 8;
        outInfo.dnsLen = static_cast<size_t>(udpLen) - 8;
        return parseDnsMessage(packet + outInfo.dnsOffset, outInfo.dnsLen, outInfo);
    }

    if (version == 6) {
        if (packetLen < 48) {
            return false;
        }
        const uint16_t payloadLen = readBe16(packet + 4);
        const uint8_t nextHeader = packet[6];
        if (nextHeader != 17) { // Direct UDP (no extension headers)
            return false;
        }
        if (payloadLen < 8 || 40u + payloadLen > packetLen) {
            return false; // Truncated IPv6 packet
        }
        const size_t effectiveLen = 40u + payloadLen;
        outInfo.ipVersion = 6;
        outInfo.ipHeaderLen = 40;
        std::memcpy(outInfo.srcIp, packet + 8, 16);
        std::memcpy(outInfo.dstIp, packet + 24, 16);

        const uint8_t* udp = packet + 40;
        outInfo.srcPort = readBe16(udp);
        outInfo.dstPort = readBe16(udp + 2);
        const uint16_t udpLen = readBe16(udp + 4);
        if (outInfo.dstPort != kDnsPort || udpLen < 8 || 40u + udpLen > effectiveLen) {
            return false;
        }

        outInfo.dnsOffset = 48;
        outInfo.dnsLen = static_cast<size_t>(udpLen) - 8;
        return parseDnsMessage(packet + outInfo.dnsOffset, outInfo.dnsLen, outInfo);
    }

    return false;
}

bool buildNoErrorEmptyDnsResponse(const uint8_t* queryDns,
                                  size_t queryDnsLen,
                                  const DnsQueryInfo& info,
                                  uint8_t* outDns,
                                  size_t outDnsCap,
                                  size_t& outDnsLen) {
    if (!queryDns || !outDns || info.questionEndOffset < 12 || info.questionEndOffset > queryDnsLen) {
        return false;
    }
    const size_t needed = info.questionEndOffset;
    if (outDnsCap < needed) {
        return false;
    }

    std::memcpy(outDns, queryDns, needed);
    // QR=1, RD copied from query, RA=1, RCODE=0 (NOERROR)
    const uint16_t rd = static_cast<uint16_t>(info.flags & 0x0100u);
    writeBe16(outDns + 2, static_cast<uint16_t>(0x8080u | rd));
    writeBe16(outDns + 4, 1); // QDCOUNT
    writeBe16(outDns + 6, 0); // ANCOUNT
    writeBe16(outDns + 8, 0); // NSCOUNT
    writeBe16(outDns + 10, 0); // ARCOUNT
    outDnsLen = needed;
    return true;
}

bool buildRefusedDnsResponse(const uint8_t* queryDns,
                             size_t queryDnsLen,
                             const DnsQueryInfo& info,
                             uint8_t* outDns,
                             size_t outDnsCap,
                             size_t& outDnsLen) {
    if (!queryDns || !outDns || info.questionEndOffset < 12 || info.questionEndOffset > queryDnsLen) {
        return false;
    }
    const size_t needed = info.questionEndOffset;
    if (outDnsCap < needed) {
        return false;
    }

    std::memcpy(outDns, queryDns, needed);
    // QR=1, RD copied from query, RA=1, RCODE=5 (REFUSED)
    const uint16_t rd = static_cast<uint16_t>(info.flags & 0x0100u);
    writeBe16(outDns + 2, static_cast<uint16_t>(0x8085u | rd));
    writeBe16(outDns + 4, 1); // QDCOUNT
    writeBe16(outDns + 6, 0); // ANCOUNT
    writeBe16(outDns + 8, 0); // NSCOUNT
    writeBe16(outDns + 10, 0); // ARCOUNT
    outDnsLen = needed;
    return true;
}

bool stripEdnsClientSubnet(const uint8_t* inDns,
                           size_t inLen,
                           uint8_t* outDns,
                           size_t outCap,
                           size_t& outLen,
                           bool* outModified) {
    if (outModified) *outModified = false;
    outLen = 0;
    if (!inDns || !outDns || inLen < 12 || outCap < inLen) {
        return false;
    }

    const uint16_t arCount = readBe16(inDns + 10);
    if (arCount == 0) {
        std::memcpy(outDns, inDns, inLen);
        outLen = inLen;
        return true;
    }

    const uint16_t qdCount = readBe16(inDns + 4);
    const uint16_t anCount = readBe16(inDns + 6);
    const uint16_t nsCount = readBe16(inDns + 8);

    auto copyUnchanged = [&]() -> bool {
        if (outModified) *outModified = false;
        std::memcpy(outDns, inDns, inLen);
        outLen = inLen;
        return true;
    };

    size_t offset = 12;
    for (uint16_t i = 0; i < qdCount; ++i) {
        if (!skipDnsName(inDns, inLen, offset) || offset + 4 > inLen) {
            return copyUnchanged();
        }
        offset += 4;
    }

    const uint32_t preArRecords = static_cast<uint32_t>(anCount) + static_cast<uint32_t>(nsCount);
    for (uint32_t i = 0; i < preArRecords; ++i) {
        if (!skipDnsName(inDns, inLen, offset) || offset + 10 > inLen) {
            return copyUnchanged();
        }
        const uint16_t rdLen = readBe16(inDns + offset + 8);
        offset += 10;
        if (offset + rdLen > inLen) {
            return copyUnchanged();
        }
        offset += rdLen;
    }

    // Copy header + Questions + Answers + Authority verbatim.
    std::memcpy(outDns, inDns, offset);
    size_t writePos = offset;
    bool modified = false;

    for (uint16_t i = 0; i < arCount; ++i) {
        const size_t rrStart = offset;
        if (!skipDnsName(inDns, inLen, offset) || offset + 10 > inLen) {
            return copyUnchanged();
        }
        const uint16_t rtype = readBe16(inDns + offset);
        const uint16_t rdLen = readBe16(inDns + offset + 8);
        const size_t rrHeaderEnd = offset + 10;
        if (rrHeaderEnd + rdLen > inLen) {
            return copyUnchanged();
        }

        if (rtype != kDnsTypeOPT) {
            const size_t rrTotal = (rrHeaderEnd + rdLen) - rrStart;
            if (writePos + rrTotal > outCap) {
                return copyUnchanged();
            }
            std::memcpy(outDns + writePos, inDns + rrStart, rrTotal);
            writePos += rrTotal;
            offset = rrHeaderEnd + rdLen;
            continue;
        }

        // Copy OPT RR owner name + fixed 10-byte header; rdLen will be updated below.
        const size_t optHeaderBytes = rrHeaderEnd - rrStart;
        if (writePos + optHeaderBytes > outCap) {
            return copyUnchanged();
        }
        std::memcpy(outDns + writePos, inDns + rrStart, optHeaderBytes);
        const size_t rdLenOutPos = writePos + optHeaderBytes - 2;
        writePos += optHeaderBytes;
        const size_t rdataStartOut = writePos;

        size_t optPos = rrHeaderEnd;
        const size_t optEnd = rrHeaderEnd + rdLen;
        while (optPos < optEnd) {
            if (optPos + 4 > optEnd) {
                return copyUnchanged();
            }
            const uint16_t optCode = readBe16(inDns + optPos);
            const uint16_t optLen = readBe16(inDns + optPos + 2);
            optPos += 4;
            if (optPos + optLen > optEnd) {
                return copyUnchanged();
            }

            if (optCode == kEdnsOptClientSubnet && optLen >= 4) {
                // Rewrite ECS to 0.0.0.0/0 (family 1) or ::/0 (family 2): 4 bytes total, no address bytes.
                const uint16_t family = readBe16(inDns + optPos);
                if (writePos + 8 > outCap) {
                    return copyUnchanged();
                }
                const uint16_t srcPrefix = inDns[optPos + 2];
                const uint16_t scopePrefix = inDns[optPos + 3];
                if (optLen != 4 || srcPrefix != 0 || scopePrefix != 0) {
                    modified = true;
                }
                writeBe16(outDns + writePos + 0, kEdnsOptClientSubnet);
                writeBe16(outDns + writePos + 2, 4);
                writeBe16(outDns + writePos + 4, family);
                outDns[writePos + 6] = 0; // SOURCE PREFIX-LENGTH = 0
                outDns[writePos + 7] = 0; // SCOPE PREFIX-LENGTH = 0
                writePos += 8;
            } else {
                const size_t tlvTotal = 4u + optLen;
                if (writePos + tlvTotal > outCap) {
                    return copyUnchanged();
                }
                std::memcpy(outDns + writePos, inDns + optPos - 4, tlvTotal);
                writePos += tlvTotal;
            }
            optPos += optLen;
        }

        const size_t newRdLen = writePos - rdataStartOut;
        writeBe16(outDns + rdLenOutPos, static_cast<uint16_t>(newRdLen));
        offset = optEnd;
    }

    // Preserve any trailing bytes (rare, defensive).
    if (offset < inLen) {
        const size_t tail = inLen - offset;
        if (writePos + tail > outCap) {
            return copyUnchanged();
        }
        std::memcpy(outDns + writePos, inDns + offset, tail);
        writePos += tail;
    }

    outLen = writePos;
    if (outModified) *outModified = modified;
    return true;
}

bool isPrivateOrLoopbackIpv4(uint32_t ip) {
    if ((ip & 0xFF000000u) == 0x7F000000u) return true; // 127.0.0.0/8 (loopback)
    if ((ip & 0xFF000000u) == 0x0A000000u) return true; // 10.0.0.0/8 (RFC 1918)
    if ((ip & 0xFFF00000u) == 0xAC100000u) return true; // 172.16.0.0/12 (RFC 1918)
    if ((ip & 0xFFFF0000u) == 0xC0A80000u) return true; // 192.168.0.0/16 (RFC 1918)
    if ((ip & 0xFF000000u) == 0x00000000u) return true; // 0.0.0.0/8 (unspecified)
    if ((ip & 0xFFFF0000u) == 0xA9FE0000u) return true; // 169.254.0.0/16 (link-local)
    return false;
}

bool isPrivateOrLoopbackIpv6(const uint8_t ip[16]) {
    if (!ip) return false;
    bool allZeroPrefix = true;
    for (int i = 0; i < 15; ++i) {
        if (ip[i] != 0) {
            allZeroPrefix = false;
            break;
        }
    }
    if (allZeroPrefix && (ip[15] == 0 || ip[15] == 1)) {
        return true; // :: or ::1
    }
    if ((ip[0] & 0xFEu) == 0xFCu) {
        return true; // fc00::/7 (ULA)
    }
    if (ip[0] == 0xFEu && (ip[1] & 0xC0u) == 0x80u) {
        return true; // fe80::/10 (link-local)
    }
    // IPv4-mapped IPv6 ::ffff:a.b.c.d
    bool isV4Mapped = true;
    for (int i = 0; i < 10; ++i) {
        if (ip[i] != 0) {
            isV4Mapped = false;
            break;
        }
    }
    if (isV4Mapped && ip[10] == 0xFFu && ip[11] == 0xFFu) {
        const uint32_t v4 = readBe32(ip + 12);
        return isPrivateOrLoopbackIpv4(v4);
    }
    return false;
}

bool responseContainsPrivateIp(const uint8_t* dnsResp, size_t dnsRespLen) {
    if (!dnsResp || dnsRespLen < 12) {
        return false;
    }
    const uint16_t qdCount = readBe16(dnsResp + 4);
    const uint16_t anCount = readBe16(dnsResp + 6);
    if (anCount == 0) {
        return false;
    }

    size_t offset = 12;
    for (uint16_t i = 0; i < qdCount; ++i) {
        if (!skipDnsName(dnsResp, dnsRespLen, offset) || offset + 4 > dnsRespLen) {
            return false;
        }
        offset += 4;
    }

    for (uint16_t i = 0; i < anCount; ++i) {
        if (!skipDnsName(dnsResp, dnsRespLen, offset) || offset + 10 > dnsRespLen) {
            return false;
        }
        const uint16_t rtype = readBe16(dnsResp + offset);
        const uint16_t rclass = readBe16(dnsResp + offset + 2);
        const uint16_t rdLen = readBe16(dnsResp + offset + 8);
        offset += 10;
        if (offset + rdLen > dnsRespLen) {
            return false;
        }
        if (rclass == kDnsClassIN) {
            if (rtype == kDnsTypeA && rdLen == 4) {
                if (isPrivateOrLoopbackIpv4(readBe32(dnsResp + offset))) {
                    return true;
                }
            } else if (rtype == kDnsTypeAAAA && rdLen == 16) {
                if (isPrivateOrLoopbackIpv6(dnsResp + offset)) {
                    return true;
                }
            }
        }
        offset += rdLen;
    }
    return false;
}

bool buildSinkholeDnsResponse(const uint8_t* queryDns,
                              size_t queryDnsLen,
                              const DnsQueryInfo& info,
                              uint8_t* outDns,
                              size_t outDnsCap,
                              size_t& outDnsLen,
                              uint32_t ttlSeconds) {
    if (info.qtype != kDnsTypeA) {
        return buildNoErrorEmptyDnsResponse(queryDns, queryDnsLen, info, outDns, outDnsCap, outDnsLen);
    }

    if (!queryDns || !outDns || info.questionEndOffset < 12 || info.questionEndOffset > queryDnsLen) {
        return false;
    }
    // 16-byte A answer record: 2-byte ptr (0xC00C) + type(2) + class(2) + ttl(4) + rdlen(2) + ipv4(4)
    const size_t needed = info.questionEndOffset + 16;
    if (outDnsCap < needed) {
        return false;
    }

    std::memcpy(outDns, queryDns, info.questionEndOffset);
    const uint16_t rd = static_cast<uint16_t>(info.flags & 0x0100u);
    writeBe16(outDns + 2, static_cast<uint16_t>(0x8080u | rd));
    writeBe16(outDns + 4, 1); // QDCOUNT
    writeBe16(outDns + 6, 1); // ANCOUNT
    writeBe16(outDns + 8, 0); // NSCOUNT
    writeBe16(outDns + 10, 0); // ARCOUNT

    uint8_t* ans = outDns + info.questionEndOffset;
    writeBe16(ans + 0, 0xC00Cu);       // Compression pointer to QNAME at offset 12
    writeBe16(ans + 2, kDnsTypeA);     // TYPE A
    writeBe16(ans + 4, kDnsClassIN);   // CLASS IN
    writeBe32(ans + 6, ttlSeconds);    // TTL
    writeBe16(ans + 10, 4);            // RDLENGTH = 4
    writeBe32(ans + 12, 0x00000000u);  // 0.0.0.0

    outDnsLen = needed;
    return true;
}

uint16_t computeIpv4Checksum(const uint8_t* header, size_t headerLen) {
    return finalizeOnesComplement(sumWords(header, headerLen));
}

uint16_t computeUdpChecksum(uint8_t ipVersion,
                            const uint8_t* srcIp,
                            const uint8_t* dstIp,
                            const uint8_t* udpSegment,
                            size_t udpLen) {
    uint32_t sum = 0;
    if (ipVersion == 4) {
        sum += sumWords(srcIp, 4);
        sum += sumWords(dstIp, 4);
        sum += 17u; // UDP protocol
        sum += static_cast<uint32_t>(udpLen);
    } else if (ipVersion == 6) {
        sum += sumWords(srcIp, 16);
        sum += sumWords(dstIp, 16);
        sum += static_cast<uint32_t>(udpLen);
        sum += 17u; // Next header = UDP
    } else {
        return 0;
    }

    sum += sumWords(udpSegment, udpLen);
    const uint16_t cs = finalizeOnesComplement(sum);
    return (cs == 0 && ipVersion == 6) ? 0xFFFFu : cs;
}

bool wrapUdpIpResponse(const DnsQueryInfo& reqInfo,
                       const uint8_t* dnsResp,
                       size_t dnsRespLen,
                       uint8_t* outPacket,
                       size_t outPacketCap,
                       size_t& outPacketLen) {
    if (!dnsResp || !outPacket || dnsRespLen == 0) {
        return false;
    }

    const size_t udpLen = 8 + dnsRespLen;
    if (reqInfo.ipVersion == 4) {
        const size_t ipHeaderLen = 20;
        const size_t totalLen = ipHeaderLen + udpLen;
        if (outPacketCap < totalLen || totalLen > 65535) {
            return false;
        }

        std::memset(outPacket, 0, ipHeaderLen);
        outPacket[0] = 0x45u; // IPv4, IHL = 5 (20 bytes)
        writeBe16(outPacket + 2, static_cast<uint16_t>(totalLen));
        outPacket[8] = 64;    // TTL
        outPacket[9] = 17;    // UDP
        std::memcpy(outPacket + 12, reqInfo.dstIp, 4); // Reversed src/dst
        std::memcpy(outPacket + 16, reqInfo.srcIp, 4);
        writeBe16(outPacket + 10, computeIpv4Checksum(outPacket, ipHeaderLen));

        uint8_t* udp = outPacket + ipHeaderLen;
        writeBe16(udp + 0, reqInfo.dstPort);
        writeBe16(udp + 2, reqInfo.srcPort);
        writeBe16(udp + 4, static_cast<uint16_t>(udpLen));
        writeBe16(udp + 6, 0);
        std::memcpy(udp + 8, dnsResp, dnsRespLen);

        const uint16_t udpCs = computeUdpChecksum(4, outPacket + 12, outPacket + 16, udp, udpLen);
        writeBe16(udp + 6, udpCs);

        outPacketLen = totalLen;
        return true;
    }

    if (reqInfo.ipVersion == 6) {
        const size_t ipHeaderLen = 40;
        const size_t totalLen = ipHeaderLen + udpLen;
        if (outPacketCap < totalLen || udpLen > 65535) {
            return false;
        }

        std::memset(outPacket, 0, ipHeaderLen);
        outPacket[0] = 0x60u; // IPv6
        writeBe16(outPacket + 4, static_cast<uint16_t>(udpLen));
        outPacket[6] = 17;    // Next header: UDP
        outPacket[7] = 64;    // Hop limit
        std::memcpy(outPacket + 8, reqInfo.dstIp, 16);  // Reversed
        std::memcpy(outPacket + 24, reqInfo.srcIp, 16);

        uint8_t* udp = outPacket + ipHeaderLen;
        writeBe16(udp + 0, reqInfo.dstPort);
        writeBe16(udp + 2, reqInfo.srcPort);
        writeBe16(udp + 4, static_cast<uint16_t>(udpLen));
        writeBe16(udp + 6, 0);
        std::memcpy(udp + 8, dnsResp, dnsRespLen);

        const uint16_t udpCs = computeUdpChecksum(6, outPacket + 8, outPacket + 24, udp, udpLen);
        writeBe16(udp + 6, udpCs);

        outPacketLen = totalLen;
        return true;
    }

    return false;
}

uint32_t extractMinTtl(const uint8_t* dnsResp, size_t dnsRespLen, uint32_t defaultTtl, uint32_t maxTtl) {
    if (!dnsResp || dnsRespLen < 12) {
        return defaultTtl;
    }
    const uint16_t qdCount = readBe16(dnsResp + 4);
    const uint16_t anCount = readBe16(dnsResp + 6);
    if (anCount == 0) {
        return defaultTtl;
    }

    size_t offset = 12;
    for (uint16_t i = 0; i < qdCount; ++i) {
        if (!skipDnsName(dnsResp, dnsRespLen, offset) || offset + 4 > dnsRespLen) {
            return defaultTtl;
        }
        offset += 4;
    }

    bool found = false;
    uint32_t minTtl = maxTtl;
    for (uint16_t i = 0; i < anCount; ++i) {
        if (!skipDnsName(dnsResp, dnsRespLen, offset) || offset + 10 > dnsRespLen) {
            break;
        }
        const uint32_t ttl = readBe32(dnsResp + offset + 4);
        const uint16_t rdLen = readBe16(dnsResp + offset + 8);
        offset += 10;
        if (offset + rdLen > dnsRespLen) {
            break;
        }
        offset += rdLen;
        if (!found || ttl < minTtl) {
            minTtl = ttl;
            found = true;
        }
    }

    if (!found) {
        return defaultTtl;
    }
    if (minTtl > maxTtl) {
        return maxTtl;
    }
    return minTtl;
}

size_t extractIpv4Answers(const uint8_t* dnsResp,
                          size_t dnsRespLen,
                          uint32_t* outIps,
                          size_t maxIps,
                          uint32_t& outMinTtl) {
    outMinTtl = 300u;
    if (!dnsResp || !outIps || maxIps == 0 || dnsRespLen < 12) {
        return 0;
    }
    const uint16_t qdCount = readBe16(dnsResp + 4);
    const uint16_t anCount = readBe16(dnsResp + 6);
    if (anCount == 0) {
        return 0;
    }

    size_t offset = 12;
    for (uint16_t i = 0; i < qdCount; ++i) {
        if (!skipDnsName(dnsResp, dnsRespLen, offset) || offset + 4 > dnsRespLen) {
            return 0;
        }
        offset += 4;
    }

    size_t count = 0;
    bool foundTtl = false;
    uint32_t minTtl = 3600u;
    for (uint16_t i = 0; i < anCount && count < maxIps; ++i) {
        if (!skipDnsName(dnsResp, dnsRespLen, offset) || offset + 10 > dnsRespLen) {
            break;
        }
        const uint16_t rtype = readBe16(dnsResp + offset);
        const uint16_t rclass = readBe16(dnsResp + offset + 2);
        const uint32_t ttl = readBe32(dnsResp + offset + 4);
        const uint16_t rdLen = readBe16(dnsResp + offset + 8);
        offset += 10;
        if (offset + rdLen > dnsRespLen) {
            break;
        }
        if (rtype == kDnsTypeA && rclass == kDnsClassIN && rdLen == 4) {
            outIps[count++] = readBe32(dnsResp + offset);
            if (!foundTtl || ttl < minTtl) {
                minTtl = ttl;
                foundTtl = true;
            }
        }
        offset += rdLen;
    }
    if (foundTtl) {
        outMinTtl = minTtl < 30u ? 30u : (minTtl > 3600u ? 3600u : minTtl);
    }
    return count;
}

} // namespace veildns
