#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace veildns {

// Fixed-capacity, zero-allocation open-addressing IPv4 route table with TTL expiration.
// Stores network-byte-order IPv4 addresses (e.g. 1.1.1.1 = 0x01010101 in host-order uint32).
class IpRouteTable {
public:
    // Must be a power of 2 for fast bitmasking.
    static constexpr size_t kCapacity = 8192;

    IpRouteTable() = default;

    void clear();
    void insert(uint32_t ipv4HostOrder, uint64_t nowSec, uint32_t ttlSec);
    bool contains(uint32_t ipv4HostOrder, uint64_t nowSec) const;
    size_t countActive(uint64_t nowSec) const;

    // Static check for private, CGNAT, loopback, link-local, multicast, and unspecified CIDRs:
    // 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
    // 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4.
    static bool isExcludedLocalIpv4(uint32_t ipv4HostOrder);

    // Checks whether domain ends with ".by" or ".ru" (or equals "by" / "ru").
    static bool isExcludedDomesticDomain(std::string_view domain);

private:
    struct Slot {
        uint32_t ip = 0;
        uint64_t expiresAtSec = 0;
        uint8_t  occupied = 0;
    };

    static inline size_t hashIp(uint32_t ip) {
        ip ^= ip >> 16;
        ip *= 0x7feb352du;
        ip ^= ip >> 15;
        ip *= 0x846ca68bu;
        ip ^= ip >> 16;
        return static_cast<size_t>(ip) & (kCapacity - 1u);
    }

    Slot slots_[kCapacity] = {};
    size_t count_ = 0;
};

} // namespace veildns
