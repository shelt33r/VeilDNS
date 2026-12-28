#include "DnsCore/IpRouteTable.hpp"

#include <cstring>

namespace veildns {

void IpRouteTable::clear() {
    std::memset(slots_, 0, sizeof(slots_));
    count_ = 0;
}

void IpRouteTable::insert(uint32_t ipv4HostOrder, uint64_t nowSec, uint32_t ttlSec) {
    if (ipv4HostOrder == 0 || isExcludedLocalIpv4(ipv4HostOrder)) return;
    if (ttlSec < 30u) ttlSec = 30u;
    if (ttlSec > 3600u) ttlSec = 3600u;
    const uint64_t expiresAt = nowSec + static_cast<uint64_t>(ttlSec);

    size_t idx = hashIp(ipv4HostOrder);
    size_t firstReusable = kCapacity;

    for (size_t probe = 0; probe < 32u; ++probe) {
        Slot& s = slots_[idx];
        if (s.occupied && s.ip == ipv4HostOrder) {
            s.expiresAtSec = expiresAt;
            return;
        }
        if (!s.occupied || s.expiresAtSec <= nowSec) {
            if (firstReusable == kCapacity) {
                firstReusable = idx;
            }
            if (!s.occupied) break;
        }
        idx = (idx + 1u) & (kCapacity - 1u);
    }

    if (firstReusable == kCapacity) {
        firstReusable = hashIp(ipv4HostOrder);
    }
    Slot& dst = slots_[firstReusable];
    if (!dst.occupied) {
        ++count_;
    }
    dst.ip = ipv4HostOrder;
    dst.expiresAtSec = expiresAt;
    dst.occupied = 1;
}

bool IpRouteTable::contains(uint32_t ipv4HostOrder, uint64_t nowSec) const {
    if (ipv4HostOrder == 0) return false;
    size_t idx = hashIp(ipv4HostOrder);
    for (size_t probe = 0; probe < 32u; ++probe) {
        const Slot& s = slots_[idx];
        if (!s.occupied) return false;
        if (s.ip == ipv4HostOrder) {
            return s.expiresAtSec > nowSec;
        }
        idx = (idx + 1u) & (kCapacity - 1u);
    }
    return false;
}

size_t IpRouteTable::countActive(uint64_t nowSec) const {
    size_t active = 0;
    for (size_t i = 0; i < kCapacity; ++i) {
        if (slots_[i].occupied && slots_[i].expiresAtSec > nowSec) {
            ++active;
        }
    }
    return active;
}

bool IpRouteTable::isExcludedLocalIpv4(uint32_t ip) {
    // 0.0.0.0/8
    if ((ip & 0xFF000000u) == 0x00000000u) return true;
    // 10.0.0.0/8
    if ((ip & 0xFF000000u) == 0x0A000000u) return true;
    // 100.64.0.0/10 (CGNAT & Tailscale MagicDNS 100.100.100.100)
    if ((ip & 0xFFC00000u) == 0x64400000u) return true;
    // 127.0.0.0/8
    if ((ip & 0xFF000000u) == 0x7F000000u) return true;
    // 169.254.0.0/16
    if ((ip & 0xFFFF0000u) == 0xA9FE0000u) return true;
    // 172.16.0.0/12
    if ((ip & 0xFFF00000u) == 0xAC100000u) return true;
    // 192.168.0.0/16
    if ((ip & 0xFFFF0000u) == 0xC0A80000u) return true;
    // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved/broadcast)
    if ((ip & 0xE0000000u) == 0xE0000000u) return true;
    return false;
}

static inline char toLowerAscii(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

static bool endsWithCaseInsensitive(std::string_view s, std::string_view suffix) {
    if (s.size() < suffix.size()) return false;
    const size_t offset = s.size() - suffix.size();
    for (size_t i = 0; i < suffix.size(); ++i) {
        if (toLowerAscii(s[offset + i]) != suffix[i]) return false;
    }
    return true;
}

bool IpRouteTable::isExcludedDomesticDomain(std::string_view domain) {
    while (!domain.empty() && domain.back() == '.') {
        domain.remove_suffix(1);
    }
    if (domain.empty()) return false;
    return endsWithCaseInsensitive(domain, ".by") ||
           endsWithCaseInsensitive(domain, ".ru") ||
           endsWithCaseInsensitive(domain, ".xn--p1ai") || // .рф
           endsWithCaseInsensitive(domain, ".xn--90ais");   // .бел
}

} // namespace veildns
