#include "DnsCore/LruCache.hpp"

#include <cstring>

namespace veildns {
namespace {

inline char lowerAscii(char c) {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

} // namespace

LruCache::LruCache(size_t capacity)
    : capacity_(capacity), slots_(capacity) {}

void LruCache::clear() {
    for (auto& slot : slots_) {
        slot.inUse = 0;
        slot.prev = kInvalidIndex;
        slot.next = kInvalidIndex;
    }
    count_ = 0;
    head_ = kInvalidIndex;
    tail_ = kInvalidIndex;
}

uint64_t LruCache::computeHash(std::string_view domain, uint16_t qtype, uint16_t qclass) {
    // FNV-1a 64-bit
    uint64_t h = 14695981039346656037ull;
    for (char ch : domain) {
        h ^= static_cast<uint8_t>(lowerAscii(ch));
        h *= 1099511628211ull;
    }
    h ^= qtype;
    h *= 1099511628211ull;
    h ^= qclass;
    h *= 1099511628211ull;
    return h;
}

bool LruCache::keyEquals(const Slot& slot, std::string_view domain, uint16_t qtype, uint16_t qclass) {
    if (!slot.inUse || slot.qtype != qtype || slot.qclass != qclass || slot.domainLen != domain.size()) {
        return false;
    }
    for (size_t i = 0; i < domain.size(); ++i) {
        if (slot.domain[i] != lowerAscii(domain[i])) {
            return false;
        }
    }
    return true;
}

void LruCache::detach(uint32_t idx) {
    Slot& s = slots_[idx];
    if (s.prev != kInvalidIndex) {
        slots_[s.prev].next = s.next;
    } else if (head_ == idx) {
        head_ = s.next;
    }
    if (s.next != kInvalidIndex) {
        slots_[s.next].prev = s.prev;
    } else if (tail_ == idx) {
        tail_ = s.prev;
    }
    s.prev = kInvalidIndex;
    s.next = kInvalidIndex;
}

void LruCache::pushFront(uint32_t idx) {
    Slot& s = slots_[idx];
    s.prev = kInvalidIndex;
    s.next = head_;
    if (head_ != kInvalidIndex) {
        slots_[head_].prev = idx;
    }
    head_ = idx;
    if (tail_ == kInvalidIndex) {
        tail_ = idx;
    }
}

void LruCache::moveToFront(uint32_t idx) {
    if (head_ == idx) {
        return;
    }
    detach(idx);
    pushFront(idx);
}

uint32_t LruCache::findSlot(uint64_t hash, std::string_view domain, uint16_t qtype, uint16_t qclass) const {
    uint32_t cur = head_;
    while (cur != kInvalidIndex) {
        const Slot& s = slots_[cur];
        if (s.hash == hash && keyEquals(s, domain, qtype, qclass)) {
            return cur;
        }
        cur = s.next;
    }
    return kInvalidIndex;
}

bool LruCache::get(std::string_view domain,
                   uint16_t qtype,
                   uint16_t qclass,
                   uint16_t txId,
                   uint64_t nowSec,
                   uint8_t* outBuf,
                   size_t outCap,
                   size_t& outLen) {
    if (capacity_ == 0 || count_ == 0 || !outBuf || domain.empty() || domain.size() > kMaxKeyDomainLen) {
        return false;
    }

    const uint64_t h = computeHash(domain, qtype, qclass);
    const uint32_t idx = findSlot(h, domain, qtype, qclass);
    if (idx == kInvalidIndex) {
        return false;
    }

    Slot& s = slots_[idx];
    if (nowSec >= s.expiresAtSec) {
        detach(idx);
        s.inUse = 0;
        --count_;
        return false;
    }

    if (outCap < s.payloadLen || s.payloadLen < 12) {
        return false;
    }

    std::memcpy(outBuf, s.payload, s.payloadLen);
    outBuf[0] = static_cast<uint8_t>((txId >> 8) & 0xFFu);
    outBuf[1] = static_cast<uint8_t>(txId & 0xFFu);
    outLen = s.payloadLen;

    moveToFront(idx);
    return true;
}

bool LruCache::put(std::string_view domain,
                   uint16_t qtype,
                   uint16_t qclass,
                   const uint8_t* dnsResponse,
                   size_t dnsLen,
                   uint32_t ttlSec,
                   uint64_t nowSec) {
    if (capacity_ == 0 || !dnsResponse || dnsLen < 12 || dnsLen > kMaxCachedPacketSize ||
        domain.empty() || domain.size() > kMaxKeyDomainLen || ttlSec == 0) {
        return false;
    }

    const uint64_t h = computeHash(domain, qtype, qclass);
    uint32_t idx = findSlot(h, domain, qtype, qclass);

    if (idx == kInvalidIndex) {
        if (count_ < capacity_) {
            for (uint32_t i = 0; i < static_cast<uint32_t>(capacity_); ++i) {
                if (!slots_[i].inUse) {
                    idx = i;
                    break;
                }
            }
            if (idx == kInvalidIndex) {
                return false;
            }
            ++count_;
        } else {
            // Evict least recently used (tail)
            idx = tail_;
            if (idx == kInvalidIndex) {
                return false;
            }
            detach(idx);
        }
    } else {
        detach(idx);
    }

    Slot& s = slots_[idx];
    s.inUse = 1;
    s.hash = h;
    s.expiresAtSec = nowSec + ttlSec;
    s.qtype = qtype;
    s.qclass = qclass;
    s.domainLen = static_cast<uint16_t>(domain.size());
    s.payloadLen = static_cast<uint16_t>(dnsLen);

    for (size_t i = 0; i < domain.size(); ++i) {
        s.domain[i] = lowerAscii(domain[i]);
    }
    s.domain[domain.size()] = '\0';
    std::memcpy(s.payload, dnsResponse, dnsLen);

    pushFront(idx);
    return true;
}

size_t LruCache::memoryUsageBytes() const {
    return slots_.capacity() * sizeof(Slot);
}

} // namespace veildns
