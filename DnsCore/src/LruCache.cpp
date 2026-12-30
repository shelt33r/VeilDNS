#include "DnsCore/LruCache.hpp"

#include <algorithm>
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
    : capacity_(capacity), slots_(capacity) {
    if (capacity_ > 0) {
        size_t tableSize = 16;
        while (tableSize < capacity_ * 2) {
            tableSize <<= 1;
        }
        hashMask_ = static_cast<uint32_t>(tableSize - 1);
        hashTable_.assign(tableSize, kInvalidIndex);
        for (size_t i = 0; i < capacity_; ++i) {
            slots_[i].next = (i + 1 < capacity_) ? static_cast<uint32_t>(i + 1) : kInvalidIndex;
        }
        freeHead_ = 0;
    }
}

void LruCache::clear() {
    for (size_t i = 0; i < capacity_; ++i) {
        slots_[i].inUse = 0;
        slots_[i].prev = kInvalidIndex;
        slots_[i].next = (i + 1 < capacity_) ? static_cast<uint32_t>(i + 1) : kInvalidIndex;
    }
    if (!hashTable_.empty()) {
        std::fill(hashTable_.begin(), hashTable_.end(), kInvalidIndex);
    }
    count_ = 0;
    head_ = kInvalidIndex;
    tail_ = kInvalidIndex;
    freeHead_ = capacity_ > 0 ? 0 : kInvalidIndex;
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

void LruCache::hashInsert(uint64_t hash, uint32_t slotIdx) {
    uint32_t pos = static_cast<uint32_t>(hash) & hashMask_;
    while (hashTable_[pos] != kInvalidIndex) {
        if (hashTable_[pos] == slotIdx) {
            return;
        }
        pos = (pos + 1u) & hashMask_;
    }
    hashTable_[pos] = slotIdx;
}

void LruCache::hashRemove(uint64_t hash, uint32_t slotIdx) {
    uint32_t pos = static_cast<uint32_t>(hash) & hashMask_;
    while (hashTable_[pos] != kInvalidIndex) {
        if (hashTable_[pos] == slotIdx) {
            // Backward-shift deletion avoids tombstones and preserves O(1) lookups.
            uint32_t hole = pos;
            uint32_t next = (pos + 1u) & hashMask_;
            while (hashTable_[next] != kInvalidIndex) {
                const uint32_t ideal = static_cast<uint32_t>(slots_[hashTable_[next]].hash) & hashMask_;
                const bool move = (hole <= next)
                    ? (ideal <= hole || ideal > next)
                    : (ideal <= hole && ideal > next);
                if (move) {
                    hashTable_[hole] = hashTable_[next];
                    hole = next;
                }
                next = (next + 1u) & hashMask_;
            }
            hashTable_[hole] = kInvalidIndex;
            return;
        }
        pos = (pos + 1u) & hashMask_;
    }
}

uint32_t LruCache::findSlot(uint64_t hash, std::string_view domain, uint16_t qtype, uint16_t qclass) const {
    if (hashTable_.empty()) {
        return kInvalidIndex;
    }
    uint32_t pos = static_cast<uint32_t>(hash) & hashMask_;
    while (hashTable_[pos] != kInvalidIndex) {
        const uint32_t idx = hashTable_[pos];
        const Slot& s = slots_[idx];
        if (s.hash == hash && keyEquals(s, domain, qtype, qclass)) {
            return idx;
        }
        pos = (pos + 1u) & hashMask_;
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
        hashRemove(s.hash, idx);
        detach(idx);
        s.inUse = 0;
        s.next = freeHead_;
        freeHead_ = idx;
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
            idx = freeHead_;
            if (idx == kInvalidIndex) {
                return false;
            }
            freeHead_ = slots_[idx].next;
            slots_[idx].next = kInvalidIndex;
            ++count_;
        } else {
            // Evict least recently used (tail)
            idx = tail_;
            if (idx == kInvalidIndex) {
                return false;
            }
            hashRemove(slots_[idx].hash, idx);
            detach(idx);
        }
    } else {
        detach(idx);
    }

    Slot& s = slots_[idx];
    const bool needInsert = (!s.inUse || s.hash != h);
    if (s.inUse && s.hash != h) {
        hashRemove(s.hash, idx);
    }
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

    if (needInsert) {
        hashInsert(h, idx);
    }
    pushFront(idx);
    return true;
}

size_t LruCache::memoryUsageBytes() const {
    return slots_.capacity() * sizeof(Slot) + hashTable_.capacity() * sizeof(uint32_t);
}

} // namespace veildns
