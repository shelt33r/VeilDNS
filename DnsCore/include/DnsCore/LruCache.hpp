#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace veildns {

// Fixed-capacity, TTL-aware LRU DNS cache.
// All entry storage is pre-allocated at construction so get()/put() perform zero heap allocations.
class LruCache {
public:
    static constexpr size_t kMaxCachedPacketSize = 512;
    static constexpr size_t kMaxKeyDomainLen = 255;

    explicit LruCache(size_t capacity = 2048);

    void clear();

    // Looks up a cached DNS response. If present and not expired, copies into outBuf,
    // patches the transaction ID to txId, moves the entry to MRU, and returns true.
    bool get(std::string_view domain,
             uint16_t qtype,
             uint16_t qclass,
             uint16_t txId,
             uint64_t nowSec,
             uint8_t* outBuf,
             size_t outCap,
             size_t& outLen);

    // Stores a DNS response with TTL in seconds. Overwrites matching key or evicts LRU.
    bool put(std::string_view domain,
             uint16_t qtype,
             uint16_t qclass,
             const uint8_t* dnsResponse,
             size_t dnsLen,
             uint32_t ttlSec,
             uint64_t nowSec);

    size_t size() const { return count_; }
    size_t capacity() const { return capacity_; }
    size_t memoryUsageBytes() const;

private:
    static constexpr uint32_t kInvalidIndex = 0xFFFFFFFFu;

    struct Slot {
        uint64_t hash = 0;
        uint64_t expiresAtSec = 0;
        uint16_t qtype = 0;
        uint16_t qclass = 0;
        uint16_t domainLen = 0;
        uint16_t payloadLen = 0;
        uint32_t prev = kInvalidIndex;
        uint32_t next = kInvalidIndex;
        uint8_t  inUse = 0;
        char     domain[kMaxKeyDomainLen + 1] = {};
        uint8_t  payload[kMaxCachedPacketSize] = {};
    };

    static uint64_t computeHash(std::string_view domain, uint16_t qtype, uint16_t qclass);
    static bool keyEquals(const Slot& slot, std::string_view domain, uint16_t qtype, uint16_t qclass);

    void moveToFront(uint32_t idx);
    void detach(uint32_t idx);
    void pushFront(uint32_t idx);
    uint32_t findSlot(uint64_t hash, std::string_view domain, uint16_t qtype, uint16_t qclass) const;
    void hashInsert(uint64_t hash, uint32_t slotIdx);
    void hashRemove(uint64_t hash, uint32_t slotIdx);

    size_t capacity_ = 0;
    size_t count_ = 0;
    uint32_t head_ = kInvalidIndex;
    uint32_t tail_ = kInvalidIndex;
    uint32_t freeHead_ = kInvalidIndex;
    uint32_t hashMask_ = 0;
    std::vector<Slot> slots_;
    std::vector<uint32_t> hashTable_;
};

} // namespace veildns
