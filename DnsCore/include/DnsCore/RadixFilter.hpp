#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace veildns {

// Memory-compact domain & wildcard (*.domain.com) matcher backed by a contiguous
// string arena and sorted span index.
// 100,000 domains typically occupy ~3 MB RAM (well under the 15 MB iOS budget).
class RadixFilter {
public:
    RadixFilter() = default;

    void clear();

    // Adds a single domain or wildcard pattern (*.example.com or example.com).
    // If matchSubdomains is true, plain "example.com" also matches "*.example.com".
    void addRule(std::string_view rule, bool matchSubdomains = true);

    // Parses multi-line hosts / AdGuard DNS / plain domain text:
    // - Comments starting with '#' or '!'
    // - Hosts lines: "0.0.0.0 ad.example.com" or "127.0.0.1 ad.example.com"
    // - AdGuard lines: "||ad.example.com^" (optional modifiers after '$' ignored)
    // - Wildcards: "*.example.com"
    // - Plain domains: "example.com"
    size_t addRawRulesText(std::string_view text, bool matchSubdomains = true);

    // Sorts and deduplicates the index for O(labels * log N) zero-allocation lookups.
    void finalize();

    // Zero-allocation lookup. Input is matched case-insensitively with trailing dot ignored.
    bool matches(std::string_view domain) const;

    // Paginated substring search across finalized rules for off-main-thread UI filtering.
    // Writes matched domains separated by '\n' into outLines and returns total match count.
    size_t searchRules(std::string_view query,
                       size_t offset,
                       size_t limit,
                       std::string& outLines) const;

    size_t entryCount() const { return entries_.size(); }
    size_t memoryUsageBytes() const;

private:
    struct DomainSpan {
        uint32_t offset = 0;
        uint16_t length = 0;
        uint8_t  flags = 0;    // bit 0: matchSubdomains
        uint8_t  reserved = 0;
    };

    static constexpr uint8_t kFlagMatchSubdomains = 0x01;

    static bool normalizeDomain(std::string_view input, char* outBuf, size_t outCap, size_t& outLen);
    std::string_view spanView(const DomainSpan& span) const;
    bool findExact(std::string_view normalized, bool requireSubdomainFlag) const;

    std::string arena_;
    std::vector<DomainSpan> entries_;
    bool finalized_ = true;
};

} // namespace veildns
