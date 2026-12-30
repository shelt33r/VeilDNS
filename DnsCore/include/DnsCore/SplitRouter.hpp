#pragma once

#include "DnsCore/IpRouteTable.hpp"
#include "DnsCore/LruCache.hpp"
#include "DnsCore/PacketParser.hpp"
#include "DnsCore/RadixFilter.hpp"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string_view>

namespace veildns {

enum class RouteAction : int32_t {
    Drop            = 0,  // Invalid/non-DNS packet
    ForwardDefault  = 1,  // Send to primary DoH/DoT or system DNS
    ForwardAi       = 2,  // Send to AI / SmartDNS DoH/DoT server
    BlockAd         = 3,  // Immediate sinkhole response written to outBuf
    BlockAntiLeak   = 4,  // Immediate empty NOERROR for AI AAAA/SVCB/HTTPS
    CacheHit        = 5,  // Immediate cached DNS response written to outBuf
    BlockRebind     = 6   // DNS Rebinding response blocked (REFUSED)
};

struct RouterConfig {
    bool adBlockEnabled = true;
    bool aiSplitEnabled = true;
    bool antiLeakEnabled = true;
    bool tlsFragmentEnabled = true;
    bool loggingEnabled = true;
    bool dnsRebindingProtection = true;
    uint16_t tlsFragmentSize = 3;
};

struct RouterStats {
    uint64_t totalQueries = 0;
    uint64_t adsBlocked = 0;
    uint64_t aiRouted = 0;
    uint64_t antiLeakBlocked = 0;
    uint64_t cacheHits = 0;
    uint64_t whitelistHits = 0;
    uint64_t rebindBlocked = 0;
    uint64_t domainCount = 0;
    uint64_t aiDomainCount = 0;
    uint64_t whitelistCount = 0;
    uint64_t memoryBytes = 0;
    uint64_t cacheEntries = 0;
};

struct LogEntry {
    uint64_t timestampSec = 0;
    uint16_t qtype = 0;
    RouteAction action = RouteAction::Drop;
    char domain[kMaxDnsNameLen] = {};
};

class SplitRouter {
public:
    static constexpr size_t kLogRingCapacity = 200;

    explicit SplitRouter(size_t cacheCapacity = 2048);

    void setConfig(const RouterConfig& config);
    RouterConfig getConfig() const;
    void setLoggingEnabled(bool enabled);

    void loadDefaultAiDomains();
    void clearAiDomains();
    void setAiDomainsText(std::string_view text);
    void addAiDomain(std::string_view domain);

    void clearAdBlockDomains();
    size_t addAdBlockRulesText(std::string_view text);
    void finalizeAdBlock();
    void addAdBlockDomain(std::string_view domain);

    void clearWhitelistDomains();
    void setWhitelistDomainsText(std::string_view text);
    void addWhitelistDomain(std::string_view domain);

    // 1. Whitelist -> ForwardDefault (no AdBlock / no AI split)
    // 2. AdBlock   -> BlockAd (0.0.0.0 / empty AAAA)
    // 3. AI Split  -> BlockAntiLeak (AAAA/SVCB/HTTPS) or CacheHit or ForwardAi
    // 4. Default   -> CacheHit or ForwardDefault
    RouteAction processIpPacket(const uint8_t* inPacket,
                                size_t inLen,
                                uint64_t nowSec,
                                uint8_t* outPacket,
                                size_t outCap,
                                size_t& outLen,
                                DnsQueryInfo* outQueryInfo = nullptr);

    RouteAction processDnsQuery(const uint8_t* inDns,
                                size_t inLen,
                                uint64_t nowSec,
                                uint8_t* outDns,
                                size_t outCap,
                                size_t& outLen,
                                DnsQueryInfo* outQueryInfo = nullptr);

    bool cachePut(std::string_view domain,
                  uint16_t qtype,
                  uint16_t qclass,
                  const uint8_t* dnsResp,
                  size_t dnsRespLen,
                  uint32_t ttlSec,
                  uint64_t nowSec);

    void clearCache();

    // Checks an upstream DNS response for DNS Rebinding (private/loopback IPv4/IPv6 answers
    // for non-local, non-whitelisted domains). If blocked, writes a REFUSED response to outDns,
    // increments rebindBlocked_, logs RouteAction::BlockRebind, and returns true.
    bool checkAndBlockRebinding(std::string_view domain,
                                uint16_t qtype,
                                const uint8_t* queryDns,
                                size_t queryDnsLen,
                                const uint8_t* dnsResp,
                                size_t dnsRespLen,
                                uint64_t nowSec,
                                uint8_t* outDns,
                                size_t outDnsCap,
                                size_t& outDnsLen);

    // Dynamic Split-Routing (Split-DNS -> WARP)
    // Records resolved IPv4 A answers from a DNS response into either WARP or direct-exclusion table.
    size_t recordResolvedIps(std::string_view domain,
                             const uint8_t* dnsResp,
                             size_t dnsRespLen,
                             uint64_t nowSec);
    // warpMode: 0 = Split/Foreign domains only, 1 = Global WARP (all except local & .by/.ru)
    bool shouldRouteIpToWarp(uint32_t ipv4HostOrder, uint64_t nowSec, int32_t warpMode) const;
    void clearWarpRoutes();
    size_t searchRules(int32_t listType,
                       std::string_view query,
                       size_t offset,
                       size_t limit,
                       std::string& outLines) const;

    RouterStats getStats() const;
    size_t getRecentLogs(LogEntry* outEntries, size_t maxEntries) const;
    void clearLogs();

    // Returns the static list of built-in AI domains.
    static const char* const* defaultAiDomains(size_t& outCount);

private:
    RouteAction evaluateLocked(const uint8_t* dnsData,
                               size_t dnsLen,
                               const DnsQueryInfo& info,
                               uint64_t nowSec,
                               uint8_t* outDns,
                               size_t outDnsCap,
                               size_t& outDnsLen);

    void pushLogLocked(uint64_t nowSec, const char* domain, uint16_t qtype, RouteAction action);

    mutable std::mutex mutex_;
    RouterConfig config_;
    RadixFilter whitelist_;
    RadixFilter adblock_;
    RadixFilter aiDomains_;
    IpRouteTable warpRoutes_;
    IpRouteTable directExclusions_;
    LruCache cache_;

    uint64_t totalQueries_ = 0;
    uint64_t adsBlocked_ = 0;
    uint64_t aiRouted_ = 0;
    uint64_t antiLeakBlocked_ = 0;
    uint64_t cacheHits_ = 0;
    uint64_t whitelistHits_ = 0;
    uint64_t rebindBlocked_ = 0;

    LogEntry logRing_[kLogRingCapacity] = {};
    size_t logWriteIdx_ = 0;
    size_t logCount_ = 0;
};

} // namespace veildns
