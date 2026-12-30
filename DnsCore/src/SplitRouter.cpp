#include "DnsCore/SplitRouter.hpp"

#include <cstring>

namespace veildns {
namespace {

static const char* const kDefaultAiDomains[] = {
    // Google AI / Gemini
    "gemini.google.com",
    "aistudio.google.com",
    "ai.google.dev",
    "alkalimakersuite-pa.clients6.googleapis.com",
    "generativelanguage.googleapis.com",
    "proactivebackend-pa.googleapis.com",
    "robinfrontend-pa.googleapis.com",
    "geller-pa.googleapis.com",
    "assistant-s3-pa.googleapis.com",
    "waa-pa.clients6.googleapis.com",
    "notebooklm.google.com",
    "labs.google",
    "jules.google.com",
    "deepmind.google",
    // OpenAI / ChatGPT
    "chatgpt.com",
    "openai.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "sora.com",
    // Anthropic / Claude
    "claude.ai",
    "anthropic.com",
    "claudeusercontent.com",
    // xAI / Perplexity / Coding
    "grok.com",
    "x.ai",
    "perplexity.ai",
    "pplx.ai",
    "cursor.com",
    "cursor.sh",
    "copilot.microsoft.com",
    "githubcopilot.com",
    // Media GenAI
    "midjourney.com",
    "leonardo.ai",
    "ideogram.ai",
    "runwayml.com",
    "klingai.com",
    "luma.ai",
    "suno.com",
    "udio.com"
};

bool endsWithAsciiNoCase(std::string_view str, std::string_view suffix) {
    if (str.size() < suffix.size()) return false;
    const size_t offset = str.size() - suffix.size();
    for (size_t i = 0; i < suffix.size(); ++i) {
        char a = str[offset + i];
        char b = suffix[i];
        if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

bool isLocalDomain(std::string_view domain) {
    while (!domain.empty() && domain.back() == '.') {
        domain.remove_suffix(1);
    }
    if (domain.empty()) return true;
    // Unqualified single-label hostnames (e.g. "router", "nas")
    if (domain.find('.') == std::string_view::npos) return true;
    static constexpr std::string_view kLocalSuffixes[] = {
        ".local",
        ".lan",
        ".home",
        ".arpa",
        ".internal",
        ".localhost"
    };
    for (const auto suffix : kLocalSuffixes) {
        if (endsWithAsciiNoCase(domain, suffix)) return true;
    }
    return endsWithAsciiNoCase(domain, "localhost") && domain.size() == 9;
}

} // namespace

SplitRouter::SplitRouter(size_t cacheCapacity)
    : cache_(cacheCapacity) {
    loadDefaultAiDomains();
}

const char* const* SplitRouter::defaultAiDomains(size_t& outCount) {
    outCount = sizeof(kDefaultAiDomains) / sizeof(kDefaultAiDomains[0]);
    return kDefaultAiDomains;
}

void SplitRouter::setConfig(const RouterConfig& config) {
    std::lock_guard<std::mutex> lock(mutex_);
    config_ = config;
}

RouterConfig SplitRouter::getConfig() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return config_;
}

void SplitRouter::setLoggingEnabled(bool enabled) {
    std::lock_guard<std::mutex> lock(mutex_);
    config_.loggingEnabled = enabled;
}

void SplitRouter::loadDefaultAiDomains() {
    std::lock_guard<std::mutex> lock(mutex_);
    aiDomains_.clear();
    size_t count = 0;
    const char* const* list = defaultAiDomains(count);
    for (size_t i = 0; i < count; ++i) {
        aiDomains_.addRule(list[i], true);
    }
    aiDomains_.finalize();
}

void SplitRouter::clearAiDomains() {
    std::lock_guard<std::mutex> lock(mutex_);
    aiDomains_.clear();
}

void SplitRouter::setAiDomainsText(std::string_view text) {
    std::lock_guard<std::mutex> lock(mutex_);
    aiDomains_.clear();
    aiDomains_.addRawRulesText(text, true);
    aiDomains_.finalize();
}

void SplitRouter::addAiDomain(std::string_view domain) {
    std::lock_guard<std::mutex> lock(mutex_);
    aiDomains_.addRule(domain, true);
    aiDomains_.finalize();
}

void SplitRouter::clearAdBlockDomains() {
    std::lock_guard<std::mutex> lock(mutex_);
    adblock_.clear();
}

size_t SplitRouter::addAdBlockRulesText(std::string_view text) {
    std::lock_guard<std::mutex> lock(mutex_);
    return adblock_.addRawRulesText(text, true);
}

void SplitRouter::finalizeAdBlock() {
    std::lock_guard<std::mutex> lock(mutex_);
    adblock_.finalize();
}

void SplitRouter::addAdBlockDomain(std::string_view domain) {
    std::lock_guard<std::mutex> lock(mutex_);
    adblock_.addRule(domain, true);
    adblock_.finalize();
}

void SplitRouter::clearWhitelistDomains() {
    std::lock_guard<std::mutex> lock(mutex_);
    whitelist_.clear();
}

void SplitRouter::setWhitelistDomainsText(std::string_view text) {
    std::lock_guard<std::mutex> lock(mutex_);
    whitelist_.clear();
    whitelist_.addRawRulesText(text, true);
    whitelist_.finalize();
}

void SplitRouter::addWhitelistDomain(std::string_view domain) {
    std::lock_guard<std::mutex> lock(mutex_);
    whitelist_.addRule(domain, true);
    whitelist_.finalize();
}

void SplitRouter::pushLogLocked(uint64_t nowSec, const char* domain, uint16_t qtype, RouteAction action) {
    if (!config_.loggingEnabled) {
        return;
    }
    LogEntry& entry = logRing_[logWriteIdx_];
    entry.timestampSec = nowSec;
    entry.qtype = qtype;
    entry.action = action;
    const size_t n = std::strlen(domain);
    const size_t copyLen = n < (kMaxDnsNameLen - 1) ? n : (kMaxDnsNameLen - 1);
    std::memcpy(entry.domain, domain, copyLen);
    entry.domain[copyLen] = '\0';

    logWriteIdx_ = (logWriteIdx_ + 1) % kLogRingCapacity;
    if (logCount_ < kLogRingCapacity) {
        ++logCount_;
    }
}

RouteAction SplitRouter::evaluateLocked(const uint8_t* dnsData,
                                        size_t dnsLen,
                                        const DnsQueryInfo& info,
                                        uint64_t nowSec,
                                        uint8_t* outDns,
                                        size_t outDnsCap,
                                        size_t& outDnsLen) {
    ++totalQueries_;
    const std::string_view domain(info.qname, info.qnameLen);
    outDnsLen = 0;

    // 1. Whitelist (bypass AdBlock & AI Split)
    if (whitelist_.matches(domain)) {
        ++whitelistHits_;
        if (cache_.get(domain, info.qtype, info.qclass, info.txId, nowSec, outDns, outDnsCap, outDnsLen)) {
            ++cacheHits_;
            pushLogLocked(nowSec, info.qname, info.qtype, RouteAction::CacheHit);
            return RouteAction::CacheHit;
        }
        pushLogLocked(nowSec, info.qname, info.qtype, RouteAction::ForwardDefault);
        return RouteAction::ForwardDefault;
    }

    // 2. AdBlock Engine
    if (config_.adBlockEnabled && adblock_.matches(domain)) {
        if (buildSinkholeDnsResponse(dnsData, dnsLen, info, outDns, outDnsCap, outDnsLen)) {
            ++adsBlocked_;
            pushLogLocked(nowSec, info.qname, info.qtype, RouteAction::BlockAd);
            return RouteAction::BlockAd;
        }
        return RouteAction::Drop;
    }

    // 3. AI Split-DNS Router + Anti-Leak (AAAA / SVCB / HTTPS / ANY)
    if (config_.aiSplitEnabled && aiDomains_.matches(domain)) {
        if (config_.antiLeakEnabled &&
            (info.qtype == kDnsTypeAAAA || info.qtype == kDnsTypeSVCB ||
             info.qtype == kDnsTypeHTTPS || info.qtype == kDnsTypeANY)) {
            if (buildNoErrorEmptyDnsResponse(dnsData, dnsLen, info, outDns, outDnsCap, outDnsLen)) {
                ++antiLeakBlocked_;
                pushLogLocked(nowSec, info.qname, info.qtype, RouteAction::BlockAntiLeak);
                return RouteAction::BlockAntiLeak;
            }
            return RouteAction::Drop;
        }

        if (cache_.get(domain, info.qtype, info.qclass, info.txId, nowSec, outDns, outDnsCap, outDnsLen)) {
            ++cacheHits_;
            pushLogLocked(nowSec, info.qname, info.qtype, RouteAction::CacheHit);
            return RouteAction::CacheHit;
        }

        ++aiRouted_;
        pushLogLocked(nowSec, info.qname, info.qtype, RouteAction::ForwardAi);
        return RouteAction::ForwardAi;
    }

    // 4. Default Upstream with LRU cache
    if (cache_.get(domain, info.qtype, info.qclass, info.txId, nowSec, outDns, outDnsCap, outDnsLen)) {
        ++cacheHits_;
        pushLogLocked(nowSec, info.qname, info.qtype, RouteAction::CacheHit);
        return RouteAction::CacheHit;
    }

    pushLogLocked(nowSec, info.qname, info.qtype, RouteAction::ForwardDefault);
    return RouteAction::ForwardDefault;
}

RouteAction SplitRouter::processDnsQuery(const uint8_t* inDns,
                                         size_t inLen,
                                         uint64_t nowSec,
                                         uint8_t* outDns,
                                         size_t outCap,
                                         size_t& outLen,
                                         DnsQueryInfo* outQueryInfo) {
    DnsQueryInfo info;
    if (!parseDnsMessage(inDns, inLen, info)) {
        outLen = 0;
        return RouteAction::Drop;
    }
    if (outQueryInfo) {
        *outQueryInfo = info;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    return evaluateLocked(inDns, inLen, info, nowSec, outDns, outCap, outLen);
}

RouteAction SplitRouter::processIpPacket(const uint8_t* inPacket,
                                         size_t inLen,
                                         uint64_t nowSec,
                                         uint8_t* outPacket,
                                         size_t outCap,
                                         size_t& outLen,
                                         DnsQueryInfo* outQueryInfo) {
    DnsQueryInfo info;
    if (!parseIpUdpDnsQuery(inPacket, inLen, info)) {
        outLen = 0;
        return RouteAction::Drop;
    }
    if (outQueryInfo) {
        *outQueryInfo = info;
    }

    uint8_t dnsResp[kMaxDnsMsgLen];
    size_t dnsRespLen = 0;

    RouteAction action;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        action = evaluateLocked(inPacket + info.dnsOffset, info.dnsLen, info, nowSec, dnsResp, sizeof(dnsResp), dnsRespLen);
    }

    if (action == RouteAction::BlockAd ||
        action == RouteAction::BlockAntiLeak ||
        action == RouteAction::CacheHit) {
        if (!wrapUdpIpResponse(info, dnsResp, dnsRespLen, outPacket, outCap, outLen)) {
            outLen = 0;
            return RouteAction::Drop;
        }
    } else {
        outLen = 0;
    }

    return action;
}

bool SplitRouter::cachePut(std::string_view domain,
                           uint16_t qtype,
                           uint16_t qclass,
                           const uint8_t* dnsResp,
                           size_t dnsRespLen,
                           uint32_t ttlSec,
                           uint64_t nowSec) {
    std::lock_guard<std::mutex> lock(mutex_);
    return cache_.put(domain, qtype, qclass, dnsResp, dnsRespLen, ttlSec, nowSec);
}

void SplitRouter::clearCache() {
    std::lock_guard<std::mutex> lock(mutex_);
    cache_.clear();
}

bool SplitRouter::checkAndBlockRebinding(std::string_view domain,
                                         uint16_t qtype,
                                         const uint8_t* queryDns,
                                         size_t queryDnsLen,
                                         const uint8_t* dnsResp,
                                         size_t dnsRespLen,
                                         uint64_t nowSec,
                                         uint8_t* outDns,
                                         size_t outDnsCap,
                                         size_t& outDnsLen) {
    outDnsLen = 0;
    if (!queryDns || !dnsResp || !outDns || dnsRespLen < 12) {
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!config_.dnsRebindingProtection) {
            return false;
        }
        if (isLocalDomain(domain) || whitelist_.matches(domain)) {
            return false;
        }
    }

    if (!responseContainsPrivateIp(dnsResp, dnsRespLen)) {
        return false;
    }

    DnsQueryInfo info;
    if (!parseDnsMessage(queryDns, queryDnsLen, info)) {
        return false;
    }
    if (!buildRefusedDnsResponse(queryDns, queryDnsLen, info, outDns, outDnsCap, outDnsLen)) {
        return false;
    }

    char logDomain[kMaxDnsNameLen] = {};
    const size_t copyLen = domain.size() < (kMaxDnsNameLen - 1) ? domain.size() : (kMaxDnsNameLen - 1);
    if (copyLen > 0) {
        std::memcpy(logDomain, domain.data(), copyLen);
    }
    logDomain[copyLen] = '\0';

    std::lock_guard<std::mutex> lock(mutex_);
    ++rebindBlocked_;
    pushLogLocked(nowSec, logDomain, qtype != 0 ? qtype : info.qtype, RouteAction::BlockRebind);
    return true;
}

size_t SplitRouter::recordResolvedIps(std::string_view domain,
                                      const uint8_t* dnsResp,
                                      size_t dnsRespLen,
                                      uint64_t nowSec) {
    if (!dnsResp || dnsRespLen < 12) return 0;
    uint32_t ips[16];
    uint32_t minTtl = 300u;
    const size_t n = extractIpv4Answers(dnsResp, dnsRespLen, ips, 16, minTtl);
    if (n == 0) return 0;

    std::lock_guard<std::mutex> lock(mutex_);
    if (IpRouteTable::isExcludedDomesticDomain(domain) || whitelist_.matches(domain)) {
        for (size_t i = 0; i < n; ++i) {
            directExclusions_.insert(ips[i], nowSec, minTtl);
        }
        return n;
    }
    if (aiDomains_.matches(domain)) {
        for (size_t i = 0; i < n; ++i) {
            warpRoutes_.insert(ips[i], nowSec, minTtl);
        }
        return n;
    }
    return 0;
}

bool SplitRouter::shouldRouteIpToWarp(uint32_t ipv4HostOrder, uint64_t nowSec, int32_t warpMode) const {
    if (IpRouteTable::isExcludedLocalIpv4(ipv4HostOrder)) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (directExclusions_.contains(ipv4HostOrder, nowSec)) {
        return false;
    }
    if (warpMode == 1) {
        // Global WARP: everything except local subnets & domestic (.by/.ru) exclusions.
        return true;
    }
    // Split mode (default): only IPs resolved from AI/foreign domain lists.
    return warpRoutes_.contains(ipv4HostOrder, nowSec);
}

void SplitRouter::clearWarpRoutes() {
    std::lock_guard<std::mutex> lock(mutex_);
    warpRoutes_.clear();
    directExclusions_.clear();
}

size_t SplitRouter::searchRules(int32_t listType,
                                std::string_view query,
                                size_t offset,
                                size_t limit,
                                std::string& outLines) const {
    std::lock_guard<std::mutex> lock(mutex_);
    switch (listType) {
        case 0: return whitelist_.searchRules(query, offset, limit, outLines);
        case 1: return aiDomains_.searchRules(query, offset, limit, outLines);
        case 2: return adblock_.searchRules(query, offset, limit, outLines);
        default:
            outLines.clear();
            return 0;
    }
}

RouterStats SplitRouter::getStats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    RouterStats s;
    s.totalQueries = totalQueries_;
    s.adsBlocked = adsBlocked_;
    s.aiRouted = aiRouted_;
    s.antiLeakBlocked = antiLeakBlocked_;
    s.cacheHits = cacheHits_;
    s.whitelistHits = whitelistHits_;
    s.rebindBlocked = rebindBlocked_;
    s.domainCount = adblock_.entryCount();
    s.aiDomainCount = aiDomains_.entryCount();
    s.whitelistCount = whitelist_.entryCount();
    s.memoryBytes = adblock_.memoryUsageBytes() +
                    aiDomains_.memoryUsageBytes() +
                    whitelist_.memoryUsageBytes() +
                    cache_.memoryUsageBytes() +
                    sizeof(warpRoutes_) +
                    sizeof(directExclusions_) +
                    sizeof(logRing_);
    s.cacheEntries = cache_.size();
    return s;
}

size_t SplitRouter::getRecentLogs(LogEntry* outEntries, size_t maxEntries) const {
    if (!outEntries || maxEntries == 0) {
        return 0;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const size_t n = logCount_ < maxEntries ? logCount_ : maxEntries;
    for (size_t i = 0; i < n; ++i) {
        // Newest first
        const size_t idx = (logWriteIdx_ + kLogRingCapacity - 1 - i) % kLogRingCapacity;
        outEntries[i] = logRing_[idx];
    }
    return n;
}

void SplitRouter::clearLogs() {
    std::lock_guard<std::mutex> lock(mutex_);
    logWriteIdx_ = 0;
    logCount_ = 0;
}

} // namespace veildns
