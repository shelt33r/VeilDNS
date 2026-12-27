#include "DnsCore/DnsCore_CAPI.h"
#include "DnsCore/SplitRouter.hpp"
#include "DnsCore/TlsFragmenter.hpp"

#include <cstring>

struct VeilDnsContext {
    veildns::SplitRouter router;
    explicit VeilDnsContext(size_t cacheCapacity) : router(cacheCapacity) {}
};

extern "C" {

VeilDnsHandle veildns_create(size_t cache_capacity) {
    return new VeilDnsContext(cache_capacity > 0 ? cache_capacity : 2048);
}

void veildns_destroy(VeilDnsHandle handle) {
    delete handle;
}

void veildns_set_flags(VeilDnsHandle handle,
                       int32_t adblock_enabled,
                       int32_t ai_split_enabled,
                       int32_t antileak_enabled,
                       int32_t tls_fragment_enabled,
                       uint16_t tls_fragment_size) {
    if (!handle) return;
    auto cfg = handle->router.getConfig();
    cfg.adBlockEnabled = (adblock_enabled != 0);
    cfg.aiSplitEnabled = (ai_split_enabled != 0);
    cfg.antiLeakEnabled = (antileak_enabled != 0);
    cfg.tlsFragmentEnabled = (tls_fragment_enabled != 0);
    cfg.tlsFragmentSize = tls_fragment_size > 0 ? tls_fragment_size : 3;
    handle->router.setConfig(cfg);
}

void veildns_set_logging_enabled(VeilDnsHandle handle, int32_t enabled) {
    if (!handle) return;
    handle->router.setLoggingEnabled(enabled != 0);
}

void veildns_load_default_ai_domains(VeilDnsHandle handle) {
    if (!handle) return;
    handle->router.loadDefaultAiDomains();
}

void veildns_set_ai_domains_text(VeilDnsHandle handle, const char* utf8_text) {
    if (!handle || !utf8_text) return;
    handle->router.setAiDomainsText(utf8_text);
}

void veildns_set_whitelist_text(VeilDnsHandle handle, const char* utf8_text) {
    if (!handle || !utf8_text) return;
    handle->router.setWhitelistDomainsText(utf8_text);
}

void veildns_clear_adblock_domains(VeilDnsHandle handle) {
    if (!handle) return;
    handle->router.clearAdBlockDomains();
}

size_t veildns_add_adblock_rules_text(VeilDnsHandle handle, const char* utf8_text) {
    if (!handle || !utf8_text) return 0;
    return handle->router.addAdBlockRulesText(utf8_text);
}

void veildns_finalize_adblock(VeilDnsHandle handle) {
    if (!handle) return;
    handle->router.finalizeAdBlock();
}

void veildns_add_quick_rule(VeilDnsHandle handle, int32_t list_type, const char* domain) {
    if (!handle || !domain) return;
    switch (list_type) {
        case VEILDNS_LIST_WHITELIST:
            handle->router.addWhitelistDomain(domain);
            break;
        case VEILDNS_LIST_AI:
            handle->router.addAiDomain(domain);
            break;
        case VEILDNS_LIST_ADBLOCK:
            handle->router.addAdBlockDomain(domain);
            break;
        default:
            break;
    }
}

int32_t veildns_process_ip_packet(VeilDnsHandle handle,
                                  const uint8_t* in_packet,
                                  size_t in_len,
                                  uint64_t now_sec,
                                  uint8_t* out_packet,
                                  size_t out_cap,
                                  size_t* out_len,
                                  char* out_domain,
                                  size_t out_domain_cap,
                                  uint16_t* out_qtype) {
    if (!handle || !in_packet) return VEILDNS_ACTION_DROP;
    size_t produced = 0;
    veildns::DnsQueryInfo info;
    const auto action = handle->router.processIpPacket(in_packet, in_len, now_sec, out_packet, out_cap, produced, &info);
    if (out_len) *out_len = produced;
    if (out_domain && out_domain_cap > 0) {
        const size_t copyLen = info.qnameLen < (out_domain_cap - 1) ? info.qnameLen : (out_domain_cap - 1);
        std::memcpy(out_domain, info.qname, copyLen);
        out_domain[copyLen] = '\0';
    }
    if (out_qtype) *out_qtype = info.qtype;
    return static_cast<int32_t>(action);
}

int32_t veildns_process_dns_query(VeilDnsHandle handle,
                                  const uint8_t* in_dns,
                                  size_t in_len,
                                  uint64_t now_sec,
                                  uint8_t* out_dns,
                                  size_t out_cap,
                                  size_t* out_len,
                                  char* out_domain,
                                  size_t out_domain_cap,
                                  uint16_t* out_qtype) {
    if (!handle || !in_dns) return VEILDNS_ACTION_DROP;
    size_t produced = 0;
    veildns::DnsQueryInfo info;
    const auto action = handle->router.processDnsQuery(in_dns, in_len, now_sec, out_dns, out_cap, produced, &info);
    if (out_len) *out_len = produced;
    if (out_domain && out_domain_cap > 0) {
        const size_t copyLen = info.qnameLen < (out_domain_cap - 1) ? info.qnameLen : (out_domain_cap - 1);
        std::memcpy(out_domain, info.qname, copyLen);
        out_domain[copyLen] = '\0';
    }
    if (out_qtype) *out_qtype = info.qtype;
    return static_cast<int32_t>(action);
}

int32_t veildns_cache_put(VeilDnsHandle handle,
                          const char* domain,
                          uint16_t qtype,
                          uint16_t qclass,
                          const uint8_t* dns_resp,
                          size_t dns_resp_len,
                          uint32_t ttl_sec,
                          uint64_t now_sec) {
    if (!handle || !domain || !dns_resp) return 0;
    return handle->router.cachePut(domain, qtype, qclass, dns_resp, dns_resp_len, ttl_sec, now_sec) ? 1 : 0;
}

void veildns_cache_clear(VeilDnsHandle handle) {
    if (!handle) return;
    handle->router.clearCache();
}

int32_t veildns_is_tls_client_hello(const uint8_t* data, size_t len) {
    return veildns::isTlsClientHello(data, len) ? 1 : 0;
}

size_t veildns_fragment_client_hello(const uint8_t* data,
                                     size_t len,
                                     size_t chunk_size,
                                     VeilDnsChunkC* out_chunks,
                                     size_t max_chunks) {
    if (!out_chunks || max_chunks == 0) {
        return veildns::computeClientHelloChunks(data, len, chunk_size, nullptr, 0);
    }
    constexpr size_t kStackMax = 512;
    veildns::FragmentChunk tmp[kStackMax];
    const size_t limit = max_chunks < kStackMax ? max_chunks : kStackMax;
    const size_t total = veildns::computeClientHelloChunks(data, len, chunk_size, tmp, limit);
    const size_t toCopy = total < limit ? total : limit;
    for (size_t i = 0; i < toCopy; ++i) {
        out_chunks[i].offset = tmp[i].offset;
        out_chunks[i].length = tmp[i].length;
    }
    return total;
}

void veildns_get_stats(VeilDnsHandle handle, VeilDnsStatsC* out_stats) {
    if (!handle || !out_stats) return;
    const auto s = handle->router.getStats();
    out_stats->total_queries = s.totalQueries;
    out_stats->ads_blocked = s.adsBlocked;
    out_stats->ai_routed = s.aiRouted;
    out_stats->antileak_blocked = s.antiLeakBlocked;
    out_stats->cache_hits = s.cacheHits;
    out_stats->whitelist_hits = s.whitelistHits;
    out_stats->domain_count = s.domainCount;
    out_stats->ai_domain_count = s.aiDomainCount;
    out_stats->whitelist_count = s.whitelistCount;
    out_stats->memory_bytes = s.memoryBytes;
    out_stats->cache_entries = s.cacheEntries;
}

size_t veildns_get_recent_logs(VeilDnsHandle handle,
                               VeilDnsLogEntryC* out_entries,
                               size_t max_entries) {
    if (!handle || !out_entries || max_entries == 0) return 0;
    constexpr size_t kBufCap = veildns::SplitRouter::kLogRingCapacity;
    veildns::LogEntry tmp[kBufCap];
    const size_t limit = max_entries < kBufCap ? max_entries : kBufCap;
    const size_t n = handle->router.getRecentLogs(tmp, limit);
    for (size_t i = 0; i < n; ++i) {
        out_entries[i].timestamp_sec = tmp[i].timestampSec;
        out_entries[i].qtype = tmp[i].qtype;
        out_entries[i].action = static_cast<int32_t>(tmp[i].action);
        std::memcpy(out_entries[i].domain, tmp[i].domain, sizeof(out_entries[i].domain));
    }
    return n;
}

void veildns_clear_logs(VeilDnsHandle handle) {
    if (!handle) return;
    handle->router.clearLogs();
}

size_t veildns_default_ai_domain_count(void) {
    size_t count = 0;
    veildns::SplitRouter::defaultAiDomains(count);
    return count;
}

const char* veildns_default_ai_domain_at(size_t index) {
    size_t count = 0;
    const char* const* list = veildns::SplitRouter::defaultAiDomains(count);
    if (index >= count) return nullptr;
    return list[index];
}

} // extern "C"
