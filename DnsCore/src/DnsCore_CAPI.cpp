#include "DnsCore/DnsCore_CAPI.h"
#include "DnsCore/SplitRouter.hpp"
#include "DnsCore/TlsFragmenter.hpp"
#include "DnsCore/WarpCrypto.hpp"
#include "DnsCore/WarpSession.hpp"

#include <cstring>
#include <new>

struct VeilDnsContext {
    veildns::SplitRouter router;
    explicit VeilDnsContext(size_t cacheCapacity) : router(cacheCapacity) {}
};

extern "C" {

VeilDnsHandle veildns_create(size_t cache_capacity) {
    try {
        return new (std::nothrow) VeilDnsContext(cache_capacity > 0 ? cache_capacity : 2048);
    } catch (...) {
        return nullptr;
    }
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

void veildns_set_rebind_protection(VeilDnsHandle handle, int32_t enabled) {
    if (!handle) return;
    auto cfg = handle->router.getConfig();
    cfg.dnsRebindingProtection = (enabled != 0);
    handle->router.setConfig(cfg);
}

int32_t veildns_strip_ecs(const uint8_t* in_dns,
                          size_t in_len,
                          uint8_t* out_dns,
                          size_t out_cap,
                          size_t* out_len,
                          int32_t* out_modified) {
    if (out_len) *out_len = 0;
    if (out_modified) *out_modified = 0;
    if (!in_dns || !out_dns) return 0;
    size_t produced = 0;
    bool modified = false;
    const bool ok = veildns::stripEdnsClientSubnet(in_dns, in_len, out_dns, out_cap, produced, &modified);
    if (out_len) *out_len = produced;
    if (out_modified) *out_modified = modified ? 1 : 0;
    return ok ? 1 : 0;
}

int32_t veildns_check_rebinding(VeilDnsHandle handle,
                                const char* domain,
                                uint16_t qtype,
                                const uint8_t* query_dns,
                                size_t query_dns_len,
                                const uint8_t* dns_resp,
                                size_t dns_resp_len,
                                uint64_t now_sec,
                                uint8_t* out_dns,
                                size_t out_cap,
                                size_t* out_len) {
    if (out_len) *out_len = 0;
    if (!handle || !domain || !query_dns || !dns_resp || !out_dns) return 0;
    size_t produced = 0;
    const bool blocked = handle->router.checkAndBlockRebinding(
        domain, qtype, query_dns, query_dns_len, dns_resp, dns_resp_len,
        now_sec, out_dns, out_cap, produced);
    if (out_len) *out_len = produced;
    return blocked ? 1 : 0;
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
    if (!handle || !in_packet) {
        if (out_len) *out_len = 0;
        if (out_domain && out_domain_cap > 0) out_domain[0] = '\0';
        if (out_qtype) *out_qtype = 0;
        return VEILDNS_ACTION_DROP;
    }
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
    if (!handle || !in_dns) {
        if (out_len) *out_len = 0;
        if (out_domain && out_domain_cap > 0) out_domain[0] = '\0';
        if (out_qtype) *out_qtype = 0;
        return VEILDNS_ACTION_DROP;
    }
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
    constexpr size_t kStackMax = 128;
    veildns::FragmentChunk tmp[kStackMax];
    const size_t limit = max_chunks < kStackMax ? max_chunks : kStackMax;
    const size_t total = veildns::computeClientHelloChunks(data, len, chunk_size, tmp, limit);
    const size_t toCopy = total < limit ? total : limit;
    for (size_t i = 0; i < toCopy; ++i) {
        out_chunks[i].offset = tmp[i].offset;
        out_chunks[i].length = tmp[i].length;
        out_chunks[i].delay_ms = tmp[i].delayMs;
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
    out_stats->rebind_blocked = s.rebindBlocked;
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

size_t veildns_record_resolved_ips(VeilDnsHandle handle,
                                   const char* domain,
                                   const uint8_t* dns_resp,
                                   size_t dns_resp_len,
                                   uint64_t now_sec) {
    if (!handle || !domain || !dns_resp) return 0;
    return handle->router.recordResolvedIps(domain, dns_resp, dns_resp_len, now_sec);
}

int32_t veildns_should_route_ip_to_warp(VeilDnsHandle handle,
                                        uint32_t ipv4_host_order,
                                        uint64_t now_sec,
                                        int32_t warp_mode) {
    if (!handle) return 0;
    return handle->router.shouldRouteIpToWarp(ipv4_host_order, now_sec, warp_mode) ? 1 : 0;
}

void veildns_clear_warp_routes(VeilDnsHandle handle) {
    if (!handle) return;
    handle->router.clearWarpRoutes();
}

int32_t veildns_is_excluded_local_ipv4(uint32_t ipv4_host_order) {
    return veildns::IpRouteTable::isExcludedLocalIpv4(ipv4_host_order) ? 1 : 0;
}

size_t veildns_search_rules(VeilDnsHandle handle,
                            int32_t list_type,
                            const char* query,
                            size_t offset,
                            size_t limit,
                            char* out_buf,
                            size_t out_cap) {
    if (!handle) {
        if (out_buf && out_cap > 0) out_buf[0] = '\0';
        return 0;
    }
    try {
        std::string lines;
        const size_t total = handle->router.searchRules(
            list_type,
            query ? std::string_view(query) : std::string_view{},
            offset,
            limit,
            lines);
        if (out_buf && out_cap > 0) {
            const size_t n = lines.size() < (out_cap - 1) ? lines.size() : (out_cap - 1);
            if (n > 0) std::memcpy(out_buf, lines.data(), n);
            out_buf[n] = '\0';
        }
        return total;
    } catch (...) {
        if (out_buf && out_cap > 0) out_buf[0] = '\0';
        return 0;
    }
}

struct VeilWarpSession {
    veildns::warp::WarpSession session;
    VeilWarpSession(const uint8_t priv[32], const uint8_t peer[32], const uint8_t res[3])
        : session(priv, peer, res) {}
};

void veildns_warp_generate_keypair(const uint8_t random_seed32[32],
                                   uint8_t out_priv32[32],
                                   uint8_t out_pub32[32]) {
    if (!random_seed32 || !out_priv32 || !out_pub32) return;
    std::memcpy(out_priv32, random_seed32, 32);
    veildns::warp::x25519Clamp(out_priv32);
    veildns::warp::x25519Base(out_pub32, out_priv32);
}

VeilWarpHandle veildns_warp_create(const uint8_t static_priv32[32],
                                   const uint8_t peer_pub32[32],
                                   const uint8_t reserved3[3]) {
    if (!static_priv32 || !peer_pub32) return nullptr;
    static const uint8_t kZero[3] = {0, 0, 0};
    return new (std::nothrow) VeilWarpSession(static_priv32, peer_pub32, reserved3 ? reserved3 : kZero);
}

void veildns_warp_set_psk(VeilWarpHandle handle, const uint8_t psk32[32]) {
    if (!handle) return;
    handle->session.setPresharedKey(psk32);
}

void veildns_warp_destroy(VeilWarpHandle handle) {
    delete handle;
}

int32_t veildns_warp_build_handshake_init(VeilWarpHandle handle,
                                          const uint8_t eph_priv32[32],
                                          uint32_t sender_index,
                                          uint64_t unix_sec,
                                          uint32_t unix_nsec,
                                          uint8_t out_packet148[148]) {
    if (!handle || !eph_priv32 || !out_packet148) return 0;
    return handle->session.buildHandshakeInit(out_packet148, eph_priv32, sender_index, unix_sec, unix_nsec) ? 1 : 0;
}

int32_t veildns_warp_process_handshake_resp(VeilWarpHandle handle,
                                            const uint8_t* in_packet,
                                            size_t in_len) {
    if (!handle || !in_packet || in_len < veildns::warp::WarpSession::kHandshakeRespSize) return 0;
    return handle->session.processHandshakeResponse(in_packet, in_len) ? 1 : 0;
}

size_t veildns_warp_encrypt_transport(VeilWarpHandle handle,
                                      const uint8_t* in_ip,
                                      size_t in_len,
                                      uint8_t* out_packet,
                                      size_t out_cap) {
    if (!handle || !out_packet) return 0;
    return handle->session.encryptTransport(in_ip, in_len, out_packet, out_cap);
}

int32_t veildns_warp_decrypt_transport(VeilWarpHandle handle,
                                       const uint8_t* in_packet,
                                       size_t in_len,
                                       uint8_t* out_ip,
                                       size_t out_cap) {
    if (!handle || !in_packet || !out_ip) return -1;
    return handle->session.decryptTransport(in_packet, in_len, out_ip, out_cap);
}

size_t veildns_warp_build_keepalive(VeilWarpHandle handle,
                                    uint8_t* out_packet,
                                    size_t out_cap) {
    if (!handle || !out_packet) return 0;
    return handle->session.buildKeepalive(out_packet, out_cap);
}

int32_t veildns_warp_is_established(VeilWarpHandle handle) {
    return (handle && handle->session.isEstablished()) ? 1 : 0;
}

} // extern "C"
