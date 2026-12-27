#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct VeilDnsContext* VeilDnsHandle;

// Route action constants matching veildns::RouteAction
enum VeilDnsAction {
    VEILDNS_ACTION_DROP            = 0,
    VEILDNS_ACTION_FORWARD_DEFAULT = 1,
    VEILDNS_ACTION_FORWARD_AI      = 2,
    VEILDNS_ACTION_BLOCK_AD        = 3,
    VEILDNS_ACTION_BLOCK_ANTILEAK  = 4,
    VEILDNS_ACTION_CACHE_HIT       = 5
};

enum VeilDnsRuleList {
    VEILDNS_LIST_WHITELIST = 0,
    VEILDNS_LIST_AI        = 1,
    VEILDNS_LIST_ADBLOCK   = 2
};

typedef struct VeilDnsStatsC {
    uint64_t total_queries;
    uint64_t ads_blocked;
    uint64_t ai_routed;
    uint64_t antileak_blocked;
    uint64_t cache_hits;
    uint64_t whitelist_hits;
    uint64_t domain_count;
    uint64_t ai_domain_count;
    uint64_t whitelist_count;
    uint64_t memory_bytes;
    uint64_t cache_entries;
} VeilDnsStatsC;

typedef struct VeilDnsLogEntryC {
    uint64_t timestamp_sec;
    uint16_t qtype;
    int32_t  action;
    char     domain[256];
} VeilDnsLogEntryC;

typedef struct VeilDnsChunkC {
    size_t offset;
    size_t length;
} VeilDnsChunkC;

// Lifecycle
VeilDnsHandle veildns_create(size_t cache_capacity);
void veildns_destroy(VeilDnsHandle handle);

// Configuration
void veildns_set_flags(VeilDnsHandle handle,
                       int32_t adblock_enabled,
                       int32_t ai_split_enabled,
                       int32_t antileak_enabled,
                       int32_t tls_fragment_enabled,
                       uint16_t tls_fragment_size);

void veildns_set_logging_enabled(VeilDnsHandle handle, int32_t enabled);

// Domain rules
void veildns_load_default_ai_domains(VeilDnsHandle handle);
void veildns_set_ai_domains_text(VeilDnsHandle handle, const char* utf8_text);
void veildns_set_whitelist_text(VeilDnsHandle handle, const char* utf8_text);
void veildns_clear_adblock_domains(VeilDnsHandle handle);
size_t veildns_add_adblock_rules_text(VeilDnsHandle handle, const char* utf8_text);
void veildns_finalize_adblock(VeilDnsHandle handle);
void veildns_add_quick_rule(VeilDnsHandle handle, int32_t list_type, const char* domain);

// Packet / DNS query routing (zero heap allocations inside hot path)
int32_t veildns_process_ip_packet(VeilDnsHandle handle,
                                  const uint8_t* in_packet,
                                  size_t in_len,
                                  uint64_t now_sec,
                                  uint8_t* out_packet,
                                  size_t out_cap,
                                  size_t* out_len,
                                  char* out_domain,
                                  size_t out_domain_cap,
                                  uint16_t* out_qtype);

int32_t veildns_process_dns_query(VeilDnsHandle handle,
                                  const uint8_t* in_dns,
                                  size_t in_len,
                                  uint64_t now_sec,
                                  uint8_t* out_dns,
                                  size_t out_cap,
                                  size_t* out_len,
                                  char* out_domain,
                                  size_t out_domain_cap,
                                  uint16_t* out_qtype);

// Cache
int32_t veildns_cache_put(VeilDnsHandle handle,
                          const char* domain,
                          uint16_t qtype,
                          uint16_t qclass,
                          const uint8_t* dns_resp,
                          size_t dns_resp_len,
                          uint32_t ttl_sec,
                          uint64_t now_sec);
void veildns_cache_clear(VeilDnsHandle handle);

// TLS ClientHello Anti-DPI fragmentation
int32_t veildns_is_tls_client_hello(const uint8_t* data, size_t len);
size_t veildns_fragment_client_hello(const uint8_t* data,
                                     size_t len,
                                     size_t chunk_size,
                                     VeilDnsChunkC* out_chunks,
                                     size_t max_chunks);

// Telemetry & Logs
void veildns_get_stats(VeilDnsHandle handle, VeilDnsStatsC* out_stats);
size_t veildns_get_recent_logs(VeilDnsHandle handle,
                               VeilDnsLogEntryC* out_entries,
                               size_t max_entries);
void veildns_clear_logs(VeilDnsHandle handle);

// Built-in AI domain list count/item
size_t veildns_default_ai_domain_count(void);
const char* veildns_default_ai_domain_at(size_t index);

#ifdef __cplusplus
}
#endif
