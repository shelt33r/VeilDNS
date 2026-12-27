#import "DnsCoreBridge.h"
#include "DnsCore/DnsCore_CAPI.h"

#include <vector>

@implementation DnsCoreBridge {
    VeilDnsHandle _handle;
}

- (instancetype)initWithCacheCapacity:(NSUInteger)capacity {
    self = [super init];
    if (self) {
        _handle = veildns_create(capacity > 0 ? static_cast<size_t>(capacity) : 2048);
    }
    return self;
}

- (void)dealloc {
    if (_handle) {
        veildns_destroy(_handle);
        _handle = nullptr;
    }
}

- (void)setFlagsWithAdBlock:(BOOL)adBlock
                    aiSplit:(BOOL)aiSplit
                   antiLeak:(BOOL)antiLeak
                tlsFragment:(BOOL)tlsFragment
               fragmentSize:(uint16_t)fragmentSize {
    veildns_set_flags(_handle, adBlock ? 1 : 0, aiSplit ? 1 : 0, antiLeak ? 1 : 0,
                      tlsFragment ? 1 : 0, fragmentSize > 0 ? fragmentSize : 3);
}

- (void)setLoggingEnabled:(BOOL)enabled {
    veildns_set_logging_enabled(_handle, enabled ? 1 : 0);
}

- (void)setAiDomainsText:(NSString *)text {
    if (!text) return;
    veildns_set_ai_domains_text(_handle, text.UTF8String);
}

- (void)setWhitelistText:(NSString *)text {
    if (!text) return;
    veildns_set_whitelist_text(_handle, text.UTF8String);
}

- (void)clearAdBlock {
    veildns_clear_adblock_domains(_handle);
}

- (NSUInteger)addAdBlockRulesText:(NSString *)text {
    if (!text) return 0;
    return static_cast<NSUInteger>(veildns_add_adblock_rules_text(_handle, text.UTF8String));
}

- (void)finalizeAdBlock {
    veildns_finalize_adblock(_handle);
}

- (void)addQuickRuleWithListType:(int32_t)listType domain:(NSString *)domain {
    if (!domain) return;
    veildns_add_quick_rule(_handle, listType, domain.UTF8String);
}

- (int32_t)processIpPacket:(NSData *)packet
                    nowSec:(uint64_t)nowSec
                 outPacket:(NSData * _Nullable * _Nonnull)outPacket {
    if (!packet || packet.length == 0) {
        *outPacket = nil;
        return VEILDNS_ACTION_DROP;
    }
    uint8_t outBuf[2048];
    size_t outLen = 0;
    char domain[256] = {};
    uint16_t qtype = 0;

    int32_t action = veildns_process_ip_packet(
        _handle,
        static_cast<const uint8_t *>(packet.bytes),
        static_cast<size_t>(packet.length),
        nowSec,
        outBuf,
        sizeof(outBuf),
        &outLen,
        domain,
        sizeof(domain),
        &qtype);

    if (outLen > 0) {
        *outPacket = [NSData dataWithBytes:outBuf length:outLen];
    } else {
        *outPacket = nil;
    }
    return action;
}

- (BOOL)cachePutDomain:(NSString *)domain
                 qtype:(uint16_t)qtype
                qclass:(uint16_t)qclass
              response:(NSData *)response
                ttlSec:(uint32_t)ttlSec
                nowSec:(uint64_t)nowSec {
    if (!domain || !response || response.length == 0) return NO;
    return veildns_cache_put(_handle,
                             domain.UTF8String,
                             qtype,
                             qclass,
                             static_cast<const uint8_t *>(response.bytes),
                             static_cast<size_t>(response.length),
                             ttlSec,
                             nowSec) != 0;
}

- (void)clearCache {
    veildns_cache_clear(_handle);
}

- (void)clearLogs {
    veildns_clear_logs(_handle);
}

- (NSDictionary<NSString *, NSNumber *> *)statsDictionary {
    VeilDnsStatsC s{};
    veildns_get_stats(_handle, &s);
    return @{
        @"totalQueries": @(s.total_queries),
        @"adsBlocked": @(s.ads_blocked),
        @"aiRouted": @(s.ai_routed),
        @"antiLeakBlocked": @(s.antileak_blocked),
        @"cacheHits": @(s.cache_hits),
        @"whitelistHits": @(s.whitelist_hits),
        @"domainCount": @(s.domain_count),
        @"aiDomainCount": @(s.ai_domain_count),
        @"whitelistCount": @(s.whitelist_count),
        @"memoryBytes": @(s.memory_bytes),
        @"cacheEntries": @(s.cache_entries)
    };
}

- (NSArray<NSDictionary<NSString *, id> *> *)recentLogsWithLimit:(NSUInteger)limit {
    constexpr size_t kMax = 200;
    VeilDnsLogEntryC entries[kMax]{};
    const size_t cap = limit < kMax ? limit : kMax;
    const size_t n = veildns_get_recent_logs(_handle, entries, cap);

    NSMutableArray *result = [NSMutableArray arrayWithCapacity:n];
    for (size_t i = 0; i < n; ++i) {
        NSString *dom = [NSString stringWithUTF8String:entries[i].domain] ?: @"";
        [result addObject:@{
            @"timestampSec": @(entries[i].timestamp_sec),
            @"qtype": @(entries[i].qtype),
            @"action": @(entries[i].action),
            @"domain": dom
        }];
    }
    return result;
}

+ (NSArray<NSValue *> *)fragmentClientHello:(NSData *)data chunkSize:(NSUInteger)chunkSize {
    if (!data || data.length == 0) return @[];
    const size_t maxChunks = 512;
    std::vector<VeilDnsChunkC> chunks(maxChunks);
    const size_t total = veildns_fragment_client_hello(
        static_cast<const uint8_t *>(data.bytes),
        static_cast<size_t>(data.length),
        static_cast<size_t>(chunkSize),
        chunks.data(),
        maxChunks);
    const size_t n = total < maxChunks ? total : maxChunks;
    NSMutableArray<NSValue *> *out = [NSMutableArray arrayWithCapacity:n];
    for (size_t i = 0; i < n; ++i) {
        NSRange range = NSMakeRange(chunks[i].offset, chunks[i].length);
        [out addObject:[NSValue valueWithRange:range]];
    }
    return out;
}

@end
