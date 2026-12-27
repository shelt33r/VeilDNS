#pragma once

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface DnsCoreBridge : NSObject

- (instancetype)initWithCacheCapacity:(NSUInteger)capacity;

- (void)setFlagsWithAdBlock:(BOOL)adBlock
                    aiSplit:(BOOL)aiSplit
                   antiLeak:(BOOL)antiLeak
                tlsFragment:(BOOL)tlsFragment
               fragmentSize:(uint16_t)fragmentSize;

- (void)setLoggingEnabled:(BOOL)enabled;

- (void)setAiDomainsText:(NSString *)text;
- (void)setWhitelistText:(NSString *)text;
- (void)clearAdBlock;
- (NSUInteger)addAdBlockRulesText:(NSString *)text;
- (void)finalizeAdBlock;
- (void)addQuickRuleWithListType:(int32_t)listType domain:(NSString *)domain;

/// Processes a raw IPv4/IPv6 + UDP/53 packet.
/// Returns VEILDNS_ACTION_* integer constant.
- (int32_t)processIpPacket:(NSData *)packet
                    nowSec:(uint64_t)nowSec
                 outPacket:(NSData * _Nullable * _Nonnull)outPacket;

- (BOOL)cachePutDomain:(NSString *)domain
                 qtype:(uint16_t)qtype
                qclass:(uint16_t)qclass
              response:(NSData *)response
                ttlSec:(uint32_t)ttlSec
                nowSec:(uint64_t)nowSec;

- (void)clearCache;
- (void)clearLogs;

- (NSDictionary<NSString *, NSNumber *> *)statsDictionary;
- (NSArray<NSDictionary<NSString *, id> *> *)recentLogsWithLimit:(NSUInteger)limit;

+ (NSArray<NSValue *> *)fragmentClientHello:(NSData *)data chunkSize:(NSUInteger)chunkSize;

@end

NS_ASSUME_NONNULL_END
