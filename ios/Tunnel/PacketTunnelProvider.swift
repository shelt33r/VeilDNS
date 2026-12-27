import Foundation
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let bridge = DnsCoreBridge(cacheCapacity: 2048)
    private let store = AppGroupStore.shared
    private var config = VeilConfig()
    private var lastFlush: TimeInterval = 0
    private var lastPersist: TimeInterval = 0
    private var running = false

    override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        config = store.loadConfig()
        applyConfig()

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: VeilDefaults.tunnelDnsIp)
        let ipv4 = NEIPv4Settings(addresses: [VeilDefaults.tunnelLocalIp], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route(destinationAddress: VeilDefaults.tunnelDnsIp, subnetMask: "255.255.255.255")]
        settings.ipv4Settings = ipv4

        let dns = NEDNSSettings(servers: [VeilDefaults.tunnelDnsIp])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.mtu = 1500

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard error == nil else {
                completionHandler(error)
                return
            }
            self?.running = true
            self?.readPacketsLoop()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        running = false
        persistTelemetry(force: true)
        completionHandler()
    }

    private func applyConfig() {
        bridge.setFlagsWithAdBlock(
            config.adBlockEnabled,
            aiSplit: config.aiSplitEnabled,
            antiLeak: config.antiLeakEnabled,
            tlsFragment: config.tlsFragmentEnabled,
            fragmentSize: UInt16(max(1, config.tlsFragmentSize))
        )
        bridge.setLoggingEnabled(config.loggingEnabled)
        let extraAi = store.loadAiCategoryRules()
        let combinedAi = extraAi.isEmpty
            ? config.aiDomains.joined(separator: "\n")
            : config.aiDomains.joined(separator: "\n") + "\n" + extraAi
        bridge.setAiDomainsText(combinedAi)
        bridge.setWhitelistText(config.whitelistDomains.joined(separator: "\n"))
        bridge.clearAdBlock()
        bridge.addAdBlockRulesText(VeilDefaults.baselineAdBlockRules)
        if !config.customAdBlockRules.isEmpty {
            bridge.addAdBlockRulesText(config.customAdBlockRules.joined(separator: "\n"))
        }
        bridge.finalizeAdBlock()
    }

    private func readPacketsLoop() {
        guard running else { return }
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self = self, self.running else { return }
            let flushTs = self.store.lastCacheFlushTimestamp()
            if flushTs > self.lastFlush {
                self.lastFlush = flushTs
                self.bridge.clearCache()
            }

            let nowSec = UInt64(Date().timeIntervalSince1970)
            var outPackets: [Data] = []
            var outProtocols: [NSNumber] = []

            for (index, packet) in packets.enumerated() {
                var reply: NSData?
                let action = self.bridge.processIpPacket(packet, nowSec: nowSec, outPacket: &reply)
                if (action == Int32(VEILDNS_ACTION_BLOCK_AD.rawValue) ||
                    action == Int32(VEILDNS_ACTION_BLOCK_ANTILEAK.rawValue) ||
                    action == Int32(VEILDNS_ACTION_CACHE_HIT.rawValue)),
                   let outData = reply as Data? {
                    outPackets.append(outData)
                    outProtocols.append(protocols[index])
                } else if action == Int32(VEILDNS_ACTION_FORWARD_AI.rawValue) ||
                          action == Int32(VEILDNS_ACTION_FORWARD_DEFAULT.rawValue) {
                    let useAi = (action == Int32(VEILDNS_ACTION_FORWARD_AI.rawValue))
                    let proto = protocols[index]
                    Task {
                        await self.forwardAndWrite(packet: packet, protocolNumber: proto, useAi: useAi)
                    }
                }
            }

            if !outPackets.isEmpty {
                self.packetFlow.writePackets(outPackets, withProtocols: outProtocols)
            }
            self.persistTelemetry()
            self.readPacketsLoop()
        }
    }

    private func forwardAndWrite(packet: Data, protocolNumber: NSNumber, useAi: Bool) async {
        guard packet.count >= 28 else { return }
        let ipVersion = (packet[0] >> 4) & 0x0F
        let ipHeaderLen = ipVersion == 4 ? Int(packet[0] & 0x0F) * 4 : 40
        let dnsOffset = ipHeaderLen + 8
        guard packet.count > dnsOffset else { return }

        let dnsQuery = packet.subdata(in: dnsOffset..<packet.count)
        let upstream = useAi ? config.activeAiUpstream() : config.activeDefaultUpstream()
        guard let dnsResp = await DohDotTransport.shared.forward(
            dnsQuery: dnsQuery,
            upstream: upstream,
            tlsFragmentEnabled: config.tlsFragmentEnabled,
            tlsFragmentSize: config.tlsFragmentSize
        ) else { return }

        if ipVersion == 4, let replyPacket = Self.wrapIpv4UdpReply(req: packet, ipHeaderLen: ipHeaderLen, dnsResp: dnsResp) {
            packetFlow.writePackets([replyPacket], withProtocols: [protocolNumber])
        }
    }

    private static func wrapIpv4UdpReply(req: Data, ipHeaderLen: Int, dnsResp: Data) -> Data? {
        guard req.count >= ipHeaderLen + 8, ipHeaderLen >= 20 else { return nil }
        let udpLen = 8 + dnsResp.count
        let totalLen = 20 + udpLen
        var out = Data(count: totalLen)
        out[0] = 0x45
        out[2] = UInt8((totalLen >> 8) & 0xFF)
        out[3] = UInt8(totalLen & 0xFF)
        out[8] = 64
        out[9] = 17
        out.replaceSubrange(12..<16, with: req.subdata(in: 16..<20))
        out.replaceSubrange(16..<20, with: req.subdata(in: 12..<16))
        // IPv4 header checksum
        var sum: UInt32 = 0
        for i in stride(from: 0, to: 20, by: 2) {
            sum += (UInt32(out[i]) << 8) | UInt32(out[i + 1])
        }
        while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let cs = ~UInt16(sum & 0xFFFF)
        out[10] = UInt8((cs >> 8) & 0xFF)
        out[11] = UInt8(cs & 0xFF)
        out[20] = req[ipHeaderLen + 2]
        out[21] = req[ipHeaderLen + 3]
        out[22] = req[ipHeaderLen]
        out[23] = req[ipHeaderLen + 1]
        out[24] = UInt8((udpLen >> 8) & 0xFF)
        out[25] = UInt8(udpLen & 0xFF)
        out.replaceSubrange(28..<totalLen, with: dnsResp)
        return out
    }

    private func persistTelemetry(force: Bool = false) {
        let now = Date().timeIntervalSince1970
        if !force && (now - lastPersist) < 2.5 {
            return
        }
        lastPersist = now

        let dict = bridge.statsDictionary()
        var stats = VeilStats()
        stats.totalQueries = dict["totalQueries"]?.uint64Value ?? 0
        stats.adsBlocked = dict["adsBlocked"]?.uint64Value ?? 0
        stats.aiRouted = dict["aiRouted"]?.uint64Value ?? 0
        stats.antiLeakBlocked = dict["antiLeakBlocked"]?.uint64Value ?? 0
        stats.cacheHits = dict["cacheHits"]?.uint64Value ?? 0
        stats.whitelistHits = dict["whitelistHits"]?.uint64Value ?? 0
        stats.domainCount = dict["domainCount"]?.uint64Value ?? 0
        stats.memoryBytes = dict["memoryBytes"]?.uint64Value ?? 0
        stats.cacheEntries = dict["cacheEntries"]?.uint64Value ?? 0
        store.saveStats(stats)

        guard config.loggingEnabled else {
            return
        }

        let rawLogs = bridge.recentLogs(withLimit: 100)
        let mapped = rawLogs.map { item in
            VeilLogEntry(
                timestampSec: (item["timestampSec"] as? NSNumber)?.uint64Value ?? 0,
                qtype: (item["qtype"] as? NSNumber)?.intValue ?? 0,
                action: (item["action"] as? NSNumber)?.intValue ?? 0,
                domain: (item["domain"] as? String) ?? ""
            )
        }
        store.saveLogs(mapped)
    }
}
