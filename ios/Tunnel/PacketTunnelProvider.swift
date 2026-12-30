import Foundation
import Network
import NetworkExtension
import Security

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let bridge = DnsCoreBridge(cacheCapacity: 2048)
    private let store = AppGroupStore.shared
    private var config = VeilConfig()
    private var lastFlush: TimeInterval = 0
    private var lastPersist: TimeInterval = 0
    private let stateLock = NSLock()
    private let warpLock = NSLock()
    private var _running = false
    private var warpHandle: VeilWarpHandle?
    private var warpConnection: NWConnection?
    private var warpKeepaliveTimer: DispatchSourceTimer?
    private var pathMonitor: NWPathMonitor?
    private var lastPathInterfaceType: NWInterface.InterfaceType?
    private let warpQueue = DispatchQueue(label: "dev.shelt33r.veildns.warp")
    private var rxPacketCount: UInt64 = 0
    private var fwdOkCount: UInt64 = 0
    private var fwdFailCount: UInt64 = 0
    private var lastForwardError: String = ""

    private var isRunning: Bool {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _running
        }
        set {
            stateLock.lock()
            _running = newValue
            stateLock.unlock()
        }
    }

    override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        if let proto = protocolConfiguration as? NETunnelProviderProtocol,
           let cfgJson = proto.providerConfiguration?["config_json"] as? String,
           let data = cfgJson.data(using: .utf8),
           let decoded = try? JSONDecoder().decode(VeilConfig.self, from: data) {
            config = decoded.migrated()
        } else {
            config = store.loadConfig()
        }
        applyConfig()

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: VeilDefaults.tunnelDnsIp)
        let ipv4 = NEIPv4Settings(addresses: [VeilDefaults.tunnelLocalIp], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route(destinationAddress: VeilDefaults.tunnelDnsIp, subnetMask: "255.255.255.255")]
        settings.ipv4Settings = ipv4

        let dns = NEDNSSettings(servers: [VeilDefaults.tunnelDnsIp])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: config.warpEnabled ? VeilDefaults.warpMtu : 1500)

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self = self, error == nil else {
                completionHandler(error)
                return
            }
            self.isRunning = true
            self.startPathMonitor()
            self.readPacketsLoop()
            if self.config.warpEnabled {
                Task { await self.startWarpSessionIfNeeded() }
            }
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        isRunning = false
        pathMonitor?.cancel()
        pathMonitor = nil
        stopWarpSession()
        persistTelemetry(force: true)
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let cmd = String(data: messageData, encoding: .utf8) ?? ""
        if cmd == "telemetry" {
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

            var logs: [VeilLogEntry] = []
            if config.loggingEnabled {
                let rawLogs = bridge.recentLogs(withLimit: 100)
                logs = rawLogs.compactMap { entry in
                    guard let domain = entry["domain"] as? String,
                          let qtype = (entry["qtype"] as? NSNumber)?.intValue,
                          let action = (entry["action"] as? NSNumber)?.intValue,
                          let ts = (entry["timestampSec"] as? NSNumber)?.uint64Value else { return nil }
                    return VeilLogEntry(timestampSec: ts, qtype: qtype, action: action, domain: domain)
                }
            }

            stateLock.lock()
            let diag = "rx=\(rxPacketCount) ok=\(fwdOkCount) fail=\(fwdFailCount)" + (lastForwardError.isEmpty ? "" : " \(lastForwardError)")
            stateLock.unlock()

            struct TelemetryPayload: Codable {
                let stats: VeilStats
                let logs: [VeilLogEntry]
                let diag: String
            }
            let payload = TelemetryPayload(stats: stats, logs: logs, diag: diag)
            completionHandler?(try? JSONEncoder().encode(payload))
            return
        }
        if cmd == "flush_cache" {
            bridge.clearCache()
            completionHandler?(Data("ok".utf8))
            return
        }
        completionHandler?(nil)
    }

    private func startPathMonitor() {
        pathMonitor?.cancel()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self = self, self.isRunning, path.status == .satisfied else { return }
            let currentType: NWInterface.InterfaceType? =
                path.usesInterfaceType(.wifi) ? .wifi :
                path.usesInterfaceType(.cellular) ? .cellular :
                path.usesInterfaceType(.wiredEthernet) ? .wiredEthernet : nil
            if let prev = self.lastPathInterfaceType, let cur = currentType, prev != cur {
                self.lastPathInterfaceType = cur
                if self.config.warpEnabled {
                    self.stopWarpSession()
                    Task { await self.startWarpSessionIfNeeded() }
                }
            } else if self.lastPathInterfaceType == nil {
                self.lastPathInterfaceType = currentType
            }
        }
        monitor.start(queue: warpQueue)
        pathMonitor = monitor
    }

    private func startWarpSessionIfNeeded() async {
        let creds: WarpCredentials
        if let saved = WarpKeychainStore.shared.load() {
            creds = saved
        } else if let reg = try? await WarpClient.registerNewAccount() {
            WarpKeychainStore.shared.save(reg)
            creds = reg
        } else {
            return
        }
        guard isRunning,
              let privData = creds.privateKeyData, privData.count == 32,
              let peerData = creds.peerPublicKeyData, peerData.count == 32 else { return }
        let resData = creds.reservedData

        let handle: VeilWarpHandle? = privData.withUnsafeBytes { privPtr in
            peerData.withUnsafeBytes { peerPtr in
                resData.withUnsafeBytes { resPtr in
                    veildns_warp_create(
                        privPtr.bindMemory(to: UInt8.self).baseAddress,
                        peerPtr.bindMemory(to: UInt8.self).baseAddress,
                        resPtr.bindMemory(to: UInt8.self).baseAddress
                    )
                }
            }
        }
        guard let warp = handle else { return }
        warpLock.lock()
        self.warpHandle = warp
        warpLock.unlock()

        let portNum = NWEndpoint.Port(rawValue: UInt16(clamping: creds.endpointPort)) ?? 2408
        let conn = NWConnection(host: NWEndpoint.Host(creds.endpointHost), port: portNum, using: .udp)
        warpLock.lock()
        self.warpConnection = conn
        warpLock.unlock()

        conn.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            if case .ready = state {
                self.sendWarpHandshakeInit(handle: warp, conn: conn, assignedIpv4: creds.assignedIpv4)
            }
        }
        conn.start(queue: warpQueue)
    }

    private func sendWarpHandshakeInit(handle: VeilWarpHandle, conn: NWConnection, assignedIpv4: String) {
        var ephSeed = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, 32, &ephSeed) == errSecSuccess else { return }
        var senderIdx: UInt32 = 1
        if SecRandomCopyBytes(kSecRandomDefault, 4, &senderIdx) != errSecSuccess || senderIdx == 0 {
            senderIdx = 1
        }

        let now = Date().timeIntervalSince1970
        let sec = UInt64(max(0, now))
        let nsec = UInt32((now - Double(sec)) * 1_000_000_000.0)
        var initPkt = [UInt8](repeating: 0, count: 148)
        let ok = veildns_warp_build_handshake_init(handle, ephSeed, senderIdx, sec, nsec, &initPkt)
        guard ok == 1 else { return }

        conn.send(content: Data(initPkt), completion: .contentProcessed { [weak self] err in
            guard let self = self, err == nil else { return }
            self.receiveWarpLoop(handle: handle, conn: conn, assignedIpv4: assignedIpv4)
        })
    }

    private func receiveWarpLoop(handle: VeilWarpHandle, conn: NWConnection, assignedIpv4: String) {
        warpLock.lock()
        let active = isRunning && warpHandle == handle
        warpLock.unlock()
        guard active else { return }
        conn.receiveMessage { [weak self] data, _, _, err in
            guard let self = self, self.isRunning, err == nil else { return }
            if let data = data, !data.isEmpty {
                var handshakeOk = false
                var decryptedOut: Data?
                self.warpLock.lock()
                if self.warpHandle == handle {
                    if veildns_warp_is_established(handle) == 0 && data.count >= 92 {
                        let ok = data.withUnsafeBytes { raw in
                            veildns_warp_process_handshake_resp(
                                handle,
                                raw.bindMemory(to: UInt8.self).baseAddress,
                                data.count
                            )
                        }
                        handshakeOk = (ok == 1)
                    } else if veildns_warp_is_established(handle) == 1 {
                        var ipOut = [UInt8](repeating: 0, count: 2048)
                        let decoded = data.withUnsafeBytes { raw in
                            veildns_warp_decrypt_transport(
                                handle,
                                raw.bindMemory(to: UInt8.self).baseAddress,
                                data.count,
                                &ipOut,
                                ipOut.count
                            )
                        }
                        if decoded > 0 {
                            decryptedOut = Data(ipOut.prefix(Int(decoded)))
                        }
                    }
                }
                self.warpLock.unlock()

                if handshakeOk {
                    self.applyWarpNetworkSettings(assignedIpv4: assignedIpv4)
                    self.startWarpKeepalive(handle: handle, conn: conn)
                } else if let outData = decryptedOut {
                    let proto: NSNumber = ((outData[0] >> 4) == 6) ? NSNumber(value: AF_INET6) : NSNumber(value: AF_INET)
                    self.packetFlow.writePackets([outData], withProtocols: [proto])
                }
            }
            self.receiveWarpLoop(handle: handle, conn: conn, assignedIpv4: assignedIpv4)
        }
    }

    private func applyWarpNetworkSettings(assignedIpv4: String) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: VeilDefaults.tunnelDnsIp)
        let ipv4 = NEIPv4Settings(addresses: [assignedIpv4], subnetMasks: ["255.255.255.255"])
        if config.warpRoutingMode == "global" || config.warpRoutingMode == "warp_only" {
            ipv4.includedRoutes = [NEIPv4Route.default()]
            ipv4.excludedRoutes = [
                NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
                NEIPv4Route(destinationAddress: "100.64.0.0", subnetMask: "255.192.0.0"),
                NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
                NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
                NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
                NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
                NEIPv4Route(destinationAddress: "224.0.0.0", subnetMask: "240.0.0.0")
            ]
        } else {
            ipv4.includedRoutes = [NEIPv4Route(destinationAddress: VeilDefaults.tunnelDnsIp, subnetMask: "255.255.255.255")]
        }
        settings.ipv4Settings = ipv4
        let dns = NEDNSSettings(servers: [VeilDefaults.tunnelDnsIp])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: VeilDefaults.warpMtu)
        setTunnelNetworkSettings(settings) { _ in }
    }

    private func startWarpKeepalive(handle: VeilWarpHandle, conn: NWConnection) {
        warpKeepaliveTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: warpQueue)
        timer.schedule(deadline: .now() + 25, repeating: 25)
        timer.setEventHandler { [weak self] in
            guard let self = self, self.isRunning else { return }
            var ka = [UInt8](repeating: 0, count: 64)
            var kaLen = 0
            self.warpLock.lock()
            if self.warpHandle == handle {
                kaLen = veildns_warp_build_keepalive(handle, &ka, ka.count)
            }
            self.warpLock.unlock()
            if kaLen > 0 {
                conn.send(content: Data(ka.prefix(kaLen)), completion: .idempotent)
            }
        }
        timer.resume()
        warpKeepaliveTimer = timer
    }

    private func stopWarpSession() {
        warpKeepaliveTimer?.cancel()
        warpKeepaliveTimer = nil
        warpLock.lock()
        let oldConn = warpConnection
        let oldHandle = warpHandle
        warpConnection = nil
        warpHandle = nil
        warpLock.unlock()
        oldConn?.cancel()
        if let h = oldHandle {
            veildns_warp_destroy(h)
        }
    }

    private func applyConfig() {
        let warpOnly = config.warpEnabled && config.warpRoutingMode == "warp_only"
        bridge.setFlagsWithAdBlock(
            config.adBlockEnabled,
            aiSplit: warpOnly ? false : config.aiSplitEnabled,
            antiLeak: warpOnly ? false : config.antiLeakEnabled,
            tlsFragment: config.tlsFragmentEnabled,
            fragmentSize: UInt16(max(1, config.tlsFragmentSize))
        )
        bridge.setLoggingEnabled(config.loggingEnabled)
        let extraAi = store.loadAiCategoryRules()
        var builtinLines: [String] = []
        for cat in config.aiCategories where cat.enabled {
            if let list = VeilDefaults.builtinCategoryDomains[cat.id] {
                builtinLines.append(contentsOf: list)
            }
        }
        var chunks = [config.aiDomains.joined(separator: "\n")]
        if !builtinLines.isEmpty { chunks.append(builtinLines.joined(separator: "\n")) }
        if !extraAi.isEmpty { chunks.append(extraAi) }
        bridge.setAiDomainsText(chunks.joined(separator: "\n"))
        bridge.setWhitelistText(config.whitelistDomains.joined(separator: "\n"))
        bridge.clearAdBlock()
        bridge.addAdBlockRulesText(VeilDefaults.baselineAdBlockRules)
        let fetchedAd = store.loadAdBlockListRules()
        if !fetchedAd.isEmpty {
            bridge.addAdBlockRulesText(fetchedAd)
        }
        if !config.customAdBlockRules.isEmpty {
            bridge.addAdBlockRulesText(config.customAdBlockRules.joined(separator: "\n"))
        }
        bridge.finalizeAdBlock()
    }

    private func readPacketsLoop() {
        guard isRunning else { return }
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self = self, self.isRunning else { return }
            let flushTs = self.store.lastCacheFlushTimestamp()
            if flushTs > self.lastFlush {
                self.lastFlush = flushTs
                self.bridge.clearCache()
            }

            let nowSec = UInt64(Date().timeIntervalSince1970)
            stateLock.lock()
            rxPacketCount += UInt64(packets.count)
            stateLock.unlock()
            var outPackets: [Data] = []
            var outProtocols: [NSNumber] = []

            for (index, packet) in packets.enumerated() {
                guard index < protocols.count else { break }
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
                    Task { [weak self] in
                        await self?.forwardAndWrite(packet: packet, protocolNumber: proto, useAi: useAi)
                    }
                } else if packet.count >= 20, (packet[0] >> 4) == 4 {
                    var wgOut = [UInt8](repeating: 0, count: 2048)
                    var wgLen = 0
                    var activeConn: NWConnection?
                    self.warpLock.lock()
                    if let warp = self.warpHandle,
                       let conn = self.warpConnection,
                       veildns_warp_is_established(warp) == 1 {
                        wgLen = packet.withUnsafeBytes { raw in
                            veildns_warp_encrypt_transport(
                                warp,
                                raw.bindMemory(to: UInt8.self).baseAddress,
                                packet.count,
                                &wgOut,
                                wgOut.count
                            )
                        }
                        activeConn = conn
                    }
                    self.warpLock.unlock()
                    if wgLen > 0, let conn = activeConn {
                        conn.send(content: Data(wgOut.prefix(wgLen)), completion: .idempotent)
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
        let warpOnly = config.warpEnabled && config.warpRoutingMode == "warp_only"
        var upstream = (useAi && !warpOnly) ? config.activeAiUpstream() : config.activeDefaultUpstream()
        // Never blackhole non-AI DNS when default upstream is set to System inside PacketTunnel.
        if upstream.protocolType == .system {
            upstream = VeilDefaults.defaultUpstreams.first(where: { $0.protocolType != .system })
                ?? config.activeAiUpstream()
        }
        guard let dnsResp = await DohDotTransport.shared.forward(
            dnsQuery: dnsQuery,
            upstream: upstream,
            tlsFragmentEnabled: config.tlsFragmentEnabled,
            tlsFragmentSize: config.tlsFragmentSize
        ) else {
            stateLock.lock()
            fwdFailCount += 1
            lastForwardError = "doh_nil:\(upstream.id)"
            stateLock.unlock()
            return
        }
        stateLock.lock()
        fwdOkCount += 1
        stateLock.unlock()

        guard isRunning else { return }
        if let q = Self.extractQuestion(dnsQuery) {
            let nowSec = UInt64(Date().timeIntervalSince1970)
            let ttl = Self.extractMinTtl(dnsResp, defaultTtl: 60, maxTtl: 3600)
            if ttl > 0 {
                bridge.cachePutDomain(q.domain, qtype: UInt16(q.qtype), qclass: 1, response: dnsResp, ttlSec: UInt32(ttl), nowSec: nowSec)
            }
        }
        if ipVersion == 4, let replyPacket = Self.wrapIpv4UdpReply(req: packet, ipHeaderLen: ipHeaderLen, dnsResp: dnsResp) {
            packetFlow.writePackets([replyPacket], withProtocols: [protocolNumber])
        } else if ipVersion == 6, let replyPacket = Self.wrapIpv6UdpReply(req: packet, dnsResp: dnsResp) {
            packetFlow.writePackets([replyPacket], withProtocols: [protocolNumber])
        }
    }

    private static func wrapIpv6UdpReply(req: Data, dnsResp: Data) -> Data? {
        guard req.count >= 48 else { return nil }
        let udpLen = 8 + dnsResp.count
        guard udpLen <= 65535 else { return nil }
        var out = Data(count: 40 + udpLen)
        out[0] = 0x60
        out[4] = UInt8((udpLen >> 8) & 0xFF)
        out[5] = UInt8(udpLen & 0xFF)
        out[6] = 17 // UDP
        out[7] = 64 // Hop Limit
        out.replaceSubrange(8..<24, with: req[24..<40])  // src = req dst
        out.replaceSubrange(24..<40, with: req[8..<24])  // dst = req src
        out[40] = req[42]; out[41] = req[43]             // srcPort = req dstPort
        out[42] = req[40]; out[43] = req[41]             // dstPort = req srcPort
        out[44] = UInt8((udpLen >> 8) & 0xFF)
        out[45] = UInt8(udpLen & 0xFF)
        out.replaceSubrange(48..<(48 + dnsResp.count), with: dnsResp)

        // Compute RFC 2460 IPv6 UDP checksum over pseudo-header + UDP segment
        var sum: UInt32 = 0
        for i in stride(from: 8, to: 40, by: 2) {
            sum += (UInt32(out[i]) << 8) | UInt32(out[i + 1])
        }
        sum += UInt32(udpLen)
        sum += 17
        var i = 40
        while i + 1 < out.count {
            sum += (UInt32(out[i]) << 8) | UInt32(out[i + 1])
            i += 2
        }
        if i < out.count {
            sum += UInt32(out[i]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        var csum = ~UInt16(sum & 0xFFFF)
        if csum == 0 { csum = 0xFFFF }
        out[46] = UInt8((csum >> 8) & 0xFF)
        out[47] = UInt8(csum & 0xFF)
        return out
    }

    private static func extractQuestion(_ dns: Data) -> (domain: String, qtype: Int)? {
        guard dns.count >= 12 else { return nil }
        var offset = 12
        var labels: [String] = []
        while offset < dns.count {
            let len = Int(dns[offset])
            if len == 0 {
                offset += 1
                break
            }
            if (len & 0xC0) == 0xC0 {
                offset += 2
                break
            }
            offset += 1
            guard offset + len <= dns.count else { return nil }
            let slice = dns[offset..<(offset + len)]
            guard let label = String(bytes: slice, encoding: .ascii) else { return nil }
            labels.append(label.lowercased())
            offset += len
        }
        guard !labels.isEmpty, offset + 2 <= dns.count else { return nil }
        let qtype = (Int(dns[offset]) << 8) | Int(dns[offset + 1])
        return (labels.joined(separator: "."), qtype)
    }

    private static func extractMinTtl(_ dns: Data, defaultTtl: Int, maxTtl: Int) -> Int {
        guard dns.count >= 12 else { return defaultTtl }
        let qdCount = (Int(dns[4]) << 8) | Int(dns[5])
        let anCount = (Int(dns[6]) << 8) | Int(dns[7])
        if anCount == 0 { return defaultTtl }
        var offset = 12
        for _ in 0..<qdCount {
            while offset < dns.count {
                let len = Int(dns[offset])
                if len == 0 { offset += 1; break }
                if (len & 0xC0) == 0xC0 { offset += 2; break }
                offset += 1 + len
            }
            offset += 4
            if offset > dns.count { return defaultTtl }
        }
        var minTtl = Int.max
        var found = false
        for _ in 0..<anCount {
            while offset < dns.count {
                let len = Int(dns[offset])
                if len == 0 { offset += 1; break }
                if (len & 0xC0) == 0xC0 { offset += 2; break }
                offset += 1 + len
            }
            if offset + 10 > dns.count { break }
            let ttlVal = (UInt32(dns[offset + 4]) << 24) |
                (UInt32(dns[offset + 5]) << 16) |
                (UInt32(dns[offset + 6]) << 8) |
                UInt32(dns[offset + 7])
            let rdLen = (Int(dns[offset + 8]) << 8) | Int(dns[offset + 9])
            offset += 10
            if offset + rdLen > dns.count { break }
            offset += rdLen
            let clamped = Int(min(ttlVal, UInt32(maxTtl)))
            if !found || clamped < minTtl {
                minTtl = clamped
                found = true
            }
        }
        return found ? minTtl : defaultTtl
    }

    private static func wrapIpv4UdpReply(req: Data, ipHeaderLen: Int, dnsResp: Data) -> Data? {
        guard req.count >= ipHeaderLen + 8, ipHeaderLen >= 20 else { return nil }
        let udpLen = 8 + dnsResp.count
        let totalLen = 20 + udpLen
        guard totalLen <= 65535 else { return nil }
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
