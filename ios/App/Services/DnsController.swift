import Foundation
import NetworkExtension
import Combine

enum DnsEngineMode: String {
    case packetTunnel = "PacketTunnel (Full)"
    case dnsSettingsFallback = "NEDNSSettingsManager (Fallback)"
}

@MainActor
final class DnsController: ObservableObject {
    @Published var config: VeilConfig
    @Published var isActive: Bool = false
    @Published var isTransitioning: Bool = false
    @Published var mode: DnsEngineMode = .packetTunnel
    @Published var vpnStatusText: String = "disconnected"
    @Published var lastErrorText: String = ""
    @Published var appGroupOk: Bool = AppGroupStore.shared.isGroupAccessible
    @Published var stats: VeilStats = VeilStats()
    @Published var logs: [VeilLogEntry] = []
    @Published var statusBanner: String? = nil
    @Published var aiLastUpdated: String = ""
    /// Populated strictly on-demand when user taps "Ping Servers" (-1 = unreachable).
    @Published var serverLatencies: [String: Int] = [:]
    @Published var serverErrors: [String: String] = [:]

    private let store = AppGroupStore.shared
    private var tunnelManager: NETunnelProviderManager?
    private var vpnStatusObserver: NSObjectProtocol?

    init() {
        config = AppGroupStore.shared.loadConfig()
        stats = AppGroupStore.shared.loadStats()
        logs = AppGroupStore.shared.loadLogs()
        aiLastUpdated = AppGroupStore.shared.loadAiLastUpdated()
        vpnStatusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] notif in
            let status = (notif.object as? NEVPNConnection)?.status
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let status {
                    self.applyVpnStatus(status)
                } else {
                    await self.refreshManagerState()
                }
            }
        }
        Task { await refreshManagerState() }
    }

    deinit {
        if let obs = vpnStatusObserver {
            NotificationCenter.default.removeObserver(obs)
        }
    }

    func updateConfig(_ transform: (inout VeilConfig) -> Void) {
        var next = config
        transform(&next)
        config = next
        store.saveConfig(next)
    }

    func showBanner(_ text: String) {
        statusBanner = text
        Task {
            try? await Task.sleep(nanoseconds: 2_200_000_000)
            if self.statusBanner == text {
                self.statusBanner = nil
            }
        }
    }

    func refreshTelemetry(includeLogs: Bool = false) {
        // When App Group is unavailable (free/sideload cert) or PacketTunnel is running,
        // pull live stats/logs directly from the extension via IPC.
        if mode == .packetTunnel,
           let session = tunnelManager?.connection as? NETunnelProviderSession,
           session.status == .connected {
            let msg = Data("telemetry".utf8)
            do {
                try session.sendProviderMessage(msg) { [weak self] respData in
                    guard let self else { return }
                    guard let respData else {
                        Task { @MainActor [weak self] in
                            guard let self, !self.appGroupOk else { return }
                            self.lastErrorText = "ipc_nil (tunnel not responding)"
                        }
                        return
                    }
                    struct TelemetryPayload: Codable {
                        let stats: VeilStats
                        let logs: [VeilLogEntry]
                        let diag: String
                    }
                    guard let payload = try? JSONDecoder().decode(TelemetryPayload.self, from: respData) else {
                        Task { @MainActor [weak self] in
                            guard let self, !self.appGroupOk else { return }
                            self.lastErrorText = "ipc_decode_err"
                        }
                        return
                    }
                    Task { @MainActor [weak self] in
                        guard let self else { return }
                        if self.stats != payload.stats { self.stats = payload.stats }
                        if includeLogs && self.config.loggingEnabled && self.logs != payload.logs {
                            self.logs = payload.logs
                        }
                        if !self.appGroupOk && !payload.diag.isEmpty {
                            self.lastErrorText = payload.diag
                        }
                    }
                }
            } catch {
                if !appGroupOk {
                    lastErrorText = "ipc_throw: \(error.localizedDescription)"
                }
            }
            return
        }

        let shouldLoadLogs = config.loggingEnabled && includeLogs
        let loggingEnabled = config.loggingEnabled
        let storeRef = store
        Task.detached(priority: .utility) { [weak self] in
            let nextStats = storeRef.loadStats()
            let nextLogs: [VeilLogEntry]? = shouldLoadLogs ? storeRef.loadLogs() : (loggingEnabled ? nil : [])
            await MainActor.run {
                guard let self else { return }
                if self.stats != nextStats {
                    self.stats = nextStats
                }
                if let nextLogs, self.logs != nextLogs {
                    self.logs = nextLogs
                }
            }
        }
    }

    func clearCache() {
        store.requestCacheFlush()
        if mode == .packetTunnel,
           let session = tunnelManager?.connection as? NETunnelProviderSession,
           session.status == .connected {
            try? session.sendProviderMessage(Data("flush_cache".utf8), responseHandler: nil)
        }
        showBanner(VeilStrings(config.language).cacheCleared)
    }

    func clearLogs() {
        store.saveLogs([])
        logs = []
    }

    func downloadEnabledAiCategories() async -> Int {
        var combined: [String] = []
        var total = 0
        for cat in config.aiCategories where cat.enabled {
            guard let url = URL(string: cat.url) else { continue }
            var req = URLRequest(url: url, timeoutInterval: 10)
            req.setValue("VeilDNS/1.0", forHTTPHeaderField: "User-Agent")
            if let (data, resp) = try? await URLSession.shared.data(for: req),
               let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode),
               let text = String(data: data, encoding: .utf8) {
                combined.append(text)
                total += text.split(separator: "\n").filter {
                    let t = $0.trimmingCharacters(in: .whitespaces)
                    return !t.isEmpty && !t.hasPrefix("#") && !t.hasPrefix("include:")
                }.count
            }
        }
        store.saveAiCategoryRules(combined.joined(separator: "\n"))
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd HH:mm"
        let stamp = df.string(from: Date())
        store.saveAiLastUpdated(stamp)
        aiLastUpdated = stamp
        return total
    }

    func downloadEnabledAdBlockLists() async -> Int {
        var combined: [String] = []
        var total = 0
        for list in config.adBlockLists where list.enabled {
            guard let url = URL(string: list.url) else { continue }
            var req = URLRequest(url: url, timeoutInterval: 12)
            req.setValue("VeilDNS/1.0", forHTTPHeaderField: "User-Agent")
            if let (data, resp) = try? await URLSession.shared.data(for: req),
               let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode),
               let text = String(data: data, encoding: .utf8) {
                combined.append(text)
                total += text.split(separator: "\n").filter {
                    let t = $0.trimmingCharacters(in: .whitespaces)
                    return !t.isEmpty && !t.hasPrefix("#") && !t.hasPrefix("!")
                }.count
            }
        }
        store.saveAdBlockListRules(combined.joined(separator: "\n"))
        return total
    }

    func testDomainRule(_ rawDomain: String, qtype: Int) -> String {
        let clean = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !clean.isEmpty else { return "INVALID" }
        func matchesSuffix(_ list: [String]) -> Bool {
            for rule in list {
                let r = rule.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if r.isEmpty || r.hasPrefix("#") { continue }
                if clean == r || clean.hasSuffix("." + r) { return true }
            }
            return false
        }
        if matchesSuffix(config.whitelistDomains) { return "WHITELIST -> DEFAULT" }
        if config.adBlockEnabled && matchesSuffix(config.customAdBlockRules) { return "ADBLOCK -> BLOCK" }
        if config.aiSplitEnabled && matchesSuffix(config.aiDomains) {
            if config.antiLeakEnabled && (qtype == 28 || qtype == 64 || qtype == 65 || qtype == 255) {
                return "AI SPLIT -> ANTI-LEAK"
            }
            return "AI SPLIT -> AI UPSTREAM"
        }
        return "DEFAULT UPSTREAM"
    }

    func pingAllServers() async {
        let cfg = config
        let targets = VeilDefaults.aiUpstreams + [cfg.customAiUpstream] +
            VeilDefaults.defaultUpstreams.filter { $0.protocolType != .system }
        var results: [String: Int] = [:]
        var errors: [String: String] = [:]
        // Limit concurrent cold TLS handshakes to 6 to avoid starving sockets on iOS.
        let batchSize = 6
        var offset = 0
        while offset < targets.count {
            let end = min(offset + batchSize, targets.count)
            let batch = Array(targets[offset..<end])
            await withTaskGroup(of: (String, Int, String?).self) { group in
                for upstream in batch {
                    group.addTask {
                        let res = await DohDotTransport.shared.pingServerDetail(
                            upstream,
                            tlsFragmentEnabled: cfg.tlsFragmentEnabled,
                            tlsFragmentSize: cfg.tlsFragmentSize
                        )
                        return (upstream.id, res.ms ?? -1, res.err)
                    }
                }
                for await (id, ms, err) in group {
                    results[id] = ms
                    if let err = err {
                        errors[id] = err
                    } else {
                        errors.removeValue(forKey: id)
                    }
                }
            }
            serverLatencies = results
            serverErrors = errors
            offset = end
        }
    }

    func addQuickRule(listType: Int, domain: String) {
        let clean = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !clean.isEmpty else { return }
        updateConfig { cfg in
            switch listType {
            case 0:
                if !cfg.whitelistDomains.contains(clean) { cfg.whitelistDomains.append(clean) }
            case 1:
                if !cfg.aiDomains.contains(clean) { cfg.aiDomains.append(clean) }
            case 2:
                if !cfg.customAdBlockRules.contains(clean) { cfg.customAdBlockRules.append(clean) }
            default:
                break
            }
        }
        showBanner("Rule added: \(clean)")
    }

    func toggleConnection() {
        guard !isTransitioning else { return }
        Task {
            isTransitioning = true
            defer { isTransitioning = false }
            if isActive {
                await stop()
            } else {
                await start()
            }
        }
    }

    private func applyVpnStatus(_ status: NEVPNStatus) {
        switch status {
        case .connected:
            isActive = true
            vpnStatusText = "connected"
            lastErrorText = ""
        case .connecting:
            isActive = true
            vpnStatusText = "connecting"
        case .reasserting:
            isActive = true
            vpnStatusText = "reasserting"
        case .disconnecting:
            isActive = false
            vpnStatusText = "disconnecting"
        case .disconnected:
            isActive = false
            vpnStatusText = "disconnected"
            fetchDisconnectError()
        case .invalid:
            isActive = false
            vpnStatusText = "invalid"
            fetchDisconnectError()
        @unknown default:
            vpnStatusText = "unknown"
        }
    }

    private func fetchDisconnectError() {
        guard let conn = tunnelManager?.connection else { return }
        conn.fetchLastDisconnectError { [weak self] error in
            guard let error = error else { return }
            Task { @MainActor [weak self] in
                self?.lastErrorText = error.localizedDescription
            }
        }
    }

    private func waitUntilDisconnected(_ manager: NETunnelProviderManager, maxSeconds: Double = 3.0) async {
        let deadline = Date().addingTimeInterval(maxSeconds)
        while Date() < deadline {
            let st = manager.connection.status
            if st == .disconnected || st == .invalid {
                return
            }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
    }

    private func refreshManagerState() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first {
                tunnelManager = existing
                applyVpnStatus(existing.connection.status)
                mode = .packetTunnel
            }
        } catch {
            mode = .dnsSettingsFallback
        }
    }

    private func start() async {
        store.saveConfig(config)
        do {
            let manager: NETunnelProviderManager
            if let existing = tunnelManager {
                manager = existing
            } else {
                let managers = try await NETunnelProviderManager.loadAllFromPreferences()
                manager = managers.first ?? NETunnelProviderManager()
                tunnelManager = manager
            }

            if manager.connection.status == .disconnecting {
                await waitUntilDisconnected(manager)
            }
            if manager.connection.status == .connected || manager.connection.status == .connecting {
                mode = .packetTunnel
                isActive = true
                return
            }

            let tunnelBundleId = (Bundle.main.bundleIdentifier ?? "dev.shelt33r.veildns") + ".tunnel"
            let cfgJson = (try? JSONEncoder().encode(config)).flatMap { String(data: $0, encoding: .utf8) } ?? ""
            let existingProto = manager.protocolConfiguration as? NETunnelProviderProtocol
            let existingCfgJson = existingProto?.providerConfiguration?["config_json"] as? String
            let needsSave = existingProto?.providerBundleIdentifier != tunnelBundleId ||
                existingProto?.serverAddress != VeilDefaults.tunnelDnsIp ||
                existingCfgJson != cfgJson ||
                !manager.isEnabled

            if needsSave {
                let proto = NETunnelProviderProtocol()
                proto.providerBundleIdentifier = tunnelBundleId
                proto.serverAddress = VeilDefaults.tunnelDnsIp
                if !cfgJson.isEmpty {
                    proto.providerConfiguration = ["config_json": cfgJson]
                }
                manager.protocolConfiguration = proto
                manager.localizedDescription = "VeilDNS"
                manager.isEnabled = true
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
            }

            try manager.connection.startVPNTunnel()
            tunnelManager = manager
            mode = .packetTunnel
            isActive = true
            lastErrorText = ""
            vpnStatusText = "connecting"
        } catch {
            lastErrorText = error.localizedDescription
            // Automatic fallback only when PacketTunnel configuration itself is unavailable (e.g. sideloading).
            await startDnsSettingsFallback()
        }
    }

    func switchToDnsSettingsFallback() {
        guard !isTransitioning else { return }
        Task {
            isTransitioning = true
            defer { isTransitioning = false }
            if let manager = tunnelManager {
                manager.connection.stopVPNTunnel()
                await waitUntilDisconnected(manager)
            }
            await startDnsSettingsFallback()
        }
    }

    private func startDnsSettingsFallback() async {
        let manager = NEDNSSettingsManager.shared()
        let upstream = config.activeAiUpstream()
        if upstream.protocolType == .doh, let url = URL(string: upstream.endpoint) {
            let doh = NEDNSOverHTTPSSettings(servers: upstream.bootstrapIp.isEmpty ? [] : [upstream.bootstrapIp])
            doh.serverURL = url
            manager.dnsSettings = doh
        } else if upstream.protocolType == .dot {
            let dot = NEDNSOverTLSSettings(servers: upstream.bootstrapIp.isEmpty ? [] : [upstream.bootstrapIp])
            dot.serverName = upstream.endpoint.replacingOccurrences(of: "tls://", with: "")
            manager.dnsSettings = dot
        }
        manager.localizedDescription = "VeilDNS"
        do {
            try await manager.saveToPreferences()
            mode = .dnsSettingsFallback
            isActive = true
        } catch {
            isActive = false
            showBanner("VPN/DNS permission failed")
        }
    }

    private func stop() async {
        if mode == .packetTunnel {
            if let manager = tunnelManager {
                manager.connection.stopVPNTunnel()
                await waitUntilDisconnected(manager)
            }
        } else {
            let manager = NEDNSSettingsManager.shared()
            try? await manager.removeFromPreferences()
        }
        isActive = false
    }
}
