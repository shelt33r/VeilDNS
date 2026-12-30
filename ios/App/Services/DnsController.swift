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
    @Published var mode: DnsEngineMode = .packetTunnel
    @Published var stats: VeilStats = VeilStats()
    @Published var logs: [VeilLogEntry] = []
    @Published var statusBanner: String? = nil
    @Published var aiLastUpdated: String = ""
    /// Populated strictly on-demand when user taps "Ping Servers" (-1 = unreachable).
    @Published var serverLatencies: [String: Int] = [:]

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
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.refreshManagerState()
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
        await withTaskGroup(of: (String, Int).self) { group in
            for upstream in targets {
                group.addTask {
                    let ms = await DohDotTransport.shared.pingServer(
                        upstream,
                        tlsFragmentEnabled: cfg.tlsFragmentEnabled,
                        tlsFragmentSize: cfg.tlsFragmentSize
                    )
                    return (upstream.id, ms ?? -1)
                }
            }
            for await (id, ms) in group {
                results[id] = ms
            }
        }
        serverLatencies = results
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
        Task {
            if isActive {
                await stop()
            } else {
                await start()
            }
        }
    }

    private func refreshManagerState() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first {
                tunnelManager = existing
                isActive = (existing.connection.status == .connected || existing.connection.status == .connecting)
                mode = .packetTunnel
            }
        } catch {
            mode = .dnsSettingsFallback
        }
    }

    private func start() async {
        store.saveConfig(config)
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            let manager = managers.first ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = "dev.shelt33r.veildns.tunnel"
            proto.serverAddress = VeilDefaults.tunnelDnsIp
            manager.protocolConfiguration = proto
            manager.localizedDescription = "VeilDNS"
            manager.isEnabled = true

            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            try manager.connection.startVPNTunnel()

            tunnelManager = manager
            mode = .packetTunnel
            isActive = true
        } catch {
            // Automatic fallback for sideloaded builds without PacketTunnel entitlement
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
            tunnelManager?.connection.stopVPNTunnel()
        } else {
            let manager = NEDNSSettingsManager.shared()
            try? await manager.removeFromPreferences()
        }
        isActive = false
    }
}
