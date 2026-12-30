import Foundation

final class AppGroupStore {
    static let shared = AppGroupStore()

    private let defaults: UserDefaults
    let isGroupAccessible: Bool
    private let keyConfig = "veildns_config_json"
    private let keyStats = "veildns_stats_json"
    private let keyLogs = "veildns_logs_json"
    private let keyCacheFlush = "veildns_cache_flush_ts"
    private let keyAiCategoryRules = "veildns_ai_category_rules"
    private let keyAiLastUpdated = "veildns_ai_last_updated"

    private init() {
        let suite = UserDefaults(suiteName: VeilDefaults.appGroupId)
        let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: VeilDefaults.appGroupId)
        isGroupAccessible = (suite != nil && container != nil)
        defaults = suite ?? .standard
    }

    func saveConfig(_ config: VeilConfig) {
        if let data = try? JSONEncoder().encode(config) {
            defaults.set(data, forKey: keyConfig)
        }
    }

    func loadConfig() -> VeilConfig {
        guard let data = defaults.data(forKey: keyConfig),
              let cfg = try? JSONDecoder().decode(VeilConfig.self, from: data) else {
            return VeilConfig()
        }
        let migrated = cfg.migrated()
        if migrated != cfg {
            saveConfig(migrated)
        }
        return migrated
    }

    func saveStats(_ stats: VeilStats) {
        if let data = try? JSONEncoder().encode(stats) {
            defaults.set(data, forKey: keyStats)
        }
    }

    func loadStats() -> VeilStats {
        guard let data = defaults.data(forKey: keyStats),
              let stats = try? JSONDecoder().decode(VeilStats.self, from: data) else {
            return VeilStats()
        }
        return stats
    }

    func saveLogs(_ logs: [VeilLogEntry]) {
        if let data = try? JSONEncoder().encode(logs) {
            defaults.set(data, forKey: keyLogs)
        }
    }

    func loadLogs() -> [VeilLogEntry] {
        guard let data = defaults.data(forKey: keyLogs),
              let logs = try? JSONDecoder().decode([VeilLogEntry].self, from: data) else {
            return []
        }
        return logs
    }

    func requestCacheFlush() {
        defaults.set(Date().timeIntervalSince1970, forKey: keyCacheFlush)
    }

    func lastCacheFlushTimestamp() -> TimeInterval {
        defaults.double(forKey: keyCacheFlush)
    }

    func saveAiCategoryRules(_ text: String) {
        defaults.set(text, forKey: keyAiCategoryRules)
    }

    func loadAiCategoryRules() -> String {
        defaults.string(forKey: keyAiCategoryRules) ?? ""
    }

    func saveAiLastUpdated(_ text: String) {
        defaults.set(text, forKey: keyAiLastUpdated)
    }

    func loadAiLastUpdated() -> String {
        defaults.string(forKey: keyAiLastUpdated) ?? ""
    }

    private var adBlockRulesFileUrl: URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: VeilDefaults.appGroupId)?
            .appendingPathComponent("adblock_lists_cache.txt")
    }

    func saveAdBlockListRules(_ text: String) {
        if let url = adBlockRulesFileUrl {
            try? Data(text.utf8).write(to: url, options: .atomic)
        }
    }

    func loadAdBlockListRules() -> String {
        guard let url = adBlockRulesFileUrl,
              let data = try? Data(contentsOf: url),
              let str = String(data: data, encoding: .utf8) else {
            return ""
        }
        return str
    }
}
