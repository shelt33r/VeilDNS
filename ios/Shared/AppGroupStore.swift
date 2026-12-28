import Foundation

final class AppGroupStore {
    static let shared = AppGroupStore()

    private let defaults: UserDefaults
    private let keyConfig = "veildns_config_json"
    private let keyStats = "veildns_stats_json"
    private let keyLogs = "veildns_logs_json"
    private let keyCacheFlush = "veildns_cache_flush_ts"
    private let keyAiCategoryRules = "veildns_ai_category_rules"

    private init() {
        defaults = UserDefaults(suiteName: VeilDefaults.appGroupId) ?? .standard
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
}
