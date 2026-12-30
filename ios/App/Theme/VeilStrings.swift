import Foundation

struct VeilStrings {
    let isRu: Bool
    init(_ code: String) { self.isRu = (code != "en") }

    var tabHome: String { isRu ? "Главная" : "Home" }
    var tabDomains: String { isRu ? "Домены" : "Domains" }
    var tabLogs: String { isRu ? "Журнал" : "Logs" }

    var statusActive: String { isRu ? "Защита активна" : "Protection Active" }
    var statusStopped: String { isRu ? "Остановлено" : "Stopped" }
    var btnStart: String { isRu ? "Запустить" : "Start" }
    var btnStop: String { isRu ? "Остановить" : "Stop" }

    var statAds: String { isRu ? "Реклама" : "Ads Blocked" }
    var statAi: String { isRu ? "AI-запросы" : "AI Routed" }
    var statLeak: String { "Anti-Leak" }
    var statCache: String { isRu ? "Кэш" : "Cache Hits" }

    var quickToggles: String { isRu ? "Быстрые тумблеры" : "Quick Toggles" }
    var toggleAdBlock: String { isRu ? "Блокировка рекламы" : "AdBlock" }
    var toggleAiSplit: String { isRu ? "Раздельный AI DNS" : "Split AI DNS" }
    var toggleAntiLeak: String { isRu ? "Блок IPv6/QUIC" : "Block IPv6/QUIC" }
    var toggleFragment: String { isRu ? "Резать ClientHello" : "Fragment ClientHello" }

    var aiServer: String { isRu ? "AI / SmartDNS сервер" : "AI / SmartDNS Server" }
    var defaultServer: String { isRu ? "Основной DNS сервер" : "Default DNS Server" }
    var btnPingServers: String { isRu ? "Проверить задержку" : "Ping Servers" }
    var pingChecking: String { isRu ? "Проверка..." : "Checking..." }
    var aiDomains: String { isRu ? "AI-домены (*. автоматически)" : "AI Domains (*. automatic)" }
    var aiCategories: String { isRu ? "AI-категории (v2fly)" : "AI Categories (v2fly)" }
    var updateAiCategories: String { isRu ? "Обновить AI-категории" : "Update AI Categories" }
    var whitelist: String { isRu ? "Исключения (Whitelist)" : "Whitelist (Bypass)" }
    var adblockLists: String { isRu ? "Списки AdBlock" : "AdBlock Filter Lists" }
    var saveRules: String { isRu ? "Сохранить правила" : "Save Rules" }
    var rulesSaved: String { isRu ? "Правила сохранены" : "Rules saved" }

    var actions: String { isRu ? "Диагностика и конфиг" : "Diagnostics & Config" }
    var btnCheck: String { isRu ? "Проверить" : "Check" }
    var btnPortTest: String { isRu ? "Тест портов" : "Test Ports" }
    var btnClearCache: String { isRu ? "Сбросить кэш" : "Clear Cache" }
    var btnCopyConfig: String { isRu ? "Копировать конфиг" : "Copy Config" }
    var btnPasteConfig: String { isRu ? "Вставить конфиг" : "Paste Config" }
    var cacheCleared: String { isRu ? "Кэш очищен" : "Cache cleared" }
    var copied: String { isRu ? "Конфиг скопирован" : "Config copied" }
    var pasted: String { isRu ? "Конфиг применён" : "Config applied" }
    var invalidConfig: String { isRu ? "Неверный конфиг" : "Invalid config" }
    var liveLog: String { isRu ? "Живой лог DNS" : "Live DNS Log" }
    var clearLogs: String { isRu ? "Очистить" : "Clear" }
    var oledMode: String { isRu ? "OLED чёрный режим" : "OLED Pure Black" }
    var loggingEnabled: String { isRu ? "Вести журнал DNS" : "Enable DNS Log" }
    var language: String { isRu ? "Язык" : "Language" }
    var allow: String { isRu ? "В белый" : "Allow" }
    var aiRule: String { isRu ? "В AI" : "AI" }
    var block: String { isRu ? "В блок" : "Block" }
    var subTabServers: String { isRu ? "Серверы" : "Servers" }
    var subTabAiDomains: String { isRu ? "ИИ-домены" : "AI Domains" }
    var subTabCategories: String { isRu ? "Категории" : "Categories" }
    var searchDomainsHint: String { isRu ? "Поиск доменов..." : "Search domains..." }

    var warpCardTitle: String { isRu ? "Cloudflare WARP (Обход нагрузки)" : "Cloudflare WARP (Congestion Bypass)" }
    var warpStatusOff: String { isRu ? "Выключен (без keepalive)" : "Off (no keepalive)" }
    var warpStatusConnecting: String { isRu ? "Подключение..." : "Connecting..." }
    var warpStatusConnected: String { isRu ? "Активен" : "Connected" }
    var warpModeTitle: String { isRu ? "Режим маршрутизации WARP" : "WARP Routing Mode" }
    var warpModeSplit: String { isRu ? "Только иностранные / Split-домены" : "Foreign / Split domains only" }
    var warpModeGlobal: String { isRu ? "Весь зарубежный трафик (Global)" : "All foreign traffic (Global)" }
    var warpModeOnly: String { isRu ? "Только WARP (без Split-DNS)" : "WARP Only (no Split-DNS)" }
    var warpMtuLabel: String { "MTU 1280" }
    var warpRegenerateKeys: String { isRu ? "Перегенерировать ключи WARP" : "Regenerate WARP keys" }
    var warpKeysRegenerated: String { isRu ? "Ключи WARP обновлены" : "WARP keys regenerated" }
    var aiUpdatedLabel: String { isRu ? "Обновлено" : "Last updated" }
    var aiNeverUpdated: String { isRu ? "Ещё не обновлялось" : "Not updated yet" }
    var fallbackModeBadge: String { isRu ? "Ограниченный режим (Fallback)" : "Fallback Mode (Limited)" }
    var fallbackModeHint: String {
        isRu
            ? "Работа через NEDNSSettingsManager без PacketTunnel: нарезка TLS (Anti-DPI) и WireGuard доступны только при сборке с entitlement PacketTunnel."
            : "Running via NEDNSSettingsManager without PacketTunnel: TLS fragmentation (Anti-DPI) and WireGuard require a build with the PacketTunnel entitlement."
    }
}
