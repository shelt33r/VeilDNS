#include "WebUiServer.hpp"
#include "DnsTransport.hpp"
#include "EmbeddedUi.hpp"
#include "WarpDesktop.hpp"
#include "WindowsSystem.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <fstream>
#include <future>
#include <sstream>
#include <vector>

namespace desktop {
namespace {

const char* qtypeLabel(uint16_t t) {
    switch (t) {
        case 1: return "A";
        case 28: return "AAAA";
        case 64: return "SVCB";
        case 65: return "HTTPS";
        case 5: return "CNAME";
        case 16: return "TXT";
        default: return "OTHER";
    }
}

const char* actionLabel(veildns::RouteAction a) {
    switch (a) {
        case veildns::RouteAction::ForwardDefault: return "DEFAULT";
        case veildns::RouteAction::ForwardAi: return "AI";
        case veildns::RouteAction::BlockAd: return "BLOCK";
        case veildns::RouteAction::BlockAntiLeak: return "ANTILEAK";
        case veildns::RouteAction::CacheHit: return "CACHE";
        default: return "DROP";
    }
}

std::vector<std::string> splitLines(const std::string& text) {
    std::vector<std::string> out;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
        size_t start = 0;
        while (start < line.size() && (line[start] == ' ' || line[start] == '\t')) ++start;
        if (start < line.size()) out.push_back(line.substr(start));
    }
    return out;
}

void writeFileText(const std::string& path, const std::string& text) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (ofs.is_open()) ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
}

std::string readFileText(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) return "";
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

} // namespace

WebUiServer::WebUiServer(DesktopConfig& config, LocalDnsServer& dnsServer)
    : config_(config), dnsServer_(dnsServer) {
    if (config_.selectedAdapter.empty()) {
        auto adapters = WindowsSystem::listNetworkAdapters();
        if (!adapters.empty()) {
            config_.selectedAdapter = adapters.front().alias;
        }
    }
    reloadCoreRules();
}

WebUiServer::~WebUiServer() {
    stop();
}

bool WebUiServer::start() {
    if (running_.load()) return true;

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;
    BOOL reuse = TRUE;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(kPort);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR || listen(s, 16) == SOCKET_ERROR) {
        closesocket(s);
        return false;
    }

    listenSock_.store(static_cast<uintptr_t>(s));
    running_.store(true);
    acceptThread_ = std::thread([this]() { acceptLoop(); });
    return true;
}

void WebUiServer::stop() {
    if (!running_.exchange(false)) return;
    const uintptr_t kInvalid = static_cast<uintptr_t>(INVALID_SOCKET);
    uintptr_t s = listenSock_.exchange(kInvalid);
    if (s != kInvalid) closesocket(static_cast<SOCKET>(s));
    if (acceptThread_.joinable()) acceptThread_.join();
    std::unique_lock<std::mutex> lk(clientMtx_);
    clientCv_.wait(lk, [this]() { return activeClients_.load() == 0; });
}

void WebUiServer::acceptLoop() {
    SOCKET ls = static_cast<SOCKET>(listenSock_.load());
    while (running_.load()) {
        SOCKET c = accept(ls, nullptr, nullptr);
        if (c == INVALID_SOCKET) {
            if (!running_.load()) break;
            continue;
        }
        activeClients_.fetch_add(1);
        std::thread([this, c]() {
            struct ClientGuard {
                WebUiServer* self;
                ~ClientGuard() {
                    if (self->activeClients_.fetch_sub(1) == 1) {
                        std::lock_guard<std::mutex> lk(self->clientMtx_);
                        self->clientCv_.notify_all();
                    }
                }
            } guard{this};
            handleClient(static_cast<uintptr_t>(c));
        }).detach();
    }
}

void WebUiServer::handleClient(uintptr_t clientSock) {
    SOCKET s = static_cast<SOCKET>(clientSock);
    DWORD tv = 5000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));

    std::string raw;
    char buf[4096];
    size_t headerEnd = std::string::npos;
    size_t contentLen = 0;

    while (raw.size() < 2u * 1024u * 1024u) {
        int r = recv(s, buf, sizeof(buf), 0);
        if (r <= 0) break;
        raw.append(buf, static_cast<size_t>(r));
        if (headerEnd == std::string::npos) {
            headerEnd = raw.find("\r\n\r\n");
            if (headerEnd != std::string::npos) {
                std::string hdr = raw.substr(0, headerEnd);
                size_t cl = hdr.find("Content-Length:");
                if (cl == std::string::npos) cl = hdr.find("content-length:");
                if (cl != std::string::npos) {
                    contentLen = static_cast<size_t>(std::strtoul(hdr.c_str() + cl + 15, nullptr, 10));
                }
            }
        }
        if (headerEnd != std::string::npos && raw.size() >= headerEnd + 4 + contentLen) {
            break;
        }
    }

    if (headerEnd == std::string::npos) {
        closesocket(s);
        return;
    }

    std::istringstream reqLine(raw.substr(0, raw.find("\r\n")));
    std::string method, path;
    reqLine >> method >> path;
    std::string body = raw.substr(headerEnd + 4);

    std::string contentType = "application/json; charset=utf-8";
    std::string respBody = routeRequest(method, path, body, contentType);

    std::ostringstream resp;
    resp << "HTTP/1.1 200 OK\r\n"
         << "Content-Type: " << contentType << "\r\n"
         << "Content-Length: " << respBody.size() << "\r\n"
         << "Cache-Control: no-store\r\n"
         << "Connection: close\r\n\r\n"
         << respBody;
    std::string out = resp.str();
    send(s, out.data(), static_cast<int>(out.size()), 0);
    closesocket(s);
}

std::string WebUiServer::loadExtraRules(const std::string& subDir, const std::vector<ListSource>& sources) {
    std::string dir = dataDirectoryPath() + "\\" + subDir;
    CreateDirectoryA(dir.c_str(), nullptr);
    std::string combined;
    for (const auto& src : sources) {
        if (!src.enabled) continue;
        std::string txt = readFileText(dir + "\\" + src.id + ".txt");
        if (!txt.empty()) {
            combined.append("\n");
            combined.append(txt);
        }
    }
    return combined;
}

void WebUiServer::reloadCoreRules() {
    std::string extraAi = loadExtraRules("ai_categories", config_.aiCategories);
    std::string extraAd = loadExtraRules("adblock_lists", config_.adBlockLists);
    dnsServer_.applyConfig(config_, extraAi, extraAd);
}

void WebUiServer::startProtection() {
    std::lock_guard<std::mutex> lock(stateMutex_);
    reloadCoreRules();
    std::string err;
    if (!dnsServer_.start(err)) {
        dnsServer_.logEvent("✗ " + err);
        return;
    }
    std::string logMsg;
    if (WindowsSystem::applyLocalDnsToAdapter(config_.selectedAdapter, dnsServer_.isIpv6Listening(), logMsg)) {
        dnsServer_.logEvent("✓ " + logMsg);
    } else {
        dnsServer_.logEvent("! " + logMsg);
    }
    if (config_.disableBrowserDoh) {
        WindowsSystem::setBrowserDohDisabled(true, logMsg);
        dnsServer_.logEvent(logMsg);
    }
    if (config_.blockQuicFirewall) {
        WindowsSystem::setQuicFirewallBlocked(true, logMsg);
        dnsServer_.logEvent(logMsg);
    }
}

void WebUiServer::stopProtection() {
    std::lock_guard<std::mutex> lock(stateMutex_);
    std::string logMsg;
    dnsServer_.stop();
    WindowsSystem::restoreAdapterDns(config_.selectedAdapter, logMsg);
    dnsServer_.logEvent(logMsg);
    if (config_.blockQuicFirewall) {
        WindowsSystem::setQuicFirewallBlocked(false, logMsg);
        dnsServer_.logEvent(logMsg);
    }
}

std::string WebUiServer::buildStateJson(bool includeLogs) {
    auto stats = dnsServer_.getStats();
    auto adapters = WindowsSystem::listNetworkAdapters();
    auto events = dnsServer_.getEvents(80);

    std::ostringstream oss;
    oss << "{\"isAdmin\":" << (WindowsSystem::isRunningAsAdmin() ? "true" : "false")
        << ",\"running\":" << (dnsServer_.isRunning() ? "true" : "false")
        << ",\"ipv6\":" << (dnsServer_.isIpv6Listening() ? "true" : "false")
        << ",\"browserDohDisabled\":" << (WindowsSystem::isBrowserDohDisabledByPolicy() ? "true" : "false")
        << ",\"config\":" << configToJson(config_)
        << ",\"stats\":{\"totalQueries\":" << stats.totalQueries
        << ",\"adsBlocked\":" << stats.adsBlocked
        << ",\"aiRouted\":" << stats.aiRouted
        << ",\"antiLeakBlocked\":" << stats.antiLeakBlocked
        << ",\"cacheHits\":" << stats.cacheHits
        << ",\"domainCount\":" << stats.domainCount
        << ",\"aiDomainCount\":" << stats.aiDomainCount
        << ",\"memoryBytes\":" << stats.memoryBytes
        << ",\"cacheEntries\":" << stats.cacheEntries << "}"
        << ",\"aiUpstreams\":[";
    const auto& ai = DesktopConfig::aiUpstreams();
    for (size_t i = 0; i < ai.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "{\"id\":\"" << jsonEscape(ai[i].id) << "\",\"name\":\"" << jsonEscape(ai[i].name)
            << "\",\"endpoint\":\"" << jsonEscape(ai[i].endpoint) << "\"}";
    }
    oss << "],\"defaultUpstreams\":[";
    const auto& df = DesktopConfig::defaultUpstreams();
    for (size_t i = 0; i < df.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "{\"id\":\"" << jsonEscape(df[i].id) << "\",\"name\":\"" << jsonEscape(df[i].name) << "\"}";
    }
    oss << "],\"adapters\":[";
    for (size_t i = 0; i < adapters.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "{\"alias\":\"" << jsonEscape(adapters[i].alias)
            << "\",\"description\":\"" << jsonEscape(adapters[i].description) << "\"}";
    }
    oss << "],\"events\":[";
    for (size_t i = 0; i < events.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << jsonEscape(events[i]) << "\"";
    }
    oss << "],\"logs\":[";
    if (includeLogs && config_.loggingEnabled) {
        auto logs = dnsServer_.getRecentLogs(80);
        for (size_t i = 0; i < logs.size(); ++i) {
            if (i > 0) oss << ",";
            oss << "{\"domain\":\"" << jsonEscape(logs[i].domain)
                << "\",\"qtypeLabel\":\"" << qtypeLabel(logs[i].qtype)
                << "\",\"actionLabel\":\"" << actionLabel(logs[i].action) << "\"}";
        }
    }
    oss << "]}";
    return oss.str();
}

std::string WebUiServer::routeRequest(const std::string& /*method*/,
                                      const std::string& path,
                                      const std::string& body,
                                      std::string& outContentType) {
    if (path == "/" || path == "/index.html") {
        outContentType = "text/html; charset=utf-8";
        return embeddedUiHtml();
    }

    if (path.rfind("/api/state", 0) == 0) {
        bool inc = (path.find("includeLogs=1") != std::string::npos);
        std::lock_guard<std::mutex> lock(stateMutex_);
        return buildStateJson(inc);
    }

    if (path == "/api/start") {
        startProtection();
        return dnsServer_.isRunning()
            ? "{\"ok\":true,\"message\":\"Защита DNS включена\"}"
            : "{\"ok\":false,\"message\":\"Ошибка запуска (нужны права Администратора)\"}";
    }

    if (path == "/api/stop") {
        stopProtection();
        return "{\"ok\":true,\"message\":\"Защита DNS остановлена, DNS сброшен\"}";
    }

    if (path == "/api/flags") {
        std::lock_guard<std::mutex> lock(stateMutex_);
        jsonExtractString(body, "selectedAdapter", config_.selectedAdapter);
        jsonExtractBool(body, "adBlockEnabled", config_.adBlockEnabled);
        jsonExtractBool(body, "aiSplitEnabled", config_.aiSplitEnabled);
        jsonExtractBool(body, "antiLeakEnabled", config_.antiLeakEnabled);
        jsonExtractBool(body, "tlsFragmentEnabled", config_.tlsFragmentEnabled);
        jsonExtractBool(body, "verifyTlsCert", config_.verifyTlsCert);
        jsonExtractBool(body, "blockQuicFirewall", config_.blockQuicFirewall);
        jsonExtractBool(body, "disableBrowserDoh", config_.disableBrowserDoh);
        jsonExtractBool(body, "autostart", config_.autostart);
        jsonExtractBool(body, "minimizeToTray", config_.minimizeToTray);
        jsonExtractBool(body, "loggingEnabled", config_.loggingEnabled);
        jsonExtractBool(body, "warpEnabled", config_.warpEnabled);
        jsonExtractString(body, "warpRoutingMode", config_.warpRoutingMode);
        WindowsSystem::setAutostart(config_.autostart);
        saveConfigToDisk(config_);
        reloadCoreRules();
        return "{\"ok\":true}";
    }

    if (path == "/api/upstream") {
        std::lock_guard<std::mutex> lock(stateMutex_);
        std::string kind, id;
        jsonExtractString(body, "kind", kind);
        jsonExtractString(body, "id", id);
        if (kind == "ai") config_.aiUpstreamId = id;
        else if (kind == "def") config_.defaultUpstreamId = id;
        saveConfigToDisk(config_);
        reloadCoreRules();
        return "{\"ok\":true}";
    }

    if (path == "/api/lists") {
        std::lock_guard<std::mutex> lock(stateMutex_);
        std::string s;
        if (jsonExtractString(body, "aiDomains", s)) config_.aiDomains = splitLines(s);
        if (jsonExtractString(body, "whitelistDomains", s)) config_.whitelistDomains = splitLines(s);
        if (jsonExtractString(body, "customAdBlockRules", s)) config_.customAdBlockRules = splitLines(s);
        saveConfigToDisk(config_);
        reloadCoreRules();
        return "{\"ok\":true}";
    }

    if (path == "/api/toggle_ai_cat" || path == "/api/toggle_ad_list") {
        std::lock_guard<std::mutex> lock(stateMutex_);
        std::string id; bool en = false;
        jsonExtractString(body, "id", id);
        jsonExtractBool(body, "enabled", en);
        auto& vec = (path == "/api/toggle_ai_cat") ? config_.aiCategories : config_.adBlockLists;
        for (auto& src : vec) if (src.id == id) src.enabled = en;
        saveConfigToDisk(config_);
        reloadCoreRules();
        return "{\"ok\":true}";
    }

    if (path == "/api/update_ai_categories" || path == "/api/update_ad_lists") {
        bool isAi = (path == "/api/update_ai_categories");
        std::string subDir = isAi ? "ai_categories" : "adblock_lists";
        std::string dir = dataDirectoryPath() + "\\" + subDir;
        CreateDirectoryA(dir.c_str(), nullptr);
        std::vector<ListSource> copy;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            copy = isAi ? config_.aiCategories : config_.adBlockLists;
        }
        int total = 0;
        for (const auto& src : copy) {
            if (!src.enabled) continue;
            std::string txt;
            if (WindowsSystem::downloadHttpsText(src.url, txt)) {
                writeFileText(dir + "\\" + src.id + ".txt", txt);
                total += static_cast<int>(splitLines(txt).size());
            }
        }
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            reloadCoreRules();
        }
        dnsServer_.logEvent((isAi ? "✓ AI categories updated: " : "✓ AdBlock lists updated: ") + std::to_string(total));
        return "{\"ok\":true,\"count\":" + std::to_string(total) + "}";
    }

    if (path == "/api/ping") {
        DesktopConfig c;
        { std::lock_guard<std::mutex> lock(stateMutex_); c = config_; }
        std::vector<DnsUpstream> targets = DesktopConfig::aiUpstreams();
        for (const auto& u : DesktopConfig::defaultUpstreams()) {
            if (u.protocol != "system") targets.push_back(u);
        }
        std::vector<std::future<std::pair<std::string, long long>>> futs;
        for (const auto& u : targets) {
            futs.push_back(std::async(std::launch::async, [u, c]() {
                return std::make_pair(u.id, DnsTransport::pingServer(u, c.verifyTlsCert, c.tlsFragmentEnabled, c.tlsFragmentSize));
            }));
        }
        std::ostringstream oss;
        oss << "{\"latencies\":{";
        for (size_t i = 0; i < futs.size(); ++i) {
            auto kv = futs[i].get();
            if (i > 0) oss << ",";
            oss << "\"" << jsonEscape(kv.first) << "\":" << kv.second;
        }
        oss << "}}";
        return oss.str();
    }

    if (path == "/api/diagnose") {
        DesktopConfig c;
        { std::lock_guard<std::mutex> lock(stateMutex_); c = config_; }
        auto res = DnsTransport::diagnose(c.activeAiUpstream(), c.verifyTlsCert, c.tlsFragmentEnabled, c.tlsFragmentSize);
        dnsServer_.logEvent((res.ok ? "✓ " : "✗ ") + res.message);
        return std::string("{\"ok\":") + (res.ok ? "true" : "false") + ",\"message\":\"" + jsonEscape(res.message) + "\"}";
    }

    if (path == "/api/test_ports") {
        DesktopConfig c;
        { std::lock_guard<std::mutex> lock(stateMutex_); c = config_; }
        auto results = DnsTransport::testPorts(c.activeAiUpstream());
        std::ostringstream line;
        line << "▶ Port test: ";
        for (size_t i = 0; i < results.size(); ++i) {
            if (i > 0) line << " | ";
            line << ":" << results[i].port << " " << (results[i].reachable ? "OK" : "FAIL")
                 << " (" << results[i].latencyMs << "ms)";
        }
        dnsServer_.logEvent(line.str());
        return "{\"ok\":true}";
    }

    if (path == "/api/clear_cache") { dnsServer_.clearCache(); return "{\"ok\":true}"; }
    if (path == "/api/clear_logs") { dnsServer_.clearLogs(); return "{\"ok\":true}"; }
    if (path == "/api/clear_events") { dnsServer_.clearEvents(); return "{\"ok\":true}"; }

    if (path == "/api/restore_browser_doh") {
        std::string msg;
        WindowsSystem::setBrowserDohDisabled(false, msg);
        dnsServer_.logEvent(msg);
        return "{\"ok\":true,\"message\":\"" + jsonEscape(msg) + "\"}";
    }

    if (path == "/api/save_events") {
        std::string outPath = dataDirectoryPath() + "\\veildns-log.txt";
        bool ok = WindowsSystem::saveTextFile(outPath, dnsServer_.exportEventsText());
        return std::string("{\"ok\":") + (ok ? "true" : "false") + ",\"message\":\"Сохранено: " + jsonEscape(outPath) + "\"}";
    }

    if (path == "/api/quick_rule") {
        std::lock_guard<std::mutex> lock(stateMutex_);
        int listType = 0; std::string dom;
        jsonExtractInt(body, "listType", listType);
        jsonExtractString(body, "domain", dom);
        if (!dom.empty()) {
            dnsServer_.addQuickRule(listType, dom);
            if (listType == 0) config_.whitelistDomains.push_back(dom);
            else if (listType == 1) config_.aiDomains.push_back(dom);
            else if (listType == 2) config_.customAdBlockRules.push_back(dom);
            saveConfigToDisk(config_);
        }
        return "{\"ok\":true}";
    }

    if (path == "/api/warp/status") {
        veildns::desktop::DesktopWarpCredentials creds;
        bool hasCreds = veildns::desktop::WarpDesktop::loadCredentialsDpapi(creds);
        bool wintun = veildns::desktop::WarpDesktop::isWintunAvailable();
        std::ostringstream oss;
        oss << "{\"ok\":true,\"enabled\":" << (config_.warpEnabled ? "true" : "false")
            << ",\"mode\":\"" << jsonEscape(config_.warpRoutingMode) << "\""
            << ",\"mtu\":" << config_.warpMtu
            << ",\"registered\":" << (hasCreds ? "true" : "false")
            << ",\"wintun\":" << (wintun ? "true" : "false")
            << ",\"endpoint\":\"" << jsonEscape(creds.endpointHost) << ":" << creds.endpointPort << "\"}";
        return oss.str();
    }

    if (path == "/api/warp/regenerate") {
        veildns::desktop::DesktopWarpCredentials creds;
        std::string err;
        if (!veildns::desktop::WarpDesktop::registerNewAccount(creds, err)) {
            return std::string("{\"ok\":false,\"message\":\"") + jsonEscape(err) + "\"}";
        }
        std::string colo = veildns::desktop::WarpDesktop::fetchNearestColo();
        std::ostringstream oss;
        oss << "{\"ok\":true,\"endpoint\":\"" << jsonEscape(creds.endpointHost) << ":" << creds.endpointPort
            << "\",\"colo\":\"" << jsonEscape(colo) << "\",\"ipv4\":\"" << jsonEscape(creds.assignedIpv4) << "\"}";
        return oss.str();
    }

    if (path == "/api/copy_config") {
        std::lock_guard<std::mutex> lock(stateMutex_);
        WindowsSystem::copyTextToClipboard(configToBase64(config_));
        return "{\"ok\":true}";
    }

    if (path == "/api/paste_config") {
        std::string raw = WindowsSystem::readTextFromClipboard();
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (configDecodeAny(raw, config_)) {
            saveConfigToDisk(config_);
            reloadCoreRules();
            return "{\"ok\":true}";
        }
        return "{\"ok\":false}";
    }

    return "{\"error\":\"not found\"}";
}

} // namespace desktop
