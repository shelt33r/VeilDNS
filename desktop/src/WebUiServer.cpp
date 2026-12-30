#include "WebUiServer.hpp"
#include "DnsCore/IpRouteTable.hpp"
#include "DnsTransport.hpp"
#include "EmbeddedUi.hpp"
#include "WarpDesktop.hpp"
#include "WindowsSystem.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <cctype>
#include <chrono>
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
        case veildns::RouteAction::BlockRebind: return "REBIND";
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

std::string normalizeDomainToken(std::string s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == ' ' || s.back() == '\t' || s.back() == '.')) s.pop_back();
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) ++start;
    s = s.substr(start);
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

bool removeDomainFromVec(std::vector<std::string>& vec, const std::string& normDom) {
    const size_t before = vec.size();
    vec.erase(std::remove_if(vec.begin(), vec.end(), [&](const std::string& item) {
                  return normalizeDomainToken(item) == normDom;
              }),
              vec.end());
    return vec.size() != before;
}

size_t countDomainInVec(const std::vector<std::string>& vec, const std::string& normDom) {
    size_t cnt = 0;
    for (const auto& item : vec) {
        if (normalizeDomainToken(item) == normDom) ++cnt;
    }
    return cnt;
}

std::string stringArrayToJson(const std::vector<std::string>& vec) {
    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < vec.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << jsonEscape(vec[i]) << "\"";
    }
    oss << "]";
    return oss.str();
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
    dnsServer_.setAiResolvedCallback([this](const std::string& domain, const uint32_t* ips, size_t count, uint32_t ttl) {
        if (veildns::IpRouteTable::isExcludedDomesticDomain(domain)) return;
        for (size_t i = 0; i < count; ++i) {
            warpTunnel_.addSplitRoute(ips[i], ttl);
        }
    });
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
    clientCv_.wait_for(lk, std::chrono::seconds(2), [this]() { return activeClients_.load() == 0; });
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
    constexpr size_t kMaxReqSize = 2u * 1024u * 1024u;

    while (raw.size() < kMaxReqSize) {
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
                    if (contentLen > kMaxReqSize) contentLen = kMaxReqSize;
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

    // Basic CSRF guard: if a browser sends an Origin header to /api/*, require localhost/127.0.0.1
    if (path.rfind("/api/", 0) == 0) {
        std::string hdrLower = raw.substr(0, headerEnd);
        for (char& c : hdrLower) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        size_t oPos = hdrLower.find("\norigin:");
        if (oPos != std::string::npos) {
            size_t oEnd = hdrLower.find("\r\n", oPos + 1);
            std::string origin = hdrLower.substr(oPos + 8, (oEnd == std::string::npos ? hdrLower.size() : oEnd) - (oPos + 8));
            if (origin.find("127.0.0.1") == std::string::npos && origin.find("localhost") == std::string::npos) {
                const char* forbid = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(s, forbid, static_cast<int>(std::strlen(forbid)), 0);
                closesocket(s);
                return;
            }
        }
    }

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
    size_t sentTotal = 0;
    while (sentTotal < out.size()) {
        int n = send(s, out.data() + sentTotal, static_cast<int>(out.size() - sentTotal), 0);
        if (n <= 0) break;
        sentTotal += static_cast<size_t>(n);
    }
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

void WebUiServer::syncWarpTunnelLocked() {
    if (dnsServer_.isRunning() && config_.warpEnabled) {
        auto st = warpTunnel_.status();
        const bool isFull = (config_.warpRoutingMode == "full" || config_.warpRoutingMode == "global" || config_.warpRoutingMode == "warp_only");
        const std::string targetMode = isFull
            ? (config_.warpRoutingMode == "warp_only" ? "warp_only" : "global")
            : "split";
        if (st.running && st.routingMode != targetMode) {
            warpTunnel_.stop();
            st.running = false;
        }
        if (!st.running) {
            std::string err;
            if (warpTunnel_.start(targetMode, config_.warpMtu, err)) {
                if (targetMode == "split") {
                    dnsServer_.clearCache();
                }
                dnsServer_.logEvent("✓ WARP tunnel started (" + targetMode + ", MTU " + std::to_string(config_.warpMtu) + ")");
            } else {
                dnsServer_.logEvent("✗ WARP error: " + err);
            }
        }
    } else if (warpTunnel_.isRunning()) {
        warpTunnel_.stop();
        dnsServer_.logEvent("i WARP tunnel stopped");
    }
}

void WebUiServer::startProtection() {
    std::string err;
    (void)startProtection(err);
}

bool WebUiServer::startProtection(std::string& outError) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    reloadCoreRules();
    // Ensure selected adapter is actually up; fall back to the first active adapter if stale.
    auto adapters = WindowsSystem::listNetworkAdapters();
    if (!adapters.empty()) {
        bool foundUp = false;
        for (const auto& a : adapters) {
            if (a.alias == config_.selectedAdapter) {
                foundUp = true;
                break;
            }
        }
        if (!foundUp) {
            const std::string prev = config_.selectedAdapter;
            config_.selectedAdapter = adapters.front().alias;
            saveConfigToDisk(config_);
            if (!prev.empty()) {
                dnsServer_.logEvent("i Adapter '" + prev + "' is down, switched to '" + config_.selectedAdapter + "'");
            }
        }
    }
    if (!dnsServer_.start(outError)) {
        dnsServer_.logEvent("✗ " + outError);
        return false;
    }
    std::string logMsg;
    if (WindowsSystem::applyLocalDnsToAdapter(config_.selectedAdapter, dnsServer_.listenIpv4(), dnsServer_.isIpv6Listening(), logMsg)) {
        dnsServer_.logEvent("✓ " + logMsg);
    } else {
        dnsServer_.logEvent("! " + logMsg);
    }
    if (config_.disableBrowserDoh) {
        WindowsSystem::setBrowserDohDisabled(true, logMsg);
        dnsServer_.logEvent(logMsg);
    }
    if (config_.blockWebRtcLeak) {
        WindowsSystem::setWebRtcLeakProtected(true, logMsg);
        dnsServer_.logEvent(logMsg);
    }
    if (config_.blockQuicFirewall) {
        WindowsSystem::setQuicFirewallBlocked(true, logMsg);
        dnsServer_.logEvent(logMsg);
    }
    syncWarpTunnelLocked();
    return true;
}

void WebUiServer::stopProtection() {
    std::lock_guard<std::mutex> lock(stateMutex_);
    if (warpTunnel_.isRunning()) {
        warpTunnel_.stop();
        dnsServer_.logEvent("i WARP tunnel stopped");
    }
    std::string logMsg;
    dnsServer_.stop();
    WindowsSystem::restoreAdapterDns(config_.selectedAdapter, logMsg);
    dnsServer_.logEvent(logMsg);
    if (config_.blockQuicFirewall) {
        WindowsSystem::setQuicFirewallBlocked(false, logMsg);
        dnsServer_.logEvent(logMsg);
    }
}

std::string WebUiServer::buildWarpStatusJson() const {
    static bool s_wintunChecked = false;
    static bool s_wintunCached = false;
    if (!s_wintunChecked) {
        s_wintunCached = veildns::desktop::WarpDesktop::isWintunAvailable();
        s_wintunChecked = true;
    }
    // Zero-overhead when WARP is disabled: avoid DPAPI disk reads on every UI poll
    veildns::desktop::DesktopWarpCredentials creds;
    const bool hasCreds = config_.warpEnabled
        ? veildns::desktop::WarpDesktop::loadCredentialsDpapi(creds)
        : false;
    const bool wintun = s_wintunCached;
    const auto st = warpTunnel_.status();
    const std::string ep = !st.endpoint.empty() ? st.endpoint : (creds.endpointHost + ":" + std::to_string(creds.endpointPort));
    const std::string ipv4 = !st.assignedIpv4.empty() ? st.assignedIpv4 : creds.assignedIpv4;
    std::ostringstream oss;
    oss << "{\"ok\":true,\"enabled\":" << (config_.warpEnabled ? "true" : "false")
        << ",\"running\":" << (st.running ? "true" : "false")
        << ",\"connected\":" << (st.connected ? "true" : "false")
        << ",\"mode\":\"" << jsonEscape(config_.warpRoutingMode) << "\""
        << ",\"provider\":\"" << jsonEscape(config_.wgProvider) << "\""
        << ",\"mtu\":" << config_.warpMtu
        << ",\"registered\":" << (hasCreds ? "true" : "false")
        << ",\"wintun\":" << (wintun ? "true" : "false")
        << ",\"endpoint\":\"" << jsonEscape(ep) << "\""
        << ",\"assignedIpv4\":\"" << jsonEscape(ipv4) << "\""
        << ",\"txBytes\":" << st.txBytes
        << ",\"rxBytes\":" << st.rxBytes
        << ",\"splitRoutes\":" << st.splitRouteCount
        << ",\"lastError\":\"" << jsonEscape(st.lastError) << "\"}";
    return oss.str();
}

std::string WebUiServer::buildStateJson(bool includeLogs) {
    auto stats = dnsServer_.getStats();
    // Cache adapter enumeration for 10 seconds to reduce polling overhead
    static std::vector<NetworkAdapterInfo> s_cachedAdapters;
    static auto s_lastAdapterScan = std::chrono::steady_clock::time_point{};
    const auto nowSteady = std::chrono::steady_clock::now();
    if (s_cachedAdapters.empty() ||
        std::chrono::duration_cast<std::chrono::seconds>(nowSteady - s_lastAdapterScan).count() >= 10) {
        s_cachedAdapters = WindowsSystem::listNetworkAdapters();
        s_lastAdapterScan = nowSteady;
    }
    const auto& adapters = s_cachedAdapters;
    auto events = dnsServer_.getEvents(80);
    const std::string aiUpdated = readFileText(dataDirectoryPath() + "\\ai_categories\\last_updated.txt");

    std::ostringstream oss;
    oss << "{\"isAdmin\":" << (WindowsSystem::isRunningAsAdmin() ? "true" : "false")
        << ",\"running\":" << (dnsServer_.isRunning() ? "true" : "false")
        << ",\"listenIpv4\":\"" << jsonEscape(dnsServer_.listenIpv4()) << "\""
        << ",\"ipv6\":" << (dnsServer_.isIpv6Listening() ? "true" : "false")
        << ",\"browserDohDisabled\":" << (WindowsSystem::isBrowserDohDisabledByPolicy() ? "true" : "false")
        << ",\"webRtcProtected\":" << (WindowsSystem::isWebRtcLeakProtectedByPolicy() ? "true" : "false")
        << ",\"aiLastUpdated\":\"" << jsonEscape(aiUpdated) << "\""
        << ",\"config\":" << configToJson(config_)
        << ",\"warp\":" << buildWarpStatusJson()
        << ",\"stats\":{\"totalQueries\":" << stats.totalQueries
        << ",\"adsBlocked\":" << stats.adsBlocked
        << ",\"aiRouted\":" << stats.aiRouted
        << ",\"antiLeakBlocked\":" << stats.antiLeakBlocked
        << ",\"rebindBlocked\":" << stats.rebindBlocked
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
        std::string err;
        const bool started = startProtection(err);
        const bool isEn = (config_.language == "en");
        if (started && dnsServer_.isRunning()) {
            return isEn ? "{\"ok\":true,\"message\":\"DNS protection enabled\"}"
                        : "{\"ok\":true,\"message\":\"Защита DNS включена\"}";
        }
        const std::string msg = !err.empty()
            ? err
            : (isEn ? "Failed to start (Administrator rights required)"
                    : "Ошибка запуска (нужны права Администратора)");
        return "{\"ok\":false,\"message\":\"" + jsonEscape(msg) + "\"}";
    }

    if (path == "/api/stop") {
        stopProtection();
        const bool isEn = (config_.language == "en");
        return isEn ? "{\"ok\":true,\"message\":\"DNS protection stopped, DNS restored\"}"
                    : "{\"ok\":true,\"message\":\"Защита DNS остановлена, DNS сброшен\"}";
    }

    if (path == "/api/flags") {
        std::lock_guard<std::mutex> lock(stateMutex_);
        const std::string oldAdapter = config_.selectedAdapter;
        const bool oldAutostart = config_.autostart;
        const bool oldWarpEnabled = config_.warpEnabled;
        const std::string oldWarpMode = config_.warpRoutingMode;
        const bool oldBlockQuic = config_.blockQuicFirewall;
        const bool oldDisableDoh = config_.disableBrowserDoh;
        const bool oldBlockWebRtc = config_.blockWebRtcLeak;
        const std::string oldWgProvider = config_.wgProvider;

        jsonExtractString(body, "selectedAdapter", config_.selectedAdapter);
        jsonExtractBool(body, "adBlockEnabled", config_.adBlockEnabled);
        jsonExtractBool(body, "aiSplitEnabled", config_.aiSplitEnabled);
        jsonExtractBool(body, "antiLeakEnabled", config_.antiLeakEnabled);
        jsonExtractBool(body, "tlsFragmentEnabled", config_.tlsFragmentEnabled);
        jsonExtractBool(body, "verifyTlsCert", config_.verifyTlsCert);
        jsonExtractBool(body, "blockQuicFirewall", config_.blockQuicFirewall);
        jsonExtractBool(body, "disableBrowserDoh", config_.disableBrowserDoh);
        jsonExtractBool(body, "blockWebRtcLeak", config_.blockWebRtcLeak);
        jsonExtractBool(body, "dnsRebindingProtection", config_.dnsRebindingProtection);
        jsonExtractBool(body, "autostart", config_.autostart);
        jsonExtractBool(body, "minimizeToTray", config_.minimizeToTray);
        jsonExtractBool(body, "loggingEnabled", config_.loggingEnabled);
        jsonExtractString(body, "language", config_.language);
        config_.language = (config_.language == "en") ? "en" : "ru";
        jsonExtractBool(body, "warpEnabled", config_.warpEnabled);
        jsonExtractString(body, "wgProvider", config_.wgProvider);
        if (config_.wgProvider != "custom") config_.wgProvider = "warp";
        jsonExtractString(body, "warpRoutingMode", config_.warpRoutingMode);
        if (config_.warpRoutingMode == "full") config_.warpRoutingMode = "global";
        if (config_.warpRoutingMode != "global" && config_.warpRoutingMode != "warp_only") {
            config_.warpRoutingMode = "split";
        }
        if (dnsServer_.isRunning() && oldAdapter != config_.selectedAdapter) {
            std::string dnsLog;
            if (!oldAdapter.empty()) {
                WindowsSystem::restoreAdapterDns(oldAdapter, dnsLog);
                dnsServer_.logEvent(dnsLog);
            }
            if (WindowsSystem::applyLocalDnsToAdapter(config_.selectedAdapter, dnsServer_.listenIpv4(), dnsServer_.isIpv6Listening(), dnsLog)) {
                dnsServer_.logEvent("✓ " + dnsLog);
            } else {
                dnsServer_.logEvent("! " + dnsLog);
            }
        }
        if (oldAutostart != config_.autostart) {
            WindowsSystem::setAutostart(config_.autostart);
        }
        if (dnsServer_.isRunning() && oldBlockQuic != config_.blockQuicFirewall) {
            std::string fwLog;
            WindowsSystem::setQuicFirewallBlocked(config_.blockQuicFirewall, fwLog);
            dnsServer_.logEvent(fwLog);
        }
        if (oldDisableDoh != config_.disableBrowserDoh) {
            std::string dohLog;
            WindowsSystem::setBrowserDohDisabled(config_.disableBrowserDoh, dohLog);
            dnsServer_.logEvent(dohLog);
        }
        if (oldBlockWebRtc != config_.blockWebRtcLeak) {
            std::string rtcLog;
            WindowsSystem::setWebRtcLeakProtected(config_.blockWebRtcLeak, rtcLog);
            dnsServer_.logEvent(rtcLog);
        }
        saveConfigToDisk(config_);
        reloadCoreRules();
        if (oldWarpEnabled != config_.warpEnabled ||
            oldWarpMode != config_.warpRoutingMode ||
            oldWgProvider != config_.wgProvider) {
            syncWarpTunnelLocked();
        }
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
        std::string updatedStamp;
        if (isAi) {
            SYSTEMTIME st{};
            GetLocalTime(&st);
            char stampBuf[32] = {};
            std::snprintf(stampBuf, sizeof(stampBuf), "%04u-%02u-%02u %02u:%02u",
                          st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
            updatedStamp = stampBuf;
            writeFileText(dir + "\\last_updated.txt", updatedStamp);
        }
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            reloadCoreRules();
        }
        dnsServer_.logEvent((isAi ? "✓ AI categories updated: " : "✓ AdBlock lists updated: ") + std::to_string(total));
        return "{\"ok\":true,\"count\":" + std::to_string(total) +
               (isAi ? (",\"aiLastUpdated\":\"" + jsonEscape(updatedStamp) + "\"") : "") + "}";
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
        const std::string normDom = normalizeDomainToken(dom);
        std::string status = "invalid";
        if (!normDom.empty() && listType >= 0 && listType <= 2) {
            auto* target = (listType == 0) ? &config_.whitelistDomains
                         : (listType == 1) ? &config_.aiDomains
                                           : &config_.customAdBlockRules;
            const size_t targetCount = countDomainInVec(*target, normDom);
            bool removedOther = false;
            if (listType != 0) removedOther |= removeDomainFromVec(config_.whitelistDomains, normDom);
            if (listType != 1) removedOther |= removeDomainFromVec(config_.aiDomains, normDom);
            if (listType != 2) removedOther |= removeDomainFromVec(config_.customAdBlockRules, normDom);

            if (targetCount > 0 && !removedOther) {
                if (targetCount > 1) {
                    removeDomainFromVec(*target, normDom);
                    target->push_back(normDom);
                    saveConfigToDisk(config_);
                }
                status = "exists";
            } else {
                if (targetCount > 1) {
                    removeDomainFromVec(*target, normDom);
                    target->push_back(normDom);
                } else if (targetCount == 0) {
                    target->push_back(normDom);
                }
                saveConfigToDisk(config_);
                if (removedOther) {
                    reloadCoreRules();
                    status = "moved";
                } else {
                    dnsServer_.addQuickRule(listType, normDom);
                    status = "added";
                }
            }
        }
        std::ostringstream oss;
        oss << "{\"ok\":" << (status != "invalid" ? "true" : "false")
            << ",\"status\":\"" << status << "\""
            << ",\"listType\":" << listType
            << ",\"whitelistDomains\":" << stringArrayToJson(config_.whitelistDomains)
            << ",\"aiDomains\":" << stringArrayToJson(config_.aiDomains)
            << ",\"customAdBlockRules\":" << stringArrayToJson(config_.customAdBlockRules)
            << "}";
        return oss.str();
    }

    if (path == "/api/warp/status") {
        std::lock_guard<std::mutex> lock(stateMutex_);
        return buildWarpStatusJson();
    }

    if (path == "/api/test_domain") {
        std::string dom;
        int qtype = 1;
        jsonExtractString(body, "domain", dom);
        jsonExtractInt(body, "qtype", qtype);
        std::string res = dnsServer_.testDomainRule(dom, static_cast<uint16_t>(qtype > 0 ? qtype : 1));
        return std::string("{\"ok\":true,\"domain\":\"") + jsonEscape(dom) + "\",\"result\":\"" + jsonEscape(res) + "\"}";
    }

    if (path == "/api/diagnostics") {
        std::lock_guard<std::mutex> lock(stateMutex_);
        DnsUpstream md = config_.activeDefaultUpstream();
        auto probes = DnsTransport::testPorts(md);
        bool reachable = false;
        long long latencyMs = -1;
        for (const auto& p : probes) {
            if (p.port == 443 && p.reachable) {
                reachable = true;
                latencyMs = p.latencyMs;
                break;
            }
        }
        const auto wSt = warpTunnel_.status();
        std::ostringstream oss;
        oss << "{\"ok\":true"
            << ",\"magicDnsReachable\":" << (reachable ? "true" : "false")
            << ",\"magicDnsLatencyMs\":" << latencyMs
            << ",\"dnsRunning\":" << (dnsServer_.isRunning() ? "true" : "false")
            << ",\"ipv6Listening\":" << (dnsServer_.isIpv6Listening() ? "true" : "false")
            << ",\"isAdmin\":" << (WindowsSystem::isRunningAsAdmin() ? "true" : "false")
            << ",\"warpEnabled\":" << (config_.warpEnabled ? "true" : "false")
            << ",\"warpRunning\":" << (wSt.running ? "true" : "false")
            << ",\"warpConnected\":" << (wSt.connected ? "true" : "false")
            << ",\"warpError\":\"" << jsonEscape(wSt.lastError) << "\"}";
        return oss.str();
    }

    if (path == "/api/warp/install_wintun") {
        std::string err;
        if (!veildns::desktop::WarpDesktop::installWintun(err)) {
            dnsServer_.logEvent("✗ Wintun install failed: " + err);
            return std::string("{\"ok\":false,\"message\":\"") + jsonEscape(err) + "\"}";
        }
        dnsServer_.logEvent("✓ wintun.dll installed");
        return "{\"ok\":true,\"message\":\"wintun.dll установлен\"}";
    }

    if (path == "/api/warp/import_conf") {
        std::string confText;
        jsonExtractString(body, "conf", confText);
        if (confText.empty()) {
            return "{\"ok\":false,\"message\":\"Empty WireGuard .conf\"}";
        }
        veildns::desktop::DesktopWarpCredentials creds;
        std::string err;
        if (!veildns::desktop::WarpDesktop::importCustomWireGuardConf(confText, creds, err)) {
            dnsServer_.logEvent("✗ WireGuard .conf import failed: " + err);
            return "{\"ok\":false,\"message\":\"" + jsonEscape(err) + "\"}";
        }
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            config_.wgProvider = "custom";
            config_.customWireGuard.privateKey = creds.privateKeyB64;
            config_.customWireGuard.publicKey = creds.peerPublicKeyB64;
            config_.customWireGuard.presharedKey = creds.presharedKeyB64;
            config_.customWireGuard.address = creds.assignedIpv4;
            config_.customWireGuard.endpoint = creds.endpointHost + ":" + std::to_string(creds.endpointPort);
            config_.customWireGuard.allowedIps = creds.allowedIps;
            config_.customWireGuard.mtu = creds.mtu;
            saveConfigToDisk(config_);
            if (warpTunnel_.isRunning()) {
                warpTunnel_.stop();
                syncWarpTunnelLocked();
            }
        }
        dnsServer_.logEvent("✓ Custom WireGuard config imported (" + creds.endpointHost + ":" + std::to_string(creds.endpointPort) + ")");
        return "{\"ok\":true,\"endpoint\":\"" + jsonEscape(creds.endpointHost) + ":" + std::to_string(creds.endpointPort)
             + "\",\"ipv4\":\"" + jsonEscape(creds.assignedIpv4) + "\",\"mtu\":" + std::to_string(creds.mtu) + "}";
    }

    if (path == "/api/warp/regenerate") {
        veildns::desktop::DesktopWarpCredentials creds;
        std::string err;
        if (!veildns::desktop::WarpDesktop::registerNewAccount(creds, err)) {
            dnsServer_.logEvent("✗ WARP keygen failed: " + err);
            return std::string("{\"ok\":false,\"message\":\"") + jsonEscape(err) + "\"}";
        }
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (warpTunnel_.isRunning()) {
                warpTunnel_.stop();
                syncWarpTunnelLocked();
            }
        }
        std::string colo = veildns::desktop::WarpDesktop::fetchNearestColo();
        dnsServer_.logEvent("✓ WARP keys updated (" + creds.endpointHost + (colo.empty() ? "" : ", " + colo) + ")");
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
