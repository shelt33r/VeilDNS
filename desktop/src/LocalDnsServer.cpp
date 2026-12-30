#include "LocalDnsServer.hpp"
#include "DnsTransport.hpp"
#include "DnsCore/PacketParser.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <iphlpapi.h>

#include <chrono>
#include <cstring>
#include <sstream>

namespace desktop {
namespace {

uint64_t nowEpochSec() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
}

std::string describePort53Owner(const char* ipv4Str) {
    ULONG size = 0;
    DWORD rc = GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (rc != ERROR_INSUFFICIENT_BUFFER || size == 0) {
        return "";
    }
    std::vector<uint8_t> buf(size);
    rc = GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
    if (rc != NO_ERROR) {
        return "";
    }
    in_addr targetAddr{};
    if (inet_pton(AF_INET, ipv4Str, &targetAddr) != 1) {
        return "";
    }
    const auto* table = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buf.data());
    const uint16_t port53Net = htons(53);
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        if (static_cast<uint16_t>(row.dwLocalPort & 0xFFFFu) != port53Net) {
            continue;
        }
        // Match either the specific loopback address or wildcard 0.0.0.0
        if (row.dwLocalAddr != 0 && row.dwLocalAddr != targetAddr.s_addr) {
            continue;
        }
        const DWORD pid = row.dwOwningPid;
        std::string procName = "unknown";
        HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hProc) {
            char exePath[MAX_PATH] = {};
            DWORD exeLen = MAX_PATH;
            if (QueryFullProcessImageNameA(hProc, 0, exePath, &exeLen) && exeLen > 0) {
                std::string full(exePath, exeLen);
                const size_t slash = full.find_last_of("\\/");
                procName = (slash == std::string::npos) ? full : full.substr(slash + 1);
            }
            CloseHandle(hProc);
        }
        return procName + " (PID " + std::to_string(pid) + ")";
    }
    return "";
}

void disableUdpConnReset(SOCKET s) {
    BOOL newBehavior = FALSE;
    DWORD bytesReturned = 0;
    WSAIoctl(s, SIO_UDP_CONNRESET, &newBehavior, sizeof(newBehavior),
             nullptr, 0, &bytesReturned, nullptr, nullptr);
}

bool sendServFail(SOCKET s,
                  const uint8_t* query,
                  size_t queryLen,
                  const std::vector<uint8_t>& clientAddr) {
    if (!query || queryLen < 12) return false;
    std::vector<uint8_t> resp(query, query + queryLen);
    // QR=1 (response), preserve opcode & RD, RA=1, RCODE=2 (SERVFAIL)
    resp[2] = static_cast<uint8_t>((query[2] & 0x79u) | 0x80u);
    resp[3] = static_cast<uint8_t>(0x82u);
    resp[6] = 0; resp[7] = 0;   // ANCOUNT
    resp[8] = 0; resp[9] = 0;   // NSCOUNT
    resp[10] = 0; resp[11] = 0; // ARCOUNT
    return sendto(s, reinterpret_cast<const char*>(resp.data()), static_cast<int>(resp.size()), 0,
                  reinterpret_cast<const sockaddr*>(clientAddr.data()), static_cast<int>(clientAddr.size())) != SOCKET_ERROR;
}

} // namespace

LocalDnsServer::LocalDnsServer() : router_(2048) {}

LocalDnsServer::~LocalDnsServer() {
    stop();
}

void LocalDnsServer::setAiResolvedCallback(AiResolvedCallback cb) {
    std::lock_guard<std::mutex> lock(cfgMutex_);
    aiResolvedCb_ = std::move(cb);
}

void LocalDnsServer::applyConfig(const DesktopConfig& cfg,
                                 const std::string& extraAiRules,
                                 const std::string& extraAdRules) {
    {
        std::lock_guard<std::mutex> lock(cfgMutex_);
        cfg_ = cfg;
    }

    veildns::RouterConfig rc;
    rc.adBlockEnabled = cfg.adBlockEnabled;
    rc.aiSplitEnabled = cfg.aiSplitEnabled;
    rc.antiLeakEnabled = cfg.antiLeakEnabled;
    rc.tlsFragmentEnabled = cfg.tlsFragmentEnabled;
    rc.tlsFragmentSize = static_cast<uint16_t>(cfg.tlsFragmentSize > 0 ? cfg.tlsFragmentSize : 3);
    rc.loggingEnabled = cfg.loggingEnabled;
    rc.dnsRebindingProtection = cfg.dnsRebindingProtection;
    router_.setConfig(rc);

    std::ostringstream ai;
    for (const auto& d : cfg.aiDomains) ai << d << "\n";
    if (!extraAiRules.empty()) ai << "\n" << extraAiRules;
    router_.setAiDomainsText(ai.str());

    std::ostringstream wl;
    for (const auto& d : cfg.whitelistDomains) wl << d << "\n";
    router_.setWhitelistDomainsText(wl.str());

    router_.clearAdBlockDomains();
    router_.addAdBlockRulesText(DesktopConfig::baselineAdBlockRules());
    std::ostringstream custom;
    for (const auto& r : cfg.customAdBlockRules) custom << r << "\n";
    router_.addAdBlockRulesText(custom.str());
    if (!extraAdRules.empty()) router_.addAdBlockRulesText(extraAdRules);
    router_.finalizeAdBlock();
}

std::string LocalDnsServer::listenIpv4() const {
    std::lock_guard<std::mutex> lk(listenAddrMutex_);
    return listenIpv4_;
}

bool LocalDnsServer::start(std::string& outError) {
    if (running_.load()) return true;

    static constexpr const char* kCandidates[] = { "127.0.0.1", "127.0.0.53", "127.0.0.54" };
    SOCKET s4 = INVALID_SOCKET;
    std::string boundIp;
    int lastErr = 0;
    std::string lastOwner;

    for (const char* cand : kCandidates) {
        SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (sock == INVALID_SOCKET) {
            outError = "Failed to create IPv4 UDP socket";
            return false;
        }
        BOOL exclusive = TRUE;
        setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));
        disableUdpConnReset(sock);
        sockaddr_in addr4{};
        addr4.sin_family = AF_INET;
        addr4.sin_port = htons(53);
        inet_pton(AF_INET, cand, &addr4.sin_addr);

        if (bind(sock, reinterpret_cast<sockaddr*>(&addr4), sizeof(addr4)) == 0) {
            s4 = sock;
            boundIp = cand;
            break;
        }

        lastErr = WSAGetLastError();
        closesocket(sock);
        const std::string owner = describePort53Owner(cand);
        if (!owner.empty()) {
            lastOwner = owner;
            logEvent(std::string("! Port ") + cand + ":53 is busy by " + owner + " — trying fallback");
        } else {
            logEvent(std::string("! Cannot bind ") + cand + ":53 (WSA " + std::to_string(lastErr) + ") — trying fallback");
        }
    }

    if (s4 == INVALID_SOCKET) {
        outError = "Cannot bind UDP port 53 on 127.0.0.1, 127.0.0.53, or 127.0.0.54 (WSA " + std::to_string(lastErr) + ")";
        if (!lastOwner.empty()) {
            outError += ". Port 53 is held by: " + lastOwner;
        } else {
            outError += ". Run as Administrator or stop conflicting DNS service (ICS / WSL / Hyper-V).";
        }
        return false;
    }

    {
        std::lock_guard<std::mutex> lk(listenAddrMutex_);
        listenIpv4_ = boundIp;
    }

    sock4_.store(static_cast<uintptr_t>(s4));
    running_.store(true);

    BOOL exclusive = TRUE;
    // Optional IPv6 loopback listener (::1:53)
    SOCKET s6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (s6 != INVALID_SOCKET) {
        setsockopt(s6, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));
        disableUdpConnReset(s6);
        DWORD v6only = 1;
        setsockopt(s6, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));
        sockaddr_in6 addr6{};
        addr6.sin6_family = AF_INET6;
        addr6.sin6_port = htons(53);
        inet_pton(AF_INET6, "::1", &addr6.sin6_addr);
        if (bind(s6, reinterpret_cast<sockaddr*>(&addr6), sizeof(addr6)) == 0) {
            sock6_.store(static_cast<uintptr_t>(s6));
            ipv6Listening_.store(true);
            thread6_ = std::thread([this, s6]() { serveLoop(static_cast<uintptr_t>(s6), true); });
        } else {
            closesocket(s6);
            ipv6Listening_.store(false);
        }
    }

    thread4_ = std::thread([this, s4]() { serveLoop(static_cast<uintptr_t>(s4), false); });
    logEvent(ipv6Listening_.load()
        ? "✓ Local proxy listening on " + boundIp + ":53 + [::1]:53"
        : "✓ Local proxy listening on " + boundIp + ":53");
    return true;
}

void LocalDnsServer::stop() {
    if (!running_.exchange(false)) return;

    const uintptr_t kInvalid = static_cast<uintptr_t>(INVALID_SOCKET);
    uintptr_t s4 = sock4_.exchange(kInvalid);
    if (s4 != kInvalid) closesocket(static_cast<SOCKET>(s4));
    uintptr_t s6 = sock6_.exchange(kInvalid);
    if (s6 != kInvalid) closesocket(static_cast<SOCKET>(s6));
    ipv6Listening_.store(false);

    if (thread4_.joinable()) thread4_.join();
    if (thread6_.joinable()) thread6_.join();

    std::unique_lock<std::mutex> lk(workerMtx_);
    workerCv_.wait_for(lk, std::chrono::seconds(2), [this]() { return activeWorkers_.load() == 0; });
    logEvent("i Local DNS proxy stopped");
}

void LocalDnsServer::serveLoop(uintptr_t sockHandle, bool /*isIpv6*/) {
    SOCKET s = static_cast<SOCKET>(sockHandle);
    uint8_t buf[2048];
    uint8_t addrBuf[128];

    while (running_.load()) {
        int addrLen = sizeof(addrBuf);
        int r = recvfrom(s, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                         reinterpret_cast<sockaddr*>(addrBuf), &addrLen);
        if (r <= 0) {
            if (!running_.load()) break;
            continue;
        }
        std::vector<uint8_t> query(buf, buf + r);
        std::vector<uint8_t> client(addrBuf, addrBuf + addrLen);

        activeWorkers_.fetch_add(1);
        std::thread([this, sockHandle, q = std::move(query), c = std::move(client)]() {
            struct WorkerGuard {
                LocalDnsServer* self;
                ~WorkerGuard() {
                    if (self->activeWorkers_.fetch_sub(1) == 1) {
                        std::lock_guard<std::mutex> lk(self->workerMtx_);
                        self->workerCv_.notify_all();
                    }
                }
            } guard{this};
            if (!running_.load()) return;
            handleQuery(sockHandle, q.data(), q.size(), c);
        }).detach();
    }
}

void LocalDnsServer::handleQuery(uintptr_t sockHandle,
                                 const uint8_t* query,
                                 size_t queryLen,
                                 const std::vector<uint8_t>& clientAddr) {
    uint8_t outBuf[veildns::kMaxDnsMsgLen];
    size_t outLen = 0;
    veildns::DnsQueryInfo info;
    uint64_t now = nowEpochSec();

    auto action = router_.processDnsQuery(query, queryLen, now, outBuf, sizeof(outBuf), outLen, &info);
    SOCKET s = static_cast<SOCKET>(sockHandle);

    if (action == veildns::RouteAction::BlockAd ||
        action == veildns::RouteAction::BlockAntiLeak ||
        action == veildns::RouteAction::CacheHit) {
        if (outLen > 0 && running_.load()) {
            sendto(s, reinterpret_cast<const char*>(outBuf), static_cast<int>(outLen), 0,
                   reinterpret_cast<const sockaddr*>(clientAddr.data()), static_cast<int>(clientAddr.size()));
        }
        return;
    }

    if (action != veildns::RouteAction::ForwardAi && action != veildns::RouteAction::ForwardDefault) {
        return;
    }

    DesktopConfig cfgCopy;
    AiResolvedCallback cbCopy;
    {
        std::lock_guard<std::mutex> lock(cfgMutex_);
        cfgCopy = cfg_;
        cbCopy = aiResolvedCb_;
    }

    const DnsUpstream upstream = (action == veildns::RouteAction::ForwardAi)
        ? cfgCopy.activeAiUpstream()
        : cfgCopy.activeDefaultUpstream();

    std::vector<uint8_t> resp;
    const uint8_t* forwardQuery = query;
    size_t forwardLen = queryLen;
    uint8_t sanitizedQuery[2048];
    if (action == veildns::RouteAction::ForwardAi && queryLen <= sizeof(sanitizedQuery)) {
        size_t cleanLen = 0;
        bool ecsModified = false;
        if (veildns::stripEdnsClientSubnet(query, queryLen, sanitizedQuery, sizeof(sanitizedQuery), cleanLen, &ecsModified) &&
            cleanLen > 0) {
            forwardQuery = sanitizedQuery;
            forwardLen = cleanLen;
        }
    }

    bool ok = DnsTransport::forward(forwardQuery, forwardLen, upstream,
                                    cfgCopy.verifyTlsCert,
                                    cfgCopy.tlsFragmentEnabled,
                                    cfgCopy.tlsFragmentSize, resp);
    if (!ok && running_.load()) {
        // Retry once (transient TCP/TLS/DPI reset); if fragmented failed, retry without fragmentation.
        ok = DnsTransport::forward(forwardQuery, forwardLen, upstream,
                                   cfgCopy.verifyTlsCert,
                                   false,
                                   cfgCopy.tlsFragmentSize, resp);
    }
    if (ok && running_.load()) {
        if (info.qnameLen > 0) {
            uint8_t refusedBuf[veildns::kMaxDnsMsgLen];
            size_t refusedLen = 0;
            const std::string_view qnameView(info.qname, info.qnameLen);
            if (router_.checkAndBlockRebinding(qnameView, info.qtype, query, queryLen,
                                               resp.data(), resp.size(), nowEpochSec(),
                                               refusedBuf, sizeof(refusedBuf), refusedLen)) {
                logEvent("! DNS Rebinding blocked: " + std::string(qnameView));
                if (refusedLen > 0) {
                    sendto(s, reinterpret_cast<const char*>(refusedBuf), static_cast<int>(refusedLen), 0,
                           reinterpret_cast<const sockaddr*>(clientAddr.data()), static_cast<int>(clientAddr.size()));
                }
                return;
            }
        }
        if (action == veildns::RouteAction::ForwardAi && info.qtype == veildns::kDnsTypeA && cbCopy) {
            uint32_t ips[16] = {};
            uint32_t minTtl = 300;
            const size_t n = veildns::extractIpv4Answers(resp.data(), resp.size(), ips, 16, minTtl);
            if (n > 0) {
                cbCopy(std::string(info.qname, info.qnameLen), ips, n, minTtl);
            }
        }
        if (info.qnameLen > 0) {
            uint32_t ttl = veildns::extractMinTtl(resp.data(), resp.size(), 60, 3600);
            router_.cachePut(std::string_view(info.qname, info.qnameLen), info.qtype, info.qclass,
                             resp.data(), resp.size(), ttl, nowEpochSec());
        }
        sendto(s, reinterpret_cast<const char*>(resp.data()), static_cast<int>(resp.size()), 0,
               reinterpret_cast<const sockaddr*>(clientAddr.data()), static_cast<int>(clientAddr.size()));
    } else if (running_.load()) {
        const std::string qnameStr(info.qname, info.qnameLen);
        logEvent("! Upstream failed (" + upstream.name + "): " + (qnameStr.empty() ? "?" : qnameStr));
        sendServFail(s, query, queryLen, clientAddr);
    }
}

void LocalDnsServer::addQuickRule(int listType, const std::string& domain) {
    if (listType == 0) router_.addWhitelistDomain(domain);
    else if (listType == 1) router_.addAiDomain(domain);
    else if (listType == 2) router_.addAdBlockDomain(domain);
}

void LocalDnsServer::clearCache() {
    router_.clearCache();
    logEvent("✓ DNS cache cleared");
}

void LocalDnsServer::clearLogs() {
    router_.clearLogs();
}

void LocalDnsServer::clearEvents() {
    std::lock_guard<std::mutex> lock(eventMutex_);
    events_.clear();
}

void LocalDnsServer::logEvent(const std::string& msg) {
    std::lock_guard<std::mutex> lock(eventMutex_);
    events_.push_back(msg);
    if (events_.size() > 200) {
        events_.pop_front();
    }
}

veildns::RouterStats LocalDnsServer::getStats() const {
    return router_.getStats();
}

std::vector<veildns::LogEntry> LocalDnsServer::getRecentLogs(size_t maxEntries) const {
    std::vector<veildns::LogEntry> out(maxEntries);
    size_t n = router_.getRecentLogs(out.data(), maxEntries);
    out.resize(n);
    return out;
}

std::vector<std::string> LocalDnsServer::getEvents(size_t maxEvents) const {
    std::lock_guard<std::mutex> lock(eventMutex_);
    if (events_.size() <= maxEvents) {
        return std::vector<std::string>(events_.begin(), events_.end());
    }
    return std::vector<std::string>(events_.end() - static_cast<ptrdiff_t>(maxEvents), events_.end());
}

std::string LocalDnsServer::exportEventsText() const {
    std::lock_guard<std::mutex> lock(eventMutex_);
    std::ostringstream oss;
    for (const auto& e : events_) oss << e << "\r\n";
    return oss.str();
}

std::string LocalDnsServer::testDomainRule(const std::string& domain, uint16_t qtype) const {
    if (domain.empty()) return "INVALID";
    std::string clean = domain;
    for (char& ch : clean) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    while (!clean.empty() && clean.back() == '.') clean.pop_back();
    if (clean.empty()) return "INVALID";

    // Build a temporary query packet on stack and evaluate via SplitRouter (no logging/stats mutation?
    // Use searchRules exact/suffix check to stay strictly read-only and zero side effects).
    std::string found;
    auto matchesList = [&](int32_t listType) -> bool {
        std::string_view view(clean);
        size_t pos = 0;
        while (true) {
            std::string_view suffix = view.substr(pos);
            found.clear();
            router_.searchRules(listType, suffix, 0, 50, found);
            size_t lineStart = 0;
            while (lineStart < found.size()) {
                size_t nl = found.find('\n', lineStart);
                std::string_view line = (nl == std::string::npos)
                    ? std::string_view(found).substr(lineStart)
                    : std::string_view(found).substr(lineStart, nl - lineStart);
                if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
                if (line == suffix) return true;
                if (nl == std::string::npos) break;
                lineStart = nl + 1;
            }
            size_t dot = view.find('.', pos);
            if (dot == std::string_view::npos) break;
            pos = dot + 1;
        }
        return false;
    };

    DesktopConfig cfg;
    {
        std::lock_guard<std::mutex> lk(cfgMutex_);
        cfg = cfg_;
    }
    if (matchesList(0)) return "WHITELIST -> DEFAULT";
    if (cfg.adBlockEnabled && matchesList(2)) return "ADBLOCK -> BLOCK (0.0.0.0)";
    if (cfg.aiSplitEnabled && matchesList(1)) {
        if (cfg.antiLeakEnabled && (qtype == 28 || qtype == 64 || qtype == 65 || qtype == 255)) {
            return "AI SPLIT -> ANTI-LEAK (EMPTY NOERROR)";
        }
        return "AI SPLIT -> AI UPSTREAM";
    }
    return "DEFAULT UPSTREAM";
}

} // namespace desktop
