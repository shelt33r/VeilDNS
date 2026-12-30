#pragma once

#include "DesktopConfig.hpp"
#include "DnsCore/SplitRouter.hpp"

#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace desktop {

class LocalDnsServer {
public:
    LocalDnsServer();
    ~LocalDnsServer();

    using AiResolvedCallback = std::function<void(const std::string&, const uint32_t*, size_t, uint32_t)>;
    void setAiResolvedCallback(AiResolvedCallback cb);

    void applyConfig(const DesktopConfig& cfg, const std::string& extraAiRules, const std::string& extraAdRules);
    bool start(std::string& outError);
    void stop();
    bool isRunning() const { return running_.load(); }
    bool isIpv6Listening() const { return ipv6Listening_.load(); }
    std::string listenIpv4() const;

    void addQuickRule(int listType, const std::string& domain);
    void clearCache();
    void clearLogs();
    void clearEvents();
    void logEvent(const std::string& msg);

    veildns::RouterStats getStats() const;
    std::vector<veildns::LogEntry> getRecentLogs(size_t maxEntries = 100) const;
    std::vector<std::string> getEvents(size_t maxEvents = 120) const;
    std::string exportEventsText() const;
    std::string testDomainRule(const std::string& domain, uint16_t qtype = 1) const;

private:
    void serveLoop(uintptr_t sockHandle, bool isIpv6);
    void handleQuery(uintptr_t sockHandle,
                     const uint8_t* query,
                     size_t queryLen,
                     const std::vector<uint8_t>& clientAddr);

    veildns::SplitRouter router_;
    mutable std::mutex cfgMutex_;
    DesktopConfig cfg_;
    AiResolvedCallback aiResolvedCb_;

    std::atomic<bool> running_{false};
    std::atomic<bool> ipv6Listening_{false};
    mutable std::mutex listenAddrMutex_;
    std::string listenIpv4_ = "127.0.0.1";
    std::atomic<uintptr_t> sock4_{static_cast<uintptr_t>(~static_cast<uintptr_t>(0))};
    std::atomic<uintptr_t> sock6_{static_cast<uintptr_t>(~static_cast<uintptr_t>(0))};
    std::thread thread4_;
    std::thread thread6_;
    std::atomic<int> activeWorkers_{0};
    std::mutex workerMtx_;
    std::condition_variable workerCv_;

    mutable std::mutex eventMutex_;
    std::deque<std::string> events_;
};

} // namespace desktop
