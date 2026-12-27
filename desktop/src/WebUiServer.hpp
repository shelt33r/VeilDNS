#pragma once

#include "DesktopConfig.hpp"
#include "LocalDnsServer.hpp"

#include <atomic>
#include <mutex>
#include <string>
#include <thread>

namespace desktop {

class WebUiServer {
public:
    static constexpr int kPort = 17753;

    WebUiServer(DesktopConfig& config, LocalDnsServer& dnsServer);
    ~WebUiServer();

    bool start();
    void stop();

    void startProtection();
    void stopProtection();

private:
    void acceptLoop();
    void handleClient(uintptr_t clientSock);
    std::string routeRequest(const std::string& method, const std::string& path, const std::string& body, std::string& outContentType);

    std::string buildStateJson(bool includeLogs);
    std::string loadExtraRules(const std::string& subDir, const std::vector<ListSource>& sources);
    void reloadCoreRules();

    DesktopConfig& config_;
    LocalDnsServer& dnsServer_;
    std::mutex stateMutex_;

    std::atomic<bool> running_{false};
    std::atomic<uintptr_t> listenSock_{0};
    std::thread acceptThread_;
};

} // namespace desktop
