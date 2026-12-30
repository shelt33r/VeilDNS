#pragma once

#include "DesktopConfig.hpp"
#include "LocalDnsServer.hpp"
#include "WarpTunnel.hpp"

#include <atomic>
#include <condition_variable>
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
    bool startProtection(std::string& outError);
    void stopProtection();

private:
    void acceptLoop();
    void handleClient(uintptr_t clientSock);
    std::string routeRequest(const std::string& method, const std::string& path, const std::string& body, std::string& outContentType);

    std::string buildStateJson(bool includeLogs);
    std::string buildWarpStatusJson() const;
    std::string loadExtraRules(const std::string& subDir, const std::vector<ListSource>& sources);
    void reloadCoreRules();
    void syncWarpTunnelLocked();

    DesktopConfig& config_;
    LocalDnsServer& dnsServer_;
    veildns::desktop::WarpTunnel warpTunnel_;
    std::mutex stateMutex_;

    std::atomic<bool> running_{false};
    std::atomic<uintptr_t> listenSock_{static_cast<uintptr_t>(~static_cast<uintptr_t>(0))};
    std::thread acceptThread_;
    std::atomic<int> activeClients_{0};
    std::mutex clientMtx_;
    std::condition_variable clientCv_;
};

} // namespace desktop
