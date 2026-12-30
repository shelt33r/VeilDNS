#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "DnsCore/IpRouteTable.hpp"
#include "DnsCore/WarpSession.hpp"

namespace veildns::desktop {

struct WarpRuntimeStatus {
    bool running = false;
    bool connected = false;
    std::string routingMode = "split";
    std::string endpoint;
    std::string assignedIpv4;
    uint64_t txBytes = 0;
    uint64_t rxBytes = 0;
    size_t splitRouteCount = 0;
    std::string lastError;
};

// Manages an optional Cloudflare WARP (WireGuard) tunnel backed by Wintun and DnsCore::WarpSession.
// Zero-overhead when disabled: no Wintun adapter, no UDP socket, no threads, no keepalives.
class WarpTunnel {
public:
    WarpTunnel();
    ~WarpTunnel();

    WarpTunnel(const WarpTunnel&) = delete;
    WarpTunnel& operator=(const WarpTunnel&) = delete;

    bool start(const std::string& routingMode, int mtu, std::string& outError);
    void stop();

    bool isRunning() const { return running_.load(); }
    bool isConnected() const { return connected_.load(); }

    void addSplitRoute(uint32_t ipv4HostOrder, uint32_t ttlSec);
    WarpRuntimeStatus status() const;

private:
    void tunToUdpLoop();
    void udpToTunLoop();
    bool sendHandshakeLocked(uintptr_t sockHandle);
    void setLastError(const std::string& err);
    void cleanupRoutesLocked();

    mutable std::mutex statusMtx_;
    std::string routingMode_ = "split";
    std::string endpointStr_;
    std::string assignedIpv4_;
    std::string lastError_;

    std::atomic<bool> running_{false};
    std::atomic<bool> connected_{false};
    std::atomic<uint64_t> txBytes_{0};
    std::atomic<uint64_t> rxBytes_{0};

    // Opaque Windows / Wintun handles
    void* wintunDll_ = nullptr;
    void* adapter_ = nullptr;
    void* sessionHandle_ = nullptr;
    void* stopEvent_ = nullptr;
    uint64_t adapterLuid_ = 0;
    std::atomic<uintptr_t> udpSock_{static_cast<uintptr_t>(~static_cast<uintptr_t>(0))};
    uint32_t endpointIpHostOrder_ = 0;
    int endpointPort_ = 2408;

    mutable std::mutex sessionMtx_;
    std::unique_ptr<veildns::warp::WarpSession> session_;

    mutable std::mutex routeMtx_;
    veildns::IpRouteTable routeTable_;
    struct TrackedRoute {
        uint8_t raw[128];
        size_t size;
    };
    std::vector<TrackedRoute> addedRoutes_;

    std::thread tunThread_;
    std::thread udpThread_;
};

} // namespace veildns::desktop
