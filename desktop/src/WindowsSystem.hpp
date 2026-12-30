#pragma once

#include <string>
#include <vector>

namespace desktop {

struct NetworkAdapterInfo {
    std::string alias;       // Friendly name (e.g. "Wi-Fi", "Ethernet")
    std::string description; // Hardware description
    std::vector<std::string> dnsServers;
    bool isUp = false;
};

class WindowsSystem {
public:
    static bool isRunningAsAdmin();
    static std::vector<NetworkAdapterInfo> listNetworkAdapters();

    // Sets local loopback DNS (127.0.0.1 / 127.0.0.53 / 127.0.0.54, + ::1 if IPv6 enabled) on the given adapter alias.
    static bool applyLocalDnsToAdapter(const std::string& adapterAlias,
                                       const std::string& ipv4Dns,
                                       bool enableIpv6,
                                       std::string& outLog);
    static bool restoreAdapterDns(const std::string& adapterAlias, std::string& outLog);

    static bool isBrowserDohDisabledByPolicy();
    static bool setBrowserDohDisabled(bool disable, std::string& outLog);

    static bool isWebRtcLeakProtectedByPolicy();
    static bool setWebRtcLeakProtected(bool enable, std::string& outLog);

    static bool setQuicFirewallBlocked(bool block, std::string& outLog);

    static bool isAutostartEnabled();
    static bool setAutostart(bool enable);

    static void flushWindowsDnsCache();
    static bool downloadHttpsText(const std::string& url, std::string& outBody);
    static bool openUiWindow(int port);
    static void closeUiWindow();
    static bool copyTextToClipboard(const std::string& text);
    static std::string readTextFromClipboard();
    static bool saveTextFile(const std::string& filename, const std::string& text);
};

} // namespace desktop
