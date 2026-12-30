#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace desktop {

struct DnsUpstream {
    std::string id;
    std::string name;
    std::string protocol; // "doh", "dot", "system"
    std::string endpoint;
    std::string bootstrapIp;
    int port = 443;
    bool isCustom = false;
};

struct ListSource {
    std::string id;
    std::string name;
    std::string url;
    bool enabled = false;
};

struct CustomWireGuardConfig {
    std::string privateKey;
    std::string address;
    std::string publicKey;
    std::string presharedKey;
    std::string endpoint;
    std::string allowedIps = "0.0.0.0/0";
    int mtu = 1280;
};

struct DesktopConfig {
    int version = 1;
    std::string language = "ru";
    bool oledMode = false;
    bool adBlockEnabled = true;
    bool aiSplitEnabled = true;
    bool antiLeakEnabled = true;
    bool tlsFragmentEnabled = true;
    int tlsFragmentSize = 3;
    bool loggingEnabled = true;

    // Desktop / SecureDNS-style options
    std::string connectionMode = "doh_url"; // "auto", "doh_url", "dot_853", "doh_ip"
    std::string selectedAdapter;
    bool verifyTlsCert = true;
    bool disableBrowserDoh = true;
    bool blockWebRtcLeak = false;
    bool dnsRebindingProtection = true;
    bool blockQuicFirewall = false;
    bool minimizeToTray = true;
    bool autostart = false;
    bool warpEnabled = false;
    std::string warpRoutingMode = "split";
    int warpMtu = 1280;
    std::string wgProvider = "warp"; // "warp" or "custom"
    CustomWireGuardConfig customWireGuard;

    std::string aiUpstreamId = "magicdns";
    DnsUpstream customAiUpstream{
        "custom_ai", "Custom AI DNS", "doh",
        "https://dns.magicdns.ru/dns-query", "217.144.190.216", 443, true
    };
    std::string defaultUpstreamId = "cloudflare";
    DnsUpstream customDefaultUpstream{
        "custom_default", "Custom Default DNS", "doh",
        "https://cloudflare-dns.com/dns-query", "1.1.1.1", 443, true
    };

    std::vector<std::string> aiDomains;
    std::vector<ListSource> aiCategories;
    std::vector<std::string> whitelistDomains;
    std::vector<std::string> customAdBlockRules;
    std::vector<ListSource> adBlockLists;
    std::vector<std::string> excludedPackages;

    static DesktopConfig makeDefault();
    static const std::vector<DnsUpstream>& aiUpstreams();
    static const std::vector<DnsUpstream>& defaultUpstreams();
    static const char* baselineAdBlockRules();

    DnsUpstream activeAiUpstream() const;
    DnsUpstream activeDefaultUpstream() const;
};

// JSON / Base64 codec (compatible with Android & iOS veildns:// format)
std::string configToJson(const DesktopConfig& cfg);
std::string configToBase64(const DesktopConfig& cfg);
bool configFromJson(const std::string& json, DesktopConfig& outCfg);
bool configDecodeAny(const std::string& raw, DesktopConfig& outCfg);

std::string jsonEscape(const std::string& s);
std::string configFilePath();
std::string dataDirectoryPath();
bool loadConfigFromDisk(DesktopConfig& outCfg);
bool saveConfigToDisk(const DesktopConfig& cfg);

// Helpers for compact API JSON parsing
bool jsonExtractString(const std::string& json, const std::string& key, std::string& out);
bool jsonExtractBool(const std::string& json, const std::string& key, bool& out);
bool jsonExtractInt(const std::string& json, const std::string& key, int& out);

} // namespace desktop
