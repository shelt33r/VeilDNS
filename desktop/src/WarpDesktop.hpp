#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace veildns::desktop {

struct DesktopWarpCredentials {
    std::string privateKeyB64;
    std::string publicKeyB64;
    std::string clientId;
    std::string token;
    std::string reservedB64;
    std::string peerPublicKeyB64;
    std::string presharedKeyB64;
    std::string allowedIps = "0.0.0.0/0";
    int mtu = 1280;
    bool isCustom = false;
    std::string endpointHost = "engage.cloudflareclient.com";
    int endpointPort = 2408;
    std::string assignedIpv4 = "172.16.0.2";
    std::string assignedIpv6;
};

// Windows DPAPI encrypted credential storage & Wintun presence check for Cloudflare WARP / Custom WireGuard.
class WarpDesktop {
public:
    static std::string credentialsFilePath();
    static bool saveCredentialsDpapi(const DesktopWarpCredentials& creds);
    static bool loadCredentialsDpapi(DesktopWarpCredentials& outCreds);
    static bool clearCredentials();
    static bool importCustomWireGuardConf(const std::string& confText,
                                          DesktopWarpCredentials& outCreds,
                                          std::string& outError);
    static bool generateKeypair(std::vector<uint8_t>& outPriv32, std::vector<uint8_t>& outPub32);
    static bool registerNewAccount(DesktopWarpCredentials& outCreds, std::string& outError);
    static std::string fetchNearestColo();
    static std::string wintunDllPath();
    static bool isWintunAvailable();
    static bool installWintun(std::string& outError);
};

} // namespace veildns::desktop
