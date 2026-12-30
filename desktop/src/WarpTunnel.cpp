#include "WarpTunnel.hpp"
#include "WarpDesktop.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include <chrono>
#include <cstring>

namespace veildns::desktop {
namespace {

using WINTUN_ADAPTER_HANDLE = void*;
using WINTUN_SESSION_HANDLE = void*;
using WINTUN_CREATE_ADAPTER_FUNC = WINTUN_ADAPTER_HANDLE(WINAPI*)(LPCWSTR, LPCWSTR, const GUID*);
using WINTUN_CLOSE_ADAPTER_FUNC = VOID(WINAPI*)(WINTUN_ADAPTER_HANDLE);
using WINTUN_GET_ADAPTER_LUID_FUNC = VOID(WINAPI*)(WINTUN_ADAPTER_HANDLE, NET_LUID*);
using WINTUN_START_SESSION_FUNC = WINTUN_SESSION_HANDLE(WINAPI*)(WINTUN_ADAPTER_HANDLE, DWORD);
using WINTUN_END_SESSION_FUNC = VOID(WINAPI*)(WINTUN_SESSION_HANDLE);
using WINTUN_GET_READ_WAIT_EVENT_FUNC = HANDLE(WINAPI*)(WINTUN_SESSION_HANDLE);
using WINTUN_RECEIVE_PACKET_FUNC = BYTE*(WINAPI*)(WINTUN_SESSION_HANDLE, DWORD*);
using WINTUN_RELEASE_RECEIVE_PACKET_FUNC = VOID(WINAPI*)(WINTUN_SESSION_HANDLE, const BYTE*);
using WINTUN_ALLOCATE_SEND_PACKET_FUNC = BYTE*(WINAPI*)(WINTUN_SESSION_HANDLE, DWORD);
using WINTUN_SEND_PACKET_FUNC = VOID(WINAPI*)(WINTUN_SESSION_HANDLE, const BYTE*);

struct WintunApi {
    WINTUN_CREATE_ADAPTER_FUNC createAdapter = nullptr;
    WINTUN_CLOSE_ADAPTER_FUNC closeAdapter = nullptr;
    WINTUN_GET_ADAPTER_LUID_FUNC getAdapterLuid = nullptr;
    WINTUN_START_SESSION_FUNC startSession = nullptr;
    WINTUN_END_SESSION_FUNC endSession = nullptr;
    WINTUN_GET_READ_WAIT_EVENT_FUNC getReadWaitEvent = nullptr;
    WINTUN_RECEIVE_PACKET_FUNC receivePacket = nullptr;
    WINTUN_RELEASE_RECEIVE_PACKET_FUNC releaseReceivePacket = nullptr;
    WINTUN_ALLOCATE_SEND_PACKET_FUNC allocateSendPacket = nullptr;
    WINTUN_SEND_PACKET_FUNC sendPacket = nullptr;

    bool load(HMODULE mod) {
        if (!mod) return false;
        createAdapter = reinterpret_cast<WINTUN_CREATE_ADAPTER_FUNC>(GetProcAddress(mod, "WintunCreateAdapter"));
        closeAdapter = reinterpret_cast<WINTUN_CLOSE_ADAPTER_FUNC>(GetProcAddress(mod, "WintunCloseAdapter"));
        getAdapterLuid = reinterpret_cast<WINTUN_GET_ADAPTER_LUID_FUNC>(GetProcAddress(mod, "WintunGetAdapterLUID"));
        startSession = reinterpret_cast<WINTUN_START_SESSION_FUNC>(GetProcAddress(mod, "WintunStartSession"));
        endSession = reinterpret_cast<WINTUN_END_SESSION_FUNC>(GetProcAddress(mod, "WintunEndSession"));
        getReadWaitEvent = reinterpret_cast<WINTUN_GET_READ_WAIT_EVENT_FUNC>(GetProcAddress(mod, "WintunGetReadWaitEvent"));
        receivePacket = reinterpret_cast<WINTUN_RECEIVE_PACKET_FUNC>(GetProcAddress(mod, "WintunReceivePacket"));
        releaseReceivePacket = reinterpret_cast<WINTUN_RELEASE_RECEIVE_PACKET_FUNC>(GetProcAddress(mod, "WintunReleaseReceivePacket"));
        allocateSendPacket = reinterpret_cast<WINTUN_ALLOCATE_SEND_PACKET_FUNC>(GetProcAddress(mod, "WintunAllocateSendPacket"));
        sendPacket = reinterpret_cast<WINTUN_SEND_PACKET_FUNC>(GetProcAddress(mod, "WintunSendPacket"));
        return createAdapter && closeAdapter && getAdapterLuid && startSession && endSession &&
               getReadWaitEvent && receivePacket && releaseReceivePacket && allocateSendPacket && sendPacket;
    }
};

WintunApi g_wintun;

// Deterministic GUID for VeilDNS WARP adapter so Windows reuses the interface slot cleanly.
const GUID kVeilDnsWarpGuid = {
    0x7e4d3a10, 0x9b2c, 0x4f8a, { 0xa1, 0x2b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90, 0x11 }
};

uint64_t nowEpochSec() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
}

int b64Val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

std::vector<uint8_t> b64Decode(const std::string& in) {
    std::vector<uint8_t> out;
    int val = 0;
    int valb = -8;
    for (char c : in) {
        if (c == '=') break;
        int d = b64Val(c);
        if (d < 0) continue;
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<uint8_t>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

bool resolveIpv4HostOrder(const std::string& host, uint32_t& outHostOrder) {
    in_addr addr{};
    if (inet_pton(AF_INET, host.c_str(), &addr) == 1) {
        outHostOrder = ntohl(addr.s_addr);
        return true;
    }
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* list = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &list) != 0 || !list) {
        return false;
    }
    auto* sin = reinterpret_cast<sockaddr_in*>(list->ai_addr);
    outHostOrder = ntohl(sin->sin_addr.s_addr);
    freeaddrinfo(list);
    return true;
}

} // namespace

WarpTunnel::WarpTunnel() = default;

WarpTunnel::~WarpTunnel() {
    stop();
}

void WarpTunnel::setLastError(const std::string& err) {
    std::lock_guard<std::mutex> lk(statusMtx_);
    lastError_ = err;
}

void WarpTunnel::cleanupRoutesLocked() {
    for (auto it = addedRoutes_.rbegin(); it != addedRoutes_.rend(); ++it) {
        if (it->size == sizeof(MIB_IPFORWARD_ROW2)) {
            MIB_IPFORWARD_ROW2 row{};
            std::memcpy(&row, it->raw, sizeof(row));
            DeleteIpForwardEntry2(&row);
        }
    }
    addedRoutes_.clear();
    routeTable_.clear();
}

bool WarpTunnel::sendHandshakeLocked(uintptr_t sockHandle) {
    if (!session_ || sockHandle == static_cast<uintptr_t>(INVALID_SOCKET)) return false;

    uint8_t ephPriv[32] = {};
    uint32_t senderIdx = 0;
    if (BCryptGenRandom(nullptr, ephPriv, sizeof(ephPriv), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return false;
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&senderIdx), sizeof(senderIdx),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        SecureZeroMemory(ephPriv, sizeof(ephPriv));
        return false;
    }
    if (senderIdx == 0) senderIdx = 1;

    const auto now = std::chrono::system_clock::now();
    const auto sec = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch());
    const auto nsec = std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch() - sec);

    uint8_t pkt[veildns::warp::WarpSession::kHandshakeInitSize] = {};
    const bool built = session_->buildHandshakeInit(
        pkt, ephPriv, senderIdx,
        static_cast<uint64_t>(sec.count()),
        static_cast<uint32_t>(nsec.count()));
    SecureZeroMemory(ephPriv, sizeof(ephPriv));
    if (!built) return false;

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(static_cast<u_short>(endpointPort_));
    dst.sin_addr.s_addr = htonl(endpointIpHostOrder_);

    const int sent = sendto(static_cast<SOCKET>(sockHandle),
                            reinterpret_cast<const char*>(pkt),
                            static_cast<int>(sizeof(pkt)), 0,
                            reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
    return sent == static_cast<int>(sizeof(pkt));
}

bool WarpTunnel::start(const std::string& routingMode, int mtu, std::string& outError) {
    if (running_.load()) return true;

    const std::string dllPath = WarpDesktop::wintunDllPath();
    HMODULE dll = !dllPath.empty() ? LoadLibraryA(dllPath.c_str()) : LoadLibraryW(L"wintun.dll");
    if (!dll || !g_wintun.load(dll)) {
        if (dll) FreeLibrary(dll);
        outError = "wintun.dll not found. Download it from the WARP card.";
        setLastError(outError);
        return false;
    }

    DesktopWarpCredentials creds;
    if (!WarpDesktop::loadCredentialsDpapi(creds)) {
        if (!WarpDesktop::registerNewAccount(creds, outError)) {
            FreeLibrary(dll);
            setLastError(outError);
            return false;
        }
    }

    const auto priv = b64Decode(creds.privateKeyB64);
    const auto peerPub = b64Decode(creds.peerPublicKeyB64);
    const auto psk = creds.presharedKeyB64.empty() ? std::vector<uint8_t>{} : b64Decode(creds.presharedKeyB64);
    std::vector<uint8_t> reserved = creds.isCustom ? std::vector<uint8_t>{0, 0, 0} : b64Decode(creds.reservedB64);
    if (priv.size() != 32 || peerPub.size() != 32) {
        FreeLibrary(dll);
        outError = creds.isCustom ? "Invalid custom WireGuard keys." : "Invalid WARP credentials. Regenerate keys.";
        setLastError(outError);
        return false;
    }
    if (reserved.size() < 3) reserved.resize(3, 0);

    uint32_t epIp = 0;
    if (!resolveIpv4HostOrder(creds.endpointHost, epIp)) {
        if (creds.isCustom) {
            FreeLibrary(dll);
            outError = "Failed to resolve custom WireGuard endpoint: " + creds.endpointHost;
            setLastError(outError);
            return false;
        }
        // Cloudflare WARP engage fallback IPv4
        in_addr fallback{};
        inet_pton(AF_INET, "162.159.192.1", &fallback);
        epIp = ntohl(fallback.s_addr);
    }

    // Query best physical route to endpoint BEFORE installing any WARP routes.
    MIB_IPFORWARD_ROW2 physRoute{};
    SOCKADDR_INET bestSrc{};
    SOCKADDR_INET dstSock{};
    dstSock.Ipv4.sin_family = AF_INET;
    dstSock.Ipv4.sin_addr.s_addr = htonl(epIp);
    const bool hasPhysRoute = (GetBestRoute2(nullptr, 0, nullptr, &dstSock, 0, &physRoute, &bestSrc) == NO_ERROR);

    WINTUN_ADAPTER_HANDLE adapter = g_wintun.createAdapter(L"VeilDNS WARP", L"VeilDNS", &kVeilDnsWarpGuid);
    if (!adapter) {
        FreeLibrary(dll);
        outError = "Failed to create Wintun adapter (run as Administrator)";
        setLastError(outError);
        return false;
    }

    NET_LUID luid{};
    g_wintun.getAdapterLuid(adapter, &luid);

    // Assign IPv4 address (e.g. 172.16.0.2/32)
    MIB_UNICASTIPADDRESS_ROW ipRow{};
    InitializeUnicastIpAddressEntry(&ipRow);
    ipRow.InterfaceLuid = luid;
    ipRow.Address.Ipv4.sin_family = AF_INET;
    in_addr assigned{};
    if (inet_pton(AF_INET, creds.assignedIpv4.c_str(), &assigned) != 1) {
        inet_pton(AF_INET, "172.16.0.2", &assigned);
    }
    ipRow.Address.Ipv4.sin_addr = assigned;
    ipRow.OnLinkPrefixLength = 32;
    ipRow.DadState = IpDadStatePreferred;
    CreateUnicastIpAddressEntry(&ipRow);

    // Configure MTU (default 1280 per project standard)
    MIB_IPINTERFACE_ROW ifaceRow{};
    InitializeIpInterfaceEntry(&ifaceRow);
    ifaceRow.Family = AF_INET;
    ifaceRow.InterfaceLuid = luid;
    const int effectiveMtu = creds.isCustom && creds.mtu >= 1200 && creds.mtu <= 1500
        ? creds.mtu
        : (mtu > 0 ? mtu : 1280);
    if (GetIpInterfaceEntry(&ifaceRow) == NO_ERROR) {
        ifaceRow.NlMtu = static_cast<ULONG>(effectiveMtu);
        ifaceRow.Metric = 5;
        ifaceRow.UseAutomaticMetric = FALSE;
        SetIpInterfaceEntry(&ifaceRow);
    }

    WINTUN_SESSION_HANDLE session = g_wintun.startSession(adapter, 0x400000); // 4 MiB ring buffer
    if (!session) {
        g_wintun.closeAdapter(adapter);
        FreeLibrary(dll);
        outError = "Failed to start Wintun session";
        setLastError(outError);
        return false;
    }

    HANDLE stopEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    SOCKET udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (!stopEvt || udp == INVALID_SOCKET) {
        if (stopEvt) CloseHandle(stopEvt);
        if (udp != INVALID_SOCKET) closesocket(udp);
        g_wintun.endSession(session);
        g_wintun.closeAdapter(adapter);
        FreeLibrary(dll);
        outError = "Failed to initialize WARP UDP socket";
        setLastError(outError);
        return false;
    }

    DWORD rcvTimeoutMs = 250;
    setsockopt(udp, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcvTimeoutMs), sizeof(rcvTimeoutMs));

    const bool isFullMode = (routingMode == "full" || routingMode == "global" || routingMode == "warp_only");
    {
        std::lock_guard<std::mutex> lk(statusMtx_);
        routingMode_ = isFullMode ? (routingMode == "warp_only" ? "warp_only" : "global") : "split";
        endpointStr_ = creds.endpointHost + ":" + std::to_string(creds.endpointPort);
        assignedIpv4_ = creds.assignedIpv4;
        lastError_.clear();
    }

    wintunDll_ = dll;
    adapter_ = adapter;
    sessionHandle_ = session;
    stopEvent_ = stopEvt;
    adapterLuid_ = luid.Value;
    udpSock_.store(static_cast<uintptr_t>(udp));
    endpointIpHostOrder_ = epIp;
    endpointPort_ = creds.endpointPort > 0 ? creds.endpointPort : 2408;
    txBytes_.store(0);
    rxBytes_.store(0);
    connected_.store(false);

    {
        std::lock_guard<std::mutex> lk(sessionMtx_);
        session_ = std::make_unique<veildns::warp::WarpSession>(priv.data(), peerPub.data(), reserved.data());
        if (psk.size() == 32) {
            session_->setPresharedKey(psk.data());
        }
    }

    // Install full-tunnel routes if requested.
    if (isFullMode) {
        std::lock_guard<std::mutex> lk(routeMtx_);
        if (hasPhysRoute) {
            MIB_IPFORWARD_ROW2 bypass{};
            InitializeIpForwardEntry(&bypass);
            bypass.InterfaceLuid = physRoute.InterfaceLuid;
            bypass.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
            bypass.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(epIp);
            bypass.DestinationPrefix.PrefixLength = 32;
            bypass.NextHop = physRoute.NextHop;
            bypass.Metric = 1;
            bypass.Protocol = MIB_IPPROTO_NETMGMT;
            if (CreateIpForwardEntry2(&bypass) == NO_ERROR) {
                TrackedRoute tr{};
                std::memcpy(tr.raw, &bypass, sizeof(bypass));
                tr.size = sizeof(bypass);
                addedRoutes_.push_back(tr);
            }
        }

        const uint32_t prefixes[2] = { 0x00000000u, 0x80000000u };
        for (uint32_t pfx : prefixes) {
            MIB_IPFORWARD_ROW2 row{};
            InitializeIpForwardEntry(&row);
            row.InterfaceLuid = luid;
            row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(pfx);
            row.DestinationPrefix.PrefixLength = 1;
            row.NextHop.Ipv4.sin_family = AF_INET;
            row.Metric = 5;
            row.Protocol = MIB_IPPROTO_NETMGMT;
            if (CreateIpForwardEntry2(&row) == NO_ERROR) {
                TrackedRoute tr{};
                std::memcpy(tr.raw, &row, sizeof(row));
                tr.size = sizeof(row);
                addedRoutes_.push_back(tr);
            }
        }
    }

    running_.store(true);
    {
        std::lock_guard<std::mutex> lk(sessionMtx_);
        sendHandshakeLocked(udpSock_);
    }

    tunThread_ = std::thread([this]() { tunToUdpLoop(); });
    udpThread_ = std::thread([this]() { udpToTunLoop(); });
    return true;
}

void WarpTunnel::stop() {
    if (!running_.exchange(false)) {
        std::lock_guard<std::mutex> lk(routeMtx_);
        cleanupRoutesLocked();
        return;
    }

    connected_.store(false);
    if (stopEvent_) SetEvent(static_cast<HANDLE>(stopEvent_));

    const uintptr_t kInvalid = static_cast<uintptr_t>(INVALID_SOCKET);
    const uintptr_t oldSock = udpSock_.exchange(kInvalid);
    if (oldSock != kInvalid) {
        closesocket(static_cast<SOCKET>(oldSock));
    }

    if (tunThread_.joinable()) tunThread_.join();
    if (udpThread_.joinable()) udpThread_.join();

    {
        std::lock_guard<std::mutex> lk(routeMtx_);
        cleanupRoutesLocked();
    }

    if (sessionHandle_ && g_wintun.endSession) {
        g_wintun.endSession(sessionHandle_);
        sessionHandle_ = nullptr;
    }
    if (adapter_ && g_wintun.closeAdapter) {
        g_wintun.closeAdapter(adapter_);
        adapter_ = nullptr;
    }
    if (stopEvent_) {
        CloseHandle(static_cast<HANDLE>(stopEvent_));
        stopEvent_ = nullptr;
    }
    if (wintunDll_) {
        FreeLibrary(static_cast<HMODULE>(wintunDll_));
        wintunDll_ = nullptr;
    }
    {
        std::lock_guard<std::mutex> lk(sessionMtx_);
        session_.reset();
    }
    adapterLuid_ = 0;
}

void WarpTunnel::addSplitRoute(uint32_t ipv4HostOrder, uint32_t ttlSec) {
    if (!running_.load()) return;
    {
        std::lock_guard<std::mutex> lk(statusMtx_);
        if (routingMode_ != "split") return;
    }
    if (veildns::IpRouteTable::isExcludedLocalIpv4(ipv4HostOrder)) return;
    if (ipv4HostOrder == endpointIpHostOrder_) return;

    const uint64_t now = nowEpochSec();
    std::lock_guard<std::mutex> lk(routeMtx_);
    if (routeTable_.contains(ipv4HostOrder, now)) return;

    routeTable_.insert(ipv4HostOrder, now, ttlSec > 0 ? ttlSec : 300);

    NET_LUID luid{};
    luid.Value = adapterLuid_;
    MIB_IPFORWARD_ROW2 row{};
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = htonl(ipv4HostOrder);
    row.DestinationPrefix.PrefixLength = 32;
    row.NextHop.Ipv4.sin_family = AF_INET;
    row.Metric = 5;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    if (CreateIpForwardEntry2(&row) == NO_ERROR) {
        TrackedRoute tr{};
        std::memcpy(tr.raw, &row, sizeof(row));
        tr.size = sizeof(row);
        addedRoutes_.push_back(tr);
    }
}

void WarpTunnel::tunToUdpLoop() {
    HANDLE waitHandles[2] = {
        static_cast<HANDLE>(stopEvent_),
        g_wintun.getReadWaitEvent(sessionHandle_)
    };
    uint8_t outBuf[2048];
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(static_cast<u_short>(endpointPort_));
    dst.sin_addr.s_addr = htonl(endpointIpHostOrder_);

    while (running_.load()) {
        DWORD pktSize = 0;
        BYTE* pkt = g_wintun.receivePacket(sessionHandle_, &pktSize);
        if (pkt) {
            if (pktSize >= 20 && (pkt[0] >> 4) == 4 && connected_.load()) {
                size_t encLen = 0;
                {
                    std::lock_guard<std::mutex> lk(sessionMtx_);
                    if (session_) {
                        encLen = session_->encryptTransport(pkt, pktSize, outBuf, sizeof(outBuf));
                    }
                }
                const uintptr_t sockNow = udpSock_.load();
                if (encLen > 0 && sockNow != static_cast<uintptr_t>(INVALID_SOCKET)) {
                    int sent = sendto(static_cast<SOCKET>(sockNow),
                                      reinterpret_cast<const char*>(outBuf),
                                      static_cast<int>(encLen), 0,
                                      reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
                    if (sent > 0) txBytes_.fetch_add(static_cast<uint64_t>(pktSize));
                }
            }
            g_wintun.releaseReceivePacket(sessionHandle_, pkt);
        } else {
            DWORD err = GetLastError();
            if (err == ERROR_NO_MORE_ITEMS) {
                DWORD w = WaitForMultipleObjects(2, waitHandles, FALSE, 250);
                if (w == WAIT_OBJECT_0) break;
            } else {
                break;
            }
        }
    }
}

void WarpTunnel::udpToTunLoop() {
    uint8_t inBuf[2048];
    uint8_t plainBuf[2048];
    sockaddr_in src{};
    auto lastHandshake = std::chrono::steady_clock::now();
    auto lastKeepalive = std::chrono::steady_clock::now();

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(static_cast<u_short>(endpointPort_));
    dst.sin_addr.s_addr = htonl(endpointIpHostOrder_);

    while (running_.load()) {
        int srcLen = sizeof(src);
        const uintptr_t sockNow = udpSock_.load();
        if (sockNow == static_cast<uintptr_t>(INVALID_SOCKET)) break;
        SOCKET s = static_cast<SOCKET>(sockNow);

        int r = recvfrom(s, reinterpret_cast<char*>(inBuf), sizeof(inBuf), 0,
                         reinterpret_cast<sockaddr*>(&src), &srcLen);
        const auto now = std::chrono::steady_clock::now();

        if (r > 0) {
            const uint8_t pktType = inBuf[0];
            if (pktType == 2 && r >= static_cast<int>(veildns::warp::WarpSession::kHandshakeRespSize)) {
                bool ok = false;
                {
                    std::lock_guard<std::mutex> lk(sessionMtx_);
                    if (session_) ok = session_->processHandshakeResponse(inBuf, static_cast<size_t>(r));
                }
                if (ok) {
                    connected_.store(true);
                    lastKeepalive = now;
                }
            } else if (pktType == 4 && connected_.load()) {
                int32_t plainLen = 0;
                {
                    std::lock_guard<std::mutex> lk(sessionMtx_);
                    if (session_) {
                        plainLen = session_->decryptTransport(inBuf, static_cast<size_t>(r), plainBuf, sizeof(plainBuf));
                    }
                }
                if (plainLen > 0) {
                    BYTE* sendPkt = g_wintun.allocateSendPacket(sessionHandle_, static_cast<DWORD>(plainLen));
                    if (sendPkt) {
                        std::memcpy(sendPkt, plainBuf, static_cast<size_t>(plainLen));
                        g_wintun.sendPacket(sessionHandle_, sendPkt);
                        rxBytes_.fetch_add(static_cast<uint64_t>(plainLen));
                    }
                }
            }
        }

        if (!connected_.load()) {
            if (std::chrono::duration_cast<std::chrono::seconds>(now - lastHandshake).count() >= 5) {
                std::lock_guard<std::mutex> lk(sessionMtx_);
                sendHandshakeLocked(udpSock_.load());
                lastHandshake = now;
            }
        } else if (std::chrono::duration_cast<std::chrono::seconds>(now - lastKeepalive).count() >= 25) {
            uint8_t ka[64];
            size_t kaLen = 0;
            {
                std::lock_guard<std::mutex> lk(sessionMtx_);
                if (session_) kaLen = session_->buildKeepalive(ka, sizeof(ka));
            }
            const uintptr_t sockNowKa = udpSock_.load();
            if (kaLen > 0 && sockNowKa != static_cast<uintptr_t>(INVALID_SOCKET)) {
                sendto(static_cast<SOCKET>(sockNowKa), reinterpret_cast<const char*>(ka),
                       static_cast<int>(kaLen), 0,
                       reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
            }
            lastKeepalive = now;
        }
    }
}

WarpRuntimeStatus WarpTunnel::status() const {
    WarpRuntimeStatus st;
    st.running = running_.load();
    st.connected = connected_.load();
    st.txBytes = txBytes_.load();
    st.rxBytes = rxBytes_.load();
    {
        std::lock_guard<std::mutex> lk(statusMtx_);
        st.routingMode = routingMode_;
        st.endpoint = endpointStr_;
        st.assignedIpv4 = assignedIpv4_;
        st.lastError = lastError_;
    }
    {
        std::lock_guard<std::mutex> lk(routeMtx_);
        st.splitRouteCount = routeTable_.countActive(nowEpochSec());
    }
    return st;
}

} // namespace veildns::desktop
