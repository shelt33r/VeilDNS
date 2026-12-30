#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace veildns::warp {

// Parsed standard WireGuard .conf file ([Interface] + [Peer]).
struct WireGuardConfig {
    std::string privateKey;
    std::string addressIpv4;
    std::string addressIpv6;
    std::string publicKey;
    std::string presharedKey;
    std::string endpointHost;
    int endpointPort = 51820;
    std::string allowedIps = "0.0.0.0/0";
    int mtu = 1280;
};

// Parses a standard WireGuard INI configuration text (.conf).
// Requires PrivateKey, PublicKey, and Endpoint (host:port).
bool parseWireGuardConfig(std::string_view iniText, WireGuardConfig& outCfg);

// Minimal WireGuard Noise_IKpsk2 session state machine with Cloudflare WARP
// 3-byte client_id ("reserved") header support and zero heap allocations on hot path.
class WarpSession {
public:
    static constexpr size_t kHandshakeInitSize = 148;
    static constexpr size_t kHandshakeRespSize = 92;
    static constexpr size_t kTransportHeaderSize = 16;
    static constexpr size_t kAeadTagSize = 16;

    WarpSession(const uint8_t staticPriv[32],
                const uint8_t peerPub[32],
                const uint8_t reserved[3]);
    ~WarpSession();

    WarpSession(const WarpSession&) = delete;
    WarpSession& operator=(const WarpSession&) = delete;

    // Optional 32-byte preshared key for standard WireGuard peers (zeroed by default for WARP).
    void setPresharedKey(const uint8_t psk[32]);

    // Builds a 148-byte WireGuard Handshake Initiation packet (with WARP reserved bytes).
    bool buildHandshakeInit(uint8_t outPacket[kHandshakeInitSize],
                            const uint8_t ephemeralPriv[32],
                            uint32_t senderIndex,
                            uint64_t unixSec,
                            uint32_t unixNsec);

    // Processes a 92-byte WireGuard Handshake Response packet and derives transport keys.
    bool processHandshakeResponse(const uint8_t inPacket[kHandshakeRespSize],
                                  size_t inLen);

    // Encrypts an IP packet into a WireGuard Transport Data packet (type 4).
    // Returns total output size, or 0 on error / not established.
    size_t encryptTransport(const uint8_t* inIp,
                            size_t inLen,
                            uint8_t* outPacket,
                            size_t outCap);

    // Decrypts a WireGuard Transport Data packet (type 4) into raw IP bytes.
    // Returns plaintext IP length (0 for keepalive or invalid packet, -1 on auth/replay error).
    int32_t decryptTransport(const uint8_t* inPacket,
                             size_t inLen,
                             uint8_t* outIp,
                             size_t outCap);

    // Builds a 32-byte encrypted WireGuard keepalive (empty transport payload).
    size_t buildKeepalive(uint8_t* outPacket, size_t outCap);

    bool isEstablished() const { return established_; }
    uint32_t remoteIndex() const { return remoteIndex_; }
    void reset();

private:
    bool checkAndUpdateReplay(uint64_t counter);

    uint8_t  staticPriv_[32] = {};
    uint8_t  staticPub_[32] = {};
    uint8_t  peerPub_[32] = {};
    uint8_t  psk_[32] = {};
    uint8_t  reserved_[3] = {};

    // Handshake transient state
    uint8_t  ephemeralPriv_[32] = {};
    uint8_t  ephemeralPub_[32] = {};
    uint8_t  chainingKey_[32] = {};
    uint8_t  hash_[32] = {};
    uint32_t localIndex_ = 0;
    uint32_t remoteIndex_ = 0;

    // Transport keys
    uint8_t  sendKey_[32] = {};
    uint8_t  recvKey_[32] = {};
    uint64_t sendCounter_ = 0;
    uint64_t recvMaxCounter_ = 0;
    uint64_t replayBitmap_ = 0;
    bool     hasReceived_ = false;
    bool     established_ = false;
};

} // namespace veildns::warp
