#include "DnsCore/WarpSession.hpp"
#include "DnsCore/WarpCrypto.hpp"

#include <cstdlib>
#include <cstring>

namespace veildns::warp {

namespace {

constexpr const char kConstruction[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
constexpr const char kIdentifier[]   = "WireGuard v1 zx2c4 Jason@zx2c4.com";
constexpr const char kLabelMac1[]    = "mac1----";

std::string_view trimSv(std::string_view sv) {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
        sv.remove_suffix(1);
    }
    return sv;
}

bool equalsAsciiNoCase(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

void splitAddresses(std::string_view val, std::string& outV4, std::string& outV6) {
    size_t pos = 0;
    while (pos < val.size()) {
        const size_t comma = val.find(',', pos);
        const size_t end = (comma == std::string_view::npos) ? val.size() : comma;
        std::string_view item = trimSv(val.substr(pos, end - pos));
        const size_t slash = item.find('/');
        if (slash != std::string_view::npos) {
            item = trimSv(item.substr(0, slash));
        }
        if (!item.empty()) {
            if (item.find(':') != std::string_view::npos) {
                if (outV6.empty()) outV6.assign(item);
            } else {
                if (outV4.empty()) outV4.assign(item);
            }
        }
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
    }
}

bool splitEndpoint(std::string_view ep, std::string& outHost, int& outPort) {
    ep = trimSv(ep);
    if (ep.empty()) return false;
    if (ep.front() == '[') {
        const size_t close = ep.find(']');
        if (close == std::string_view::npos) return false;
        outHost.assign(ep.substr(1, close - 1));
        if (close + 1 < ep.size() && ep[close + 1] == ':') {
            std::string portStr(ep.substr(close + 2));
            const int p = std::atoi(portStr.c_str());
            if (p >= 1 && p <= 65535) outPort = p;
        }
        return !outHost.empty();
    }
    const size_t colon = ep.rfind(':');
    if (colon == std::string_view::npos) return false;
    outHost.assign(trimSv(ep.substr(0, colon)));
    std::string portStr(trimSv(ep.substr(colon + 1)));
    const int p = std::atoi(portStr.c_str());
    if (p < 1 || p > 65535) return false;
    outPort = p;
    return !outHost.empty();
}

inline void store32le(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

inline void store64le(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
    }
}

inline uint32_t load32le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t load64le(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(p[i]) << (i * 8);
    }
    return v;
}

void mixHash(uint8_t hash[32], const uint8_t* data, size_t len) {
    uint8_t buf[32 + 160];
    if (len > 160) return;
    std::memcpy(buf, hash, 32);
    if (len > 0) std::memcpy(buf + 32, data, len);
    blake2s(hash, 32, nullptr, 0, buf, 32 + len);
}

void computeMac1(uint8_t outMac1[16], const uint8_t peerPub[32], const uint8_t* msg, size_t msgLen) {
    uint8_t keyInput[8 + 32];
    std::memcpy(keyInput, kLabelMac1, 8);
    std::memcpy(keyInput + 8, peerPub, 32);
    uint8_t macKey[32];
    blake2s(macKey, 32, nullptr, 0, keyInput, sizeof(keyInput));
    blake2s(outMac1, 16, macKey, 32, msg, msgLen);
    secureZero(macKey, sizeof(macKey));
}

} // namespace

bool parseWireGuardConfig(std::string_view iniText, WireGuardConfig& outCfg) {
    WireGuardConfig cfg;
    enum class Section { None, Interface, Peer };
    Section sec = Section::None;

    size_t lineStart = 0;
    while (lineStart < iniText.size()) {
        size_t nl = iniText.find('\n', lineStart);
        const size_t lineEnd = (nl == std::string_view::npos) ? iniText.size() : nl;
        std::string_view line = trimSv(iniText.substr(lineStart, lineEnd - lineStart));
        lineStart = (nl == std::string_view::npos) ? iniText.size() : (nl + 1);

        const size_t hash = line.find('#');
        if (hash != std::string_view::npos) line = trimSv(line.substr(0, hash));
        const size_t semi = line.find(';');
        if (semi != std::string_view::npos) line = trimSv(line.substr(0, semi));
        if (line.empty()) continue;

        if (line.front() == '[' && line.back() == ']') {
            const std::string_view header = trimSv(line.substr(1, line.size() - 2));
            if (equalsAsciiNoCase(header, "Interface")) sec = Section::Interface;
            else if (equalsAsciiNoCase(header, "Peer")) sec = Section::Peer;
            else sec = Section::None;
            continue;
        }

        const size_t eq = line.find('=');
        if (eq == std::string_view::npos) continue;
        const std::string_view key = trimSv(line.substr(0, eq));
        const std::string_view val = trimSv(line.substr(eq + 1));

        if (sec == Section::Interface) {
            if (equalsAsciiNoCase(key, "PrivateKey")) {
                cfg.privateKey.assign(val);
            } else if (equalsAsciiNoCase(key, "Address")) {
                splitAddresses(val, cfg.addressIpv4, cfg.addressIpv6);
            } else if (equalsAsciiNoCase(key, "MTU")) {
                std::string mtuStr(val);
                const int m = std::atoi(mtuStr.c_str());
                if (m >= 1200 && m <= 1500) cfg.mtu = m;
            }
        } else if (sec == Section::Peer) {
            if (equalsAsciiNoCase(key, "PublicKey")) {
                cfg.publicKey.assign(val);
            } else if (equalsAsciiNoCase(key, "PresharedKey")) {
                cfg.presharedKey.assign(val);
            } else if (equalsAsciiNoCase(key, "Endpoint")) {
                splitEndpoint(val, cfg.endpointHost, cfg.endpointPort);
            } else if (equalsAsciiNoCase(key, "AllowedIPs")) {
                cfg.allowedIps.assign(val);
            }
        }
    }

    if (cfg.privateKey.empty() || cfg.publicKey.empty() || cfg.endpointHost.empty() || cfg.endpointPort <= 0) {
        return false;
    }
    if (cfg.addressIpv4.empty()) {
        cfg.addressIpv4 = "10.0.0.2";
    }
    outCfg = std::move(cfg);
    return true;
}

WarpSession::WarpSession(const uint8_t staticPriv[32],
                         const uint8_t peerPub[32],
                         const uint8_t reserved[3]) {
    std::memcpy(staticPriv_, staticPriv, 32);
    x25519Clamp(staticPriv_);
    x25519Base(staticPub_, staticPriv_);
    std::memcpy(peerPub_, peerPub, 32);
    if (reserved) {
        std::memcpy(reserved_, reserved, 3);
    }
}

WarpSession::~WarpSession() {
    reset();
    secureZero(staticPriv_, sizeof(staticPriv_));
    secureZero(staticPub_, sizeof(staticPub_));
    secureZero(peerPub_, sizeof(peerPub_));
    secureZero(psk_, sizeof(psk_));
}

void WarpSession::setPresharedKey(const uint8_t psk[32]) {
    if (psk) {
        std::memcpy(psk_, psk, 32);
    } else {
        secureZero(psk_, sizeof(psk_));
    }
}

void WarpSession::reset() {
    secureZero(ephemeralPriv_, sizeof(ephemeralPriv_));
    secureZero(ephemeralPub_, sizeof(ephemeralPub_));
    secureZero(chainingKey_, sizeof(chainingKey_));
    secureZero(hash_, sizeof(hash_));
    secureZero(sendKey_, sizeof(sendKey_));
    secureZero(recvKey_, sizeof(recvKey_));
    localIndex_ = 0;
    remoteIndex_ = 0;
    sendCounter_ = 0;
    recvMaxCounter_ = 0;
    replayBitmap_ = 0;
    hasReceived_ = false;
    established_ = false;
}

bool WarpSession::buildHandshakeInit(uint8_t outPacket[kHandshakeInitSize],
                                     const uint8_t ephemeralPriv[32],
                                     uint32_t senderIndex,
                                     uint64_t unixSec,
                                     uint32_t unixNsec) {
    reset();
    localIndex_ = senderIndex;
    std::memcpy(ephemeralPriv_, ephemeralPriv, 32);
    x25519Clamp(ephemeralPriv_);
    x25519Base(ephemeralPub_, ephemeralPriv_);

    // Initial chaining key C = Hash(Construction)
    blake2s(chainingKey_, 32, nullptr, 0,
            reinterpret_cast<const uint8_t*>(kConstruction), sizeof(kConstruction) - 1);
    // Initial hash H = Hash(C || Identifier)
    std::memcpy(hash_, chainingKey_, 32);
    mixHash(hash_, reinterpret_cast<const uint8_t*>(kIdentifier), sizeof(kIdentifier) - 1);
    // H = Hash(H || Sr_pub)
    mixHash(hash_, peerPub_, 32);

    // Header: type=1, reserved[0..2]=WARP client_id, sender_index
    std::memset(outPacket, 0, kHandshakeInitSize);
    outPacket[0] = 1;
    outPacket[1] = reserved_[0];
    outPacket[2] = reserved_[1];
    outPacket[3] = reserved_[2];
    store32le(outPacket + 4, senderIndex);

    // Ei_pub (bytes 8..39)
    std::memcpy(outPacket + 8, ephemeralPub_, 32);
    // C = KDF1(C, Ei_pub) -> temp via wgKdf2 (ignore second output)
    uint8_t dummy[32];
    wgKdf2(chainingKey_, dummy, chainingKey_, ephemeralPub_, 32);
    mixHash(hash_, ephemeralPub_, 32);

    // (C, k) = KDF2(C, DH(Ei_priv, Sr_pub))
    uint8_t dhEs[32];
    x25519(dhEs, ephemeralPriv_, peerPub_);
    uint8_t key[32];
    wgKdf2(chainingKey_, key, chainingKey_, dhEs, 32);
    secureZero(dhEs, sizeof(dhEs));

    // encrypted_static (bytes 40..87 = 32 + 16 tag)
    aeadEncrypt(outPacket + 40, staticPub_, 32, hash_, 32, 0, key);
    mixHash(hash_, outPacket + 40, 48);

    // (C, k) = KDF2(C, DH(Si_priv, Sr_pub))
    uint8_t dhSs[32];
    x25519(dhSs, staticPriv_, peerPub_);
    wgKdf2(chainingKey_, key, chainingKey_, dhSs, 32);
    secureZero(dhSs, sizeof(dhSs));

    // encrypted_timestamp (bytes 88..115 = 12 + 16 tag)
    uint8_t ts[12];
    buildTai64n(ts, unixSec, unixNsec);
    aeadEncrypt(outPacket + 88, ts, 12, hash_, 32, 0, key);
    mixHash(hash_, outPacket + 88, 28);

    secureZero(key, sizeof(key));
    secureZero(dummy, sizeof(dummy));

    // mac1 (bytes 116..131), mac2 (bytes 132..147 = zeros)
    computeMac1(outPacket + 116, peerPub_, outPacket, 116);
    return true;
}

bool WarpSession::processHandshakeResponse(const uint8_t inPacket[kHandshakeRespSize],
                                           size_t inLen) {
    if (!inPacket || inLen < kHandshakeRespSize || inPacket[0] != 2) {
        return false;
    }
    const uint32_t senderIdx = load32le(inPacket + 4);
    const uint32_t receiverIdx = load32le(inPacket + 8);
    if (receiverIdx != localIndex_) {
        return false;
    }

    uint8_t c[32], h[32];
    std::memcpy(c, chainingKey_, 32);
    std::memcpy(h, hash_, 32);

    const uint8_t* erPub = inPacket + 12;
    uint8_t dummy[32];
    wgKdf2(c, dummy, c, erPub, 32);
    mixHash(h, erPub, 32);

    // DH(Ei_priv, Er_pub)
    uint8_t dhEe[32];
    x25519(dhEe, ephemeralPriv_, erPub);
    wgKdf2(c, dummy, c, dhEe, 32);
    secureZero(dhEe, sizeof(dhEe));

    // DH(Si_priv, Er_pub)
    uint8_t dhSe[32];
    x25519(dhSe, staticPriv_, erPub);
    wgKdf2(c, dummy, c, dhSe, 32);
    secureZero(dhSe, sizeof(dhSe));

    // Mix PSK (zeroed by default for Cloudflare WARP, optional 32-byte key for custom WireGuard)
    uint8_t tau[32], key[32];
    wgKdf3(c, tau, key, c, psk_, 32);
    mixHash(h, tau, 32);

    // Decrypt empty payload (bytes 44..59 = 16-byte tag)
    uint8_t emptyPt[1] = {};
    if (!aeadDecrypt(emptyPt, inPacket + 44, 16, h, 32, 0, key)) {
        secureZero(c, sizeof(c));
        secureZero(h, sizeof(h));
        secureZero(tau, sizeof(tau));
        secureZero(key, sizeof(key));
        secureZero(dummy, sizeof(dummy));
        return false;
    }
    mixHash(h, inPacket + 44, 16);

    // Derive transport keys: (T_send, T_recv) = KDF2(C, empty)
    wgKdf2(sendKey_, recvKey_, c, nullptr, 0);
    remoteIndex_ = senderIdx;
    sendCounter_ = 0;
    recvMaxCounter_ = 0;
    replayBitmap_ = 0;
    hasReceived_ = false;
    established_ = true;

    secureZero(c, sizeof(c));
    secureZero(h, sizeof(h));
    secureZero(tau, sizeof(tau));
    secureZero(key, sizeof(key));
    secureZero(dummy, sizeof(dummy));
    secureZero(ephemeralPriv_, sizeof(ephemeralPriv_));
    return true;
}

size_t WarpSession::encryptTransport(const uint8_t* inIp,
                                     size_t inLen,
                                     uint8_t* outPacket,
                                     size_t outCap) {
    if (!established_ || !outPacket || (inLen > 0 && !inIp)) return 0;
    // WireGuard Reject-After-Messages guard (2^64 - 2^13 - 1)
    if (sendCounter_ >= 0xFFFFFFFFFFFFE000ULL) return 0;
    // WireGuard pads plaintext to a multiple of 16 bytes.
    const size_t paddedLen = (inLen + 15u) & ~size_t(15u);
    const size_t totalLen = kTransportHeaderSize + paddedLen + kAeadTagSize;
    if (outCap < totalLen || paddedLen > 2048u) return 0;

    outPacket[0] = 4;
    outPacket[1] = reserved_[0];
    outPacket[2] = reserved_[1];
    outPacket[3] = reserved_[2];
    store32le(outPacket + 4, remoteIndex_);
    const uint64_t counter = sendCounter_++;
    store64le(outPacket + 8, counter);

    uint8_t padded[2048];
    if (inIp && inLen > 0) {
        std::memcpy(padded, inIp, inLen);
    }
    if (paddedLen > inLen) {
        std::memset(padded + inLen, 0, paddedLen - inLen);
    }
    aeadEncrypt(outPacket + kTransportHeaderSize, padded, paddedLen, nullptr, 0, counter, sendKey_);
    secureZero(padded, paddedLen);
    return totalLen;
}

size_t WarpSession::buildKeepalive(uint8_t* outPacket, size_t outCap) {
    return encryptTransport(nullptr, 0, outPacket, outCap);
}

bool WarpSession::checkAndUpdateReplay(uint64_t counter) {
    if (!hasReceived_) {
        hasReceived_ = true;
        recvMaxCounter_ = counter;
        replayBitmap_ = 1ULL;
        return true;
    }
    if (counter > recvMaxCounter_) {
        const uint64_t diff = counter - recvMaxCounter_;
        if (diff >= 64ULL) {
            replayBitmap_ = 1ULL;
        } else {
            replayBitmap_ = (replayBitmap_ << diff) | 1ULL;
        }
        recvMaxCounter_ = counter;
        return true;
    }
    const uint64_t diff = recvMaxCounter_ - counter;
    if (diff >= 64ULL) {
        return false;
    }
    const uint64_t bit = 1ULL << diff;
    if (replayBitmap_ & bit) {
        return false;
    }
    replayBitmap_ |= bit;
    return true;
}

int32_t WarpSession::decryptTransport(const uint8_t* inPacket,
                                      size_t inLen,
                                      uint8_t* outIp,
                                      size_t outCap) {
    if (!established_ || !inPacket || inLen < kTransportHeaderSize + kAeadTagSize) {
        return -1;
    }
    if (inPacket[0] != 4) return -1;
    const uint32_t receiverIdx = load32le(inPacket + 4);
    if (receiverIdx != localIndex_) return -1;
    const uint64_t counter = load64le(inPacket + 8);
    const size_t ctLen = inLen - kTransportHeaderSize;
    const size_t ptLen = ctLen - kAeadTagSize;
    if (ptLen > outCap) return -1;

    if (!aeadDecrypt(outIp, inPacket + kTransportHeaderSize, ctLen, nullptr, 0, counter, recvKey_)) {
        return -1;
    }
    if (!checkAndUpdateReplay(counter)) {
        return -1;
    }
    if (ptLen == 0) {
        return 0; // Keepalive
    }
    // Trim trailing padding using IPv4/IPv6 header length when valid.
    if (ptLen >= 20) {
        const uint8_t version = static_cast<uint8_t>((outIp[0] >> 4) & 0x0F);
        if (version == 4) {
            const size_t ipLen = (static_cast<size_t>(outIp[2]) << 8) | outIp[3];
            if (ipLen >= 20 && ipLen <= ptLen) return static_cast<int32_t>(ipLen);
        } else if (version == 6 && ptLen >= 40) {
            const size_t ipLen = 40u + ((static_cast<size_t>(outIp[4]) << 8) | outIp[5]);
            if (ipLen >= 40 && ipLen <= ptLen) return static_cast<int32_t>(ipLen);
        }
    }
    return static_cast<int32_t>(ptLen);
}

} // namespace veildns::warp
