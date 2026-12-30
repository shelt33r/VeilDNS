#include "DnsTransport.hpp"
#include "DnsCore/TlsFragmenter.hpp"

#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <security.h>
#include <schannel.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <thread>

namespace desktop {
namespace {

struct ParsedEndpoint {
    std::string host;
    int port = 443;
    std::string path = "/dns-query";
};

ParsedEndpoint parseEndpoint(const DnsUpstream& u) {
    ParsedEndpoint res;
    res.port = (u.port >= 1 && u.port <= 65535) ? u.port : (u.protocol == "dot" ? 853 : 443);
    std::string s = u.endpoint;
    if (s.rfind("https://", 0) == 0) s = s.substr(8);
    else if (s.rfind("tls://", 0) == 0) s = s.substr(6);

    size_t slash = s.find('/');
    std::string hostPort = (slash == std::string::npos) ? s : s.substr(0, slash);
    res.path = (slash == std::string::npos) ? "/dns-query" : s.substr(slash);
    if (res.path.empty()) res.path = "/dns-query";

    size_t colon = hostPort.rfind(':');
    if (colon != std::string::npos && hostPort.find(']') == std::string::npos) {
        res.host = hostPort.substr(0, colon);
        int p = std::atoi(hostPort.substr(colon + 1).c_str());
        if (p >= 1 && p <= 65535) res.port = p;
    } else {
        res.host = hostPort;
    }
    return res;
}

bool sendAll(SOCKET sock, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = send(sock, reinterpret_cast<const char*>(data + sent), static_cast<int>(len - sent), 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool sendFragmented(SOCKET sock, const uint8_t* data, size_t len, bool fragment, int chunkSize) {
    if (!fragment || chunkSize <= 0 || !veildns::isTlsClientHello(data, len)) {
        return sendAll(sock, data, len);
    }
    constexpr size_t kMaxChunks = 512;
    veildns::FragmentChunk chunks[kMaxChunks];
    size_t n = veildns::computeClientHelloChunks(data, len, static_cast<size_t>(chunkSize), chunks, kMaxChunks);
    if (n <= kMaxChunks) {
        for (size_t i = 0; i < n; ++i) {
            if (!sendAll(sock, data + chunks[i].offset, chunks[i].length)) return false;
            if (chunks[i].delayMs > 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(chunks[i].delayMs));
            }
        }
        return true;
    }
    for (size_t off = 0; off < len; off += static_cast<size_t>(chunkSize)) {
        size_t step = (std::min)(static_cast<size_t>(chunkSize), len - off);
        if (!sendAll(sock, data + off, step)) return false;
    }
    return true;
}

SOCKET connectTcp(const std::string& target, int port, int timeoutMs) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    char portStr[16];
    std::snprintf(portStr, sizeof(portStr), "%d", port);

    addrinfo* list = nullptr;
    if (getaddrinfo(target.c_str(), portStr, &hints, &list) != 0 || !list) {
        return INVALID_SOCKET;
    }

    SOCKET sock = INVALID_SOCKET;
    for (addrinfo* p = list; p; p = p->ai_next) {
        SOCKET s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == INVALID_SOCKET) continue;

        BOOL nodelay = TRUE;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

        u_long nonblock = 1;
        ioctlsocket(s, FIONBIO, &nonblock);
        int rc = connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen));
        if (rc == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wfds, efds;
            FD_ZERO(&wfds); FD_ZERO(&efds);
            FD_SET(s, &wfds); FD_SET(s, &efds);
            timeval tv{};
            tv.tv_sec = timeoutMs / 1000;
            tv.tv_usec = (timeoutMs % 1000) * 1000;
            int sel = select(0, nullptr, &wfds, &efds, &tv);
            if (sel <= 0 || FD_ISSET(s, &efds)) {
                closesocket(s);
                continue;
            }
            int err = 0;
            int errLen = sizeof(err);
            getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &errLen);
            if (err != 0) {
                closesocket(s);
                continue;
            }
        } else if (rc == SOCKET_ERROR) {
            closesocket(s);
            continue;
        }

        nonblock = 0;
        ioctlsocket(s, FIONBIO, &nonblock);
        DWORD tvMs = static_cast<DWORD>(timeoutMs);
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tvMs), sizeof(tvMs));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tvMs), sizeof(tvMs));
        sock = s;
        break;
    }

    freeaddrinfo(list);
    return sock;
}

class SchannelSession {
public:
    ~SchannelSession() { close(); }

    bool connectTls(const std::string& connectAddr,
                    const std::string& sniHost,
                    int port,
                    bool verifyCert,
                    bool fragmentClientHello,
                    int fragmentSize,
                    int timeoutMs = 4500) {
        sock_ = connectTcp(connectAddr, port, timeoutMs);
        if (sock_ == INVALID_SOCKET) return false;

        SCHANNEL_CRED cred{};
        cred.dwVersion = SCHANNEL_CRED_VERSION;
        cred.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;
        cred.dwFlags |= verifyCert ? SCH_CRED_AUTO_CRED_VALIDATION : SCH_CRED_MANUAL_CRED_VALIDATION;

        TimeStamp expiry{};
        if (AcquireCredentialsHandleA(nullptr, const_cast<SEC_CHAR*>(UNISP_NAME_A),
                                      SECPKG_CRED_OUTBOUND, nullptr, &cred,
                                      nullptr, nullptr, &credHandle_, &expiry) != SEC_E_OK) {
            close();
            return false;
        }
        hasCred_ = true;

        const DWORD reqFlags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                               ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY |
                               ISC_REQ_STREAM;

        SecBuffer outBuf{0, SECBUFFER_TOKEN, nullptr};
        SecBufferDesc outDesc{SECBUFFER_VERSION, 1, &outBuf};
        DWORD outFlags = 0;

        SECURITY_STATUS st = InitializeSecurityContextA(
            &credHandle_, nullptr, const_cast<SEC_CHAR*>(sniHost.c_str()),
            reqFlags, 0, 0, nullptr, 0, &ctxHandle_, &outDesc, &outFlags, &expiry);

        if (st != SEC_I_CONTINUE_NEEDED && st != SEC_E_OK) {
            if (outBuf.pvBuffer) FreeContextBuffer(outBuf.pvBuffer);
            close();
            return false;
        }
        hasCtx_ = true;

        if (outBuf.cbBuffer > 0 && outBuf.pvBuffer) {
            bool ok = sendFragmented(sock_, static_cast<uint8_t*>(outBuf.pvBuffer),
                                     outBuf.cbBuffer, fragmentClientHello, fragmentSize);
            FreeContextBuffer(outBuf.pvBuffer);
            if (!ok) { close(); return false; }
        }

        std::vector<uint8_t> inRaw;
        uint8_t chunk[4096];

        while (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
            if (inRaw.empty() || st == SEC_E_INCOMPLETE_MESSAGE) {
                int r = recv(sock_, reinterpret_cast<char*>(chunk), sizeof(chunk), 0);
                if (r <= 0) { close(); return false; }
                inRaw.insert(inRaw.end(), chunk, chunk + r);
            }

            SecBuffer inBufs[2];
            inBufs[0] = {static_cast<unsigned long>(inRaw.size()), SECBUFFER_TOKEN, inRaw.data()};
            inBufs[1] = {0, SECBUFFER_EMPTY, nullptr};
            SecBufferDesc inDesc{SECBUFFER_VERSION, 2, inBufs};

            SecBuffer outBuf2{0, SECBUFFER_TOKEN, nullptr};
            SecBufferDesc outDesc2{SECBUFFER_VERSION, 1, &outBuf2};

            st = InitializeSecurityContextA(
                &credHandle_, &ctxHandle_, const_cast<SEC_CHAR*>(sniHost.c_str()),
                reqFlags, 0, 0, &inDesc, 0, nullptr, &outDesc2, &outFlags, &expiry);

            if (st == SEC_E_INCOMPLETE_MESSAGE) {
                if (outBuf2.pvBuffer) FreeContextBuffer(outBuf2.pvBuffer);
                continue;
            }

            if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) {
                if (outBuf2.pvBuffer) FreeContextBuffer(outBuf2.pvBuffer);
                close();
                return false;
            }

            if (outBuf2.cbBuffer > 0 && outBuf2.pvBuffer) {
                bool ok = sendAll(sock_, static_cast<uint8_t*>(outBuf2.pvBuffer), outBuf2.cbBuffer);
                FreeContextBuffer(outBuf2.pvBuffer);
                if (!ok) { close(); return false; }
            }

            if (inBufs[1].BufferType == SECBUFFER_EXTRA && inBufs[1].cbBuffer > 0) {
                size_t extra = inBufs[1].cbBuffer;
                memmove(inRaw.data(), inRaw.data() + (inRaw.size() - extra), extra);
                inRaw.resize(extra);
            } else {
                inRaw.clear();
            }
        }

        if (QueryContextAttributesA(&ctxHandle_, SECPKG_ATTR_STREAM_SIZES, &sizes_) != SEC_E_OK) {
            close();
            return false;
        }
        return true;
    }

    bool write(const uint8_t* data, size_t len) {
        size_t offset = 0;
        while (offset < len) {
            size_t chunkLen = (std::min)(len - offset, static_cast<size_t>(sizes_.cbMaximumMessage));
            std::vector<uint8_t> buf(sizes_.cbHeader + chunkLen + sizes_.cbTrailer);
            std::memcpy(buf.data() + sizes_.cbHeader, data + offset, chunkLen);

            SecBuffer bufs[4];
            bufs[0] = {sizes_.cbHeader, SECBUFFER_STREAM_HEADER, buf.data()};
            bufs[1] = {static_cast<unsigned long>(chunkLen), SECBUFFER_DATA, buf.data() + sizes_.cbHeader};
            bufs[2] = {sizes_.cbTrailer, SECBUFFER_STREAM_TRAILER, buf.data() + sizes_.cbHeader + chunkLen};
            bufs[3] = {0, SECBUFFER_EMPTY, nullptr};
            SecBufferDesc desc{SECBUFFER_VERSION, 4, bufs};

            if (EncryptMessage(&ctxHandle_, 0, &desc, 0) != SEC_E_OK) return false;
            size_t total = bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer;
            if (!sendAll(sock_, buf.data(), total)) return false;
            offset += chunkLen;
        }
        return true;
    }

    bool readAll(std::vector<uint8_t>& out, size_t maxBytes = 65536, bool stopWhenDotComplete = false) {
        out.clear();
        std::vector<uint8_t> raw;
        uint8_t tmp[4096];
        while (out.size() < maxBytes) {
            if (raw.empty()) {
                int r = recv(sock_, reinterpret_cast<char*>(tmp), sizeof(tmp), 0);
                if (r <= 0) break;
                raw.insert(raw.end(), tmp, tmp + r);
            }
            while (!raw.empty()) {
                SecBuffer bufs[4];
                bufs[0] = {static_cast<unsigned long>(raw.size()), SECBUFFER_DATA, raw.data()};
                bufs[1] = {0, SECBUFFER_EMPTY, nullptr};
                bufs[2] = {0, SECBUFFER_EMPTY, nullptr};
                bufs[3] = {0, SECBUFFER_EMPTY, nullptr};
                SecBufferDesc desc{SECBUFFER_VERSION, 4, bufs};

                SECURITY_STATUS st = DecryptMessage(&ctxHandle_, &desc, 0, nullptr);
                if (st == SEC_E_INCOMPLETE_MESSAGE) {
                    int r = recv(sock_, reinterpret_cast<char*>(tmp), sizeof(tmp), 0);
                    if (r <= 0) return !out.empty();
                    raw.insert(raw.end(), tmp, tmp + r);
                    continue;
                }
                if (st == SEC_I_CONTEXT_EXPIRED) return true;
                if (st != SEC_E_OK) return !out.empty();

                for (int i = 1; i < 4; ++i) {
                    if (bufs[i].BufferType == SECBUFFER_DATA && bufs[i].cbBuffer > 0) {
                        const uint8_t* p = static_cast<const uint8_t*>(bufs[i].pvBuffer);
                        out.insert(out.end(), p, p + bufs[i].cbBuffer);
                    }
                }
                if (stopWhenDotComplete && out.size() >= 2) {
                    const size_t expected = (static_cast<size_t>(out[0]) << 8) | out[1];
                    if (out.size() >= 2 + expected) return true;
                }
                size_t extra = 0;
                for (int i = 1; i < 4; ++i) {
                    if (bufs[i].BufferType == SECBUFFER_EXTRA && bufs[i].cbBuffer > 0) {
                        extra = bufs[i].cbBuffer;
                    }
                }
                if (extra > 0) {
                    memmove(raw.data(), raw.data() + (raw.size() - extra), extra);
                    raw.resize(extra);
                } else {
                    raw.clear();
                }
            }
        }
        return !out.empty();
    }

    void close() {
        if (hasCtx_) { DeleteSecurityContext(&ctxHandle_); hasCtx_ = false; }
        if (hasCred_) { FreeCredentialsHandle(&credHandle_); hasCred_ = false; }
        if (sock_ != INVALID_SOCKET) { closesocket(sock_); sock_ = INVALID_SOCKET; }
    }

private:
    SOCKET sock_ = INVALID_SOCKET;
    CredHandle credHandle_{};
    CtxtHandle ctxHandle_{};
    SecPkgContext_StreamSizes sizes_{};
    bool hasCred_ = false;
    bool hasCtx_ = false;
};

bool forwardUdp53(const uint8_t* dnsQuery, size_t queryLen, const std::string& serverIp, std::vector<uint8_t>& outResp) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return false;
    DWORD tvMs = 3500;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tvMs), sizeof(tvMs));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    if (inet_pton(AF_INET, serverIp.c_str(), &addr.sin_addr) != 1) {
        closesocket(s);
        return false;
    }

    int sent = sendto(s, reinterpret_cast<const char*>(dnsQuery), static_cast<int>(queryLen), 0,
                      reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    if (sent <= 0) { closesocket(s); return false; }

    uint8_t buf[2048];
    int r = recvfrom(s, reinterpret_cast<char*>(buf), sizeof(buf), 0, nullptr, nullptr);
    closesocket(s);
    if (r < 12) return false;
    outResp.assign(buf, buf + r);
    return true;
}

} // namespace

bool DnsTransport::forward(const uint8_t* dnsQuery,
                           size_t queryLen,
                           const DnsUpstream& upstream,
                           bool verifyTlsCert,
                           bool tlsFragmentEnabled,
                           int tlsFragmentSize,
                           std::vector<uint8_t>& outResp) {
    outResp.clear();
    if (!dnsQuery || queryLen < 12) return false;

    if (upstream.protocol == "system") {
        std::string ip = upstream.bootstrapIp.empty() ? "1.1.1.1" : upstream.bootstrapIp;
        return forwardUdp53(dnsQuery, queryLen, ip, outResp);
    }

    ParsedEndpoint ep = parseEndpoint(upstream);
    std::string connectAddr = upstream.bootstrapIp.empty() ? ep.host : upstream.bootstrapIp;
    if (ep.host.empty()) return false;

    SchannelSession tls;
    if (!tls.connectTls(connectAddr, ep.host, ep.port, verifyTlsCert, tlsFragmentEnabled, tlsFragmentSize, 4500)) {
        return false;
    }

    if (upstream.protocol == "dot") {
        std::vector<uint8_t> frame(2 + queryLen);
        frame[0] = static_cast<uint8_t>((queryLen >> 8) & 0xFF);
        frame[1] = static_cast<uint8_t>(queryLen & 0xFF);
        std::memcpy(frame.data() + 2, dnsQuery, queryLen);
        if (!tls.write(frame.data(), frame.size())) return false;

        std::vector<uint8_t> resp;
        if (!tls.readAll(resp, 4096, true) || resp.size() < 14) return false;
        size_t dnsLen = (static_cast<size_t>(resp[0]) << 8) | resp[1];
        if (resp.size() < 2 + dnsLen) return false;
        outResp.assign(resp.begin() + 2, resp.begin() + 2 + dnsLen);
        return true;
    }

    // DoH HTTP/1.1 POST
    std::ostringstream hdr;
    hdr << "POST " << ep.path << " HTTP/1.1\r\n"
        << "Host: " << ep.host << "\r\n"
        << "Content-Type: application/dns-message\r\n"
        << "Accept: application/dns-message\r\n"
        << "Content-Length: " << queryLen << "\r\n"
        << "Connection: close\r\n\r\n";
    std::string reqHdr = hdr.str();
    std::vector<uint8_t> fullReq(reqHdr.size() + queryLen);
    std::memcpy(fullReq.data(), reqHdr.data(), reqHdr.size());
    std::memcpy(fullReq.data() + reqHdr.size(), dnsQuery, queryLen);

    if (!tls.write(fullReq.data(), fullReq.size())) return false;

    std::vector<uint8_t> httpResp;
    if (!tls.readAll(httpResp, 32768)) return false;

    std::string_view sv(reinterpret_cast<const char*>(httpResp.data()), httpResp.size());
    size_t sep = sv.find("\r\n\r\n");
    if (sep == std::string_view::npos) return false;
    std::string_view hdrView = sv.substr(0, sep);
    const size_t firstLineEnd = hdrView.find("\r\n");
    const std::string_view statusLine = (firstLineEnd == std::string_view::npos)
        ? hdrView : hdrView.substr(0, firstLineEnd);
    const size_t sp1 = statusLine.find(' ');
    if (sp1 == std::string_view::npos || statusLine.substr(0, 5) != "HTTP/") return false;
    const size_t codeStart = statusLine.find_first_not_of(' ', sp1);
    if (codeStart == std::string_view::npos || statusLine.substr(codeStart, 3) != "200") return false;
    const size_t codeEnd = codeStart + 3;
    if (codeEnd < statusLine.size() && statusLine[codeEnd] != ' ') return false;

    size_t bodyStart = sep + 4;
    if (bodyStart >= httpResp.size()) return false;

    // Decode Transfer-Encoding: chunked if present (case-insensitive substring check)
    std::string hdrLower(hdrView);
    for (char& ch : hdrLower) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    if (hdrLower.find("transfer-encoding:") != std::string::npos &&
        hdrLower.find("chunked") != std::string::npos) {
        outResp.clear();
        size_t pos = bodyStart;
        while (pos < httpResp.size()) {
            size_t lineEnd = sv.find("\r\n", pos);
            if (lineEnd == std::string_view::npos) break;
            size_t chunkSize = 0;
            for (size_t i = pos; i < lineEnd; ++i) {
                char c = sv[i];
                if (c == ';') break;
                if (c >= '0' && c <= '9') chunkSize = (chunkSize << 4) | static_cast<size_t>(c - '0');
                else if (c >= 'a' && c <= 'f') chunkSize = (chunkSize << 4) | static_cast<size_t>(10 + c - 'a');
                else if (c >= 'A' && c <= 'F') chunkSize = (chunkSize << 4) | static_cast<size_t>(10 + c - 'A');
                else break;
            }
            pos = lineEnd + 2;
            if (chunkSize == 0) break;
            if (pos + chunkSize > httpResp.size()) return false;
            outResp.insert(outResp.end(), httpResp.begin() + pos, httpResp.begin() + pos + chunkSize);
            pos += chunkSize;
            if (pos + 2 <= httpResp.size() && httpResp[pos] == '\r' && httpResp[pos + 1] == '\n') pos += 2;
        }
        return outResp.size() >= 12;
    }

    if (bodyStart + 12 > httpResp.size()) return false;
    size_t bodyLen = httpResp.size() - bodyStart;
    size_t clPos = hdrLower.find("content-length:");
    if (clPos != std::string::npos) {
        size_t valPos = clPos + 15;
        while (valPos < hdrLower.size() && (hdrLower[valPos] == ' ' || hdrLower[valPos] == '\t')) ++valPos;
        size_t parsedLen = 0;
        bool hasDigit = false;
        while (valPos < hdrLower.size() && hdrLower[valPos] >= '0' && hdrLower[valPos] <= '9') {
            hasDigit = true;
            parsedLen = parsedLen * 10 + static_cast<size_t>(hdrLower[valPos] - '0');
            ++valPos;
        }
        if (hasDigit && parsedLen <= bodyLen) {
            bodyLen = parsedLen;
        }
    }
    if (bodyLen < 12) return false;
    outResp.assign(httpResp.begin() + bodyStart, httpResp.begin() + bodyStart + bodyLen);
    return true;
}

std::vector<uint8_t> DnsTransport::buildTestQuery(const std::string& domain) {
    std::vector<uint8_t> q = {0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    size_t pos = 0;
    while (pos < domain.size()) {
        size_t dot = domain.find('.', pos);
        size_t end = (dot == std::string::npos) ? domain.size() : dot;
        size_t len = end - pos;
        q.push_back(static_cast<uint8_t>(len));
        for (size_t i = pos; i < end; ++i) q.push_back(static_cast<uint8_t>(domain[i]));
        if (dot == std::string::npos) break;
        pos = dot + 1;
    }
    q.push_back(0x00);
    q.push_back(0x00); q.push_back(0x01); // A
    q.push_back(0x00); q.push_back(0x01); // IN
    return q;
}

std::string DnsTransport::extractAnswerIps(const uint8_t* dnsResp, size_t len) {
    if (!dnsResp || len < 12) return "";
    uint16_t qd = static_cast<uint16_t>((dnsResp[4] << 8) | dnsResp[5]);
    uint16_t an = static_cast<uint16_t>((dnsResp[6] << 8) | dnsResp[7]);
    size_t off = 12;
    auto skipName = [&](size_t& o) {
        int guard = 0;
        while (o < len && ++guard < 64) {
            uint8_t l = dnsResp[o];
            if (l == 0) { ++o; return true; }
            if ((l & 0xC0) == 0xC0) { o += 2; return o <= len; }
            o += 1 + l;
        }
        return false;
    };
    for (uint16_t i = 0; i < qd; ++i) {
        if (!skipName(off) || off + 4 > len) return "";
        off += 4;
    }
    std::string out;
    for (uint16_t i = 0; i < an; ++i) {
        if (!skipName(off) || off + 10 > len) break;
        uint16_t type = static_cast<uint16_t>((dnsResp[off] << 8) | dnsResp[off + 1]);
        uint16_t rdlen = static_cast<uint16_t>((dnsResp[off + 8] << 8) | dnsResp[off + 9]);
        off += 10;
        if (off + rdlen > len) break;
        if (type == 1 && rdlen == 4) {
            char ip[32];
            std::snprintf(ip, sizeof(ip), "%u.%u.%u.%u", dnsResp[off], dnsResp[off + 1], dnsResp[off + 2], dnsResp[off + 3]);
            if (!out.empty()) out += ", ";
            out += ip;
        }
        off += rdlen;
    }
    return out;
}

long long DnsTransport::pingServer(const DnsUpstream& upstream,
                                   bool verifyTlsCert,
                                   bool tlsFragmentEnabled,
                                   int tlsFragmentSize) {
    if (upstream.protocol == "system") return -1;
    auto q = buildTestQuery("chatgpt.com");
    std::vector<uint8_t> resp;
    auto t0 = std::chrono::steady_clock::now();
    bool ok = forward(q.data(), q.size(), upstream, verifyTlsCert, tlsFragmentEnabled, tlsFragmentSize, resp);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    return (ok && resp.size() >= 12) ? (ms > 0 ? ms : 1) : -1;
}

std::vector<PortProbeResult> DnsTransport::testPorts(const DnsUpstream& upstream) {
    ParsedEndpoint ep = parseEndpoint(upstream);
    std::string host = upstream.bootstrapIp.empty() ? ep.host : upstream.bootstrapIp;
    std::vector<PortProbeResult> results;
    for (int port : {443, 8443, 853}) {
        auto t0 = std::chrono::steady_clock::now();
        SOCKET s = connectTcp(host, port, 2500);
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        bool ok = (s != INVALID_SOCKET);
        if (ok) closesocket(s);
        results.push_back({port, host, ok, ms});
    }
    return results;
}

DiagnosticSummary DnsTransport::diagnose(const DnsUpstream& upstream,
                                         bool verifyTlsCert,
                                         bool tlsFragmentEnabled,
                                         int tlsFragmentSize) {
    auto q = buildTestQuery("example.com");
    std::vector<uint8_t> resp;
    auto t0 = std::chrono::steady_clock::now();
    bool ok = forward(q.data(), q.size(), upstream, verifyTlsCert, tlsFragmentEnabled, tlsFragmentSize, resp);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    if (ok && resp.size() >= 12) {
        std::string ips = extractAnswerIps(resp.data(), resp.size());
        return {true, ms, "example.com = " + (ips.empty() ? "NOERROR" : ips) + " (" + std::to_string(ms) + " ms)"};
    }
    return {false, ms, upstream.name + " unreachable (" + std::to_string(ms) + " ms)"};
}

} // namespace desktop
