#include "WarpDesktop.hpp"
#include "DnsCore/DnsCore_CAPI.h"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <winhttp.h>

#include <ctime>
#include <fstream>
#include <sstream>
#include <vector>

namespace veildns::desktop {

namespace {

std::string getAppDataDir() {
    char buf[MAX_PATH] = {};
    const DWORD n = GetEnvironmentVariableA("APPDATA", buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return ".";
    std::string dir(buf, n);
    dir += "\\VeilDNS";
    CreateDirectoryA(dir.c_str(), nullptr);
    return dir;
}

std::string serializeCreds(const DesktopWarpCredentials& c) {
    std::ostringstream oss;
    oss << c.privateKeyB64 << "\n"
        << c.publicKeyB64 << "\n"
        << c.clientId << "\n"
        << c.token << "\n"
        << c.reservedB64 << "\n"
        << c.peerPublicKeyB64 << "\n"
        << c.endpointHost << "\n"
        << c.endpointPort << "\n"
        << c.assignedIpv4 << "\n"
        << c.assignedIpv6;
    return oss.str();
}

bool deserializeCreds(const std::string& text, DesktopWarpCredentials& out) {
    std::istringstream iss(text);
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(iss, line)) lines.push_back(line);
    if (lines.size() < 9) return false;
    out.privateKeyB64 = lines[0];
    out.publicKeyB64 = lines[1];
    out.clientId = lines[2];
    out.token = lines[3];
    out.reservedB64 = lines[4];
    out.peerPublicKeyB64 = lines[5];
    out.endpointHost = lines[6].empty() ? "engage.cloudflareclient.com" : lines[6];
    out.endpointPort = std::atoi(lines[7].c_str());
    if (out.endpointPort <= 0) out.endpointPort = 2408;
    out.assignedIpv4 = lines[8].empty() ? "172.16.0.2" : lines[8];
    if (lines.size() >= 10) out.assignedIpv6 = lines[9];
    return !out.privateKeyB64.empty() && !out.peerPublicKeyB64.empty();
}

} // namespace

std::string WarpDesktop::credentialsFilePath() {
    return getAppDataDir() + "\\warp_creds.dpapi";
}

bool WarpDesktop::saveCredentialsDpapi(const DesktopWarpCredentials& creds) {
    const std::string plain = serializeCreds(creds);
    DATA_BLOB inBlob{};
    inBlob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(plain.data()));
    inBlob.cbData = static_cast<DWORD>(plain.size());

    DATA_BLOB outBlob{};
    if (!CryptProtectData(&inBlob, L"VeilDNS WARP", nullptr, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return false;
    }

    std::ofstream f(credentialsFilePath(), std::ios::binary | std::ios::trunc);
    const bool ok = f.is_open() && f.write(reinterpret_cast<const char*>(outBlob.pbData), outBlob.cbData);
    LocalFree(outBlob.pbData);
    return ok;
}

bool WarpDesktop::loadCredentialsDpapi(DesktopWarpCredentials& outCreds) {
    std::ifstream f(credentialsFilePath(), std::ios::binary);
    if (!f.is_open()) return false;
    std::vector<BYTE> enc((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (enc.empty()) return false;

    DATA_BLOB inBlob{};
    inBlob.pbData = enc.data();
    inBlob.cbData = static_cast<DWORD>(enc.size());

    DATA_BLOB outBlob{};
    if (!CryptUnprotectData(&inBlob, nullptr, nullptr, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return false;
    }
    const std::string plain(reinterpret_cast<const char*>(outBlob.pbData), outBlob.cbData);
    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    return deserializeCreds(plain, outCreds);
}

bool WarpDesktop::clearCredentials() {
    return DeleteFileA(credentialsFilePath().c_str()) != 0;
}

bool WarpDesktop::generateKeypair(std::vector<uint8_t>& outPriv32, std::vector<uint8_t>& outPub32) {
    uint8_t seed[32] = {};
    if (BCryptGenRandom(nullptr, seed, sizeof(seed), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return false;
    }
    outPriv32.resize(32);
    outPub32.resize(32);
    veildns_warp_generate_keypair(seed, outPriv32.data(), outPub32.data());
    SecureZeroMemory(seed, sizeof(seed));
    return true;
}

bool WarpDesktop::isWintunAvailable() {
    HMODULE mod = LoadLibraryW(L"wintun.dll");
    if (!mod) return false;
    FreeLibrary(mod);
    return true;
}

namespace {

std::string b64EncodeBytes(const uint8_t* data, size_t len) {
    static const char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        const uint32_t a = data[i];
        const uint32_t b = (i + 1 < len) ? data[i + 1] : 0;
        const uint32_t c = (i + 2 < len) ? data[i + 2] : 0;
        const uint32_t t = (a << 16) | (b << 8) | c;
        out.push_back(kTbl[(t >> 18) & 63]);
        out.push_back(kTbl[(t >> 12) & 63]);
        out.push_back((i + 1 < len) ? kTbl[(t >> 6) & 63] : '=');
        out.push_back((i + 2 < len) ? kTbl[t & 63] : '=');
    }
    return out;
}

bool extractJsonStr(const std::string& json, const char* key, std::string& out) {
    const std::string needle = std::string("\"") + key + "\"";
    size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    pos = json.find('"', pos + 1);
    if (pos == std::string::npos) return false;
    ++pos;
    size_t end = json.find('"', pos);
    if (end == std::string::npos) return false;
    out = json.substr(pos, end - pos);
    return true;
}

std::string winHttpRequest(const wchar_t* host,
                           const wchar_t* path,
                           const wchar_t* method,
                           const std::string& body,
                           DWORD& outStatus) {
    outStatus = 0;
    HINTERNET hSession = WinHttpOpen(L"VeilDNS/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return {};
    WinHttpSetTimeouts(hSession, 6000, 6000, 8000, 8000);
    HINTERNET hConnect = WinHttpConnect(hSession, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); return {}; }
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, method, path, nullptr,
                                            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                            WINHTTP_FLAG_SECURE);
    if (!hRequest) { WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); return {}; }

    const wchar_t* hdr = L"Content-Type: application/json; charset=UTF-8\r\n";
    BOOL sent = WinHttpSendRequest(
        hRequest,
        body.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : hdr,
        body.empty() ? 0 : static_cast<DWORD>(-1),
        body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data()),
        static_cast<DWORD>(body.size()),
        static_cast<DWORD>(body.size()),
        0);

    std::string resp;
    if (sent && WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD statusSize = sizeof(outStatus);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &outStatus, &statusSize, WINHTTP_NO_HEADER_INDEX);
        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
            std::string chunk(avail, '\0');
            DWORD read = 0;
            if (WinHttpReadData(hRequest, chunk.data(), avail, &read) && read > 0) {
                resp.append(chunk.data(), read);
            } else {
                break;
            }
            if (resp.size() > 65536) break;
        }
    }
    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return resp;
}

} // namespace

bool WarpDesktop::registerNewAccount(DesktopWarpCredentials& outCreds, std::string& outError) {
    std::vector<uint8_t> priv, pub;
    if (!generateKeypair(priv, pub)) {
        outError = "Curve25519 keygen failed";
        return false;
    }
    const std::string privB64 = b64EncodeBytes(priv.data(), priv.size());
    const std::string pubB64 = b64EncodeBytes(pub.data(), pub.size());
    SecureZeroMemory(priv.data(), priv.size());

    std::time_t now = std::time(nullptr);
    std::tm utc{};
    gmtime_s(&utc, &now);
    char iso[32] = {};
    std::strftime(iso, sizeof(iso), "%Y-%m-%dT%H:%M:%S.000Z", &utc);

    std::ostringstream body;
    body << "{\"key\":\"" << pubB64 << "\",\"install_id\":\"\",\"fcm_token\":\"\","
         << "\"tos\":\"" << iso << "\",\"model\":\"Windows\",\"serial_number\":\"\",\"locale\":\"en_US\"}";

    DWORD status = 0;
    const std::string resp = winHttpRequest(L"api.cloudflareclient.com", L"/v0a2158/reg",
                                            L"POST", body.str(), status);
    if (status < 200 || status >= 300 || resp.empty()) {
        outError = "WARP API HTTP " + std::to_string(status);
        return false;
    }

    DesktopWarpCredentials creds;
    creds.privateKeyB64 = privB64;
    creds.publicKeyB64 = pubB64;
    extractJsonStr(resp, "id", creds.clientId);
    extractJsonStr(resp, "token", creds.token);
    if (!extractJsonStr(resp, "public_key", creds.peerPublicKeyB64) || creds.peerPublicKeyB64.empty()) {
        creds.peerPublicKeyB64 = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
    }
    std::string rawHost;
    if (extractJsonStr(resp, "host", rawHost) && !rawHost.empty()) {
        const size_t colon = rawHost.find(':');
        if (colon != std::string::npos) {
            creds.endpointHost = rawHost.substr(0, colon);
            const int p = std::atoi(rawHost.c_str() + colon + 1);
            if (p > 0) creds.endpointPort = p;
        } else {
            creds.endpointHost = rawHost;
        }
    }
    std::string v4;
    if (extractJsonStr(resp, "v4", v4) && !v4.empty()) {
        creds.assignedIpv4 = v4;
    }
    uint8_t res3[3] = {0, 0, 0};
    const size_t cidPos = resp.find("\"client_id\"");
    if (cidPos != std::string::npos) {
        const size_t br = resp.find('[', cidPos);
        if (br != std::string::npos) {
            int a = 0, b = 0, c = 0;
            if (sscanf_s(resp.c_str() + br, "[%d,%d,%d]", &a, &b, &c) == 3 ||
                sscanf_s(resp.c_str() + br, "[ %d , %d , %d ]", &a, &b, &c) == 3) {
                res3[0] = static_cast<uint8_t>(a & 0xFF);
                res3[1] = static_cast<uint8_t>(b & 0xFF);
                res3[2] = static_cast<uint8_t>(c & 0xFF);
            }
        }
    }
    creds.reservedB64 = b64EncodeBytes(res3, 3);

    if (!saveCredentialsDpapi(creds)) {
        outError = "DPAPI save failed";
        return false;
    }
    outCreds = creds;
    return true;
}

std::string WarpDesktop::fetchNearestColo() {
    DWORD status = 0;
    const std::string resp = winHttpRequest(L"1.1.1.1", L"/cdn-cgi/trace", L"GET", "", status);
    if (status < 200 || status >= 300) return {};
    std::istringstream iss(resp);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.rfind("colo=", 0) == 0) {
            std::string colo = line.substr(5);
            while (!colo.empty() && (colo.back() == '\r' || colo.back() == ' ')) colo.pop_back();
            return colo;
        }
    }
    return {};
}

} // namespace veildns::desktop
