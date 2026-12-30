#include "WindowsSystem.hpp"
#include "DesktopConfig.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <shellapi.h>
#include <winhttp.h>

#include <cstdio>
#include <fstream>
#include <sstream>
#include <thread>

namespace desktop {
namespace {

std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string wideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

int runHiddenProcess(const std::wstring& cmdLine) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};

    std::wstring mutableCmd = cmdLine;
    if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return -1;
    }
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return static_cast<int>(exitCode);
}

bool setRegString(HKEY root, const wchar_t* subKey, const wchar_t* valueName, const wchar_t* data) {
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(root, subKey, 0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    LSTATUS st = RegSetValueExW(hKey, valueName, 0, REG_SZ,
                                reinterpret_cast<const BYTE*>(data),
                                static_cast<DWORD>((wcslen(data) + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);
    return st == ERROR_SUCCESS;
}

bool setRegDword(HKEY root, const wchar_t* subKey, const wchar_t* valueName, DWORD data) {
    HKEY hKey = nullptr;
    if (RegCreateKeyExW(root, subKey, 0, nullptr, 0, KEY_WRITE, nullptr, &hKey, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    LSTATUS st = RegSetValueExW(hKey, valueName, 0, REG_DWORD,
                                reinterpret_cast<const BYTE*>(&data), sizeof(data));
    RegCloseKey(hKey);
    return st == ERROR_SUCCESS;
}

void deleteRegValue(HKEY root, const wchar_t* subKey, const wchar_t* valueName) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_WRITE, &hKey) == ERROR_SUCCESS) {
        RegDeleteValueW(hKey, valueName);
        RegCloseKey(hKey);
    }
}

std::string backupDnsPath() {
    return dataDirectoryPath() + "\\dns_backup.txt";
}

} // namespace

bool WindowsSystem::isRunningAsAdmin() {
    BOOL isAdmin = FALSE;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminGroup = nullptr;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        CheckTokenMembership(nullptr, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin != FALSE;
}

std::vector<NetworkAdapterInfo> WindowsSystem::listNetworkAdapters() {
    std::vector<NetworkAdapterInfo> out;
    ULONG bufSize = 15000;
    std::vector<uint8_t> buf(bufSize);

    ULONG ret = GetAdaptersAddresses(AF_UNSPEC,
                                     GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                     nullptr,
                                     reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()),
                                     &bufSize);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        buf.resize(bufSize);
        ret = GetAdaptersAddresses(AF_UNSPEC,
                                   GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                   nullptr,
                                   reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()),
                                   &bufSize);
    }
    if (ret != NO_ERROR) return out;

    for (auto* a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); a; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->IfType == IF_TYPE_TUNNEL) continue;
        if (a->OperStatus != IfOperStatusUp) continue;

        NetworkAdapterInfo info;
        info.alias = wideToUtf8(a->FriendlyName ? a->FriendlyName : L"");
        info.description = wideToUtf8(a->Description ? a->Description : L"");
        info.isUp = true;

        for (auto* d = a->FirstDnsServerAddress; d; d = d->Next) {
            if (!d->Address.lpSockaddr) continue;
            char ipBuf[INET6_ADDRSTRLEN] = {};
            if (d->Address.lpSockaddr->sa_family == AF_INET) {
                auto* sin = reinterpret_cast<sockaddr_in*>(d->Address.lpSockaddr);
                inet_ntop(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf));
            } else if (d->Address.lpSockaddr->sa_family == AF_INET6) {
                auto* sin6 = reinterpret_cast<sockaddr_in6*>(d->Address.lpSockaddr);
                inet_ntop(AF_INET6, &sin6->sin6_addr, ipBuf, sizeof(ipBuf));
            }
            if (ipBuf[0]) info.dnsServers.emplace_back(ipBuf);
        }
        if (!info.alias.empty()) out.push_back(std::move(info));
    }
    return out;
}

bool WindowsSystem::applyLocalDnsToAdapter(const std::string& adapterAlias,
                                           const std::string& ipv4Dns,
                                           bool enableIpv6,
                                           std::string& outLog) {
    if (adapterAlias.empty()) {
        outLog = "No network adapter selected";
        return false;
    }
    if (!isRunningAsAdmin()) {
        outLog = "Administrator rights required to change adapter DNS";
        return false;
    }

    const std::string targetIp = (ipv4Dns == "127.0.0.53" || ipv4Dns == "127.0.0.54")
        ? ipv4Dns
        : "127.0.0.1";

    // Save backup of current DNS servers once
    auto adapters = listNetworkAdapters();
    for (const auto& a : adapters) {
        if (a.alias == adapterAlias) {
            const bool alreadyLocal = !a.dnsServers.empty() && a.dnsServers[0].rfind("127.0.0.", 0) == 0;
            if (!alreadyLocal) {
                std::ofstream ofs(backupDnsPath(), std::ios::trunc);
                if (ofs.is_open()) {
                    for (size_t i = 0; i < a.dnsServers.size(); ++i) {
                        if (i > 0) ofs << ",";
                        ofs << a.dnsServers[i];
                    }
                }
            }
            break;
        }
    }

    std::wstring aliasW = utf8ToWide(adapterAlias);
    // Strip embedded quotes so netsh argument quoting cannot break
    aliasW.erase(std::remove(aliasW.begin(), aliasW.end(), L'"'), aliasW.end());
    std::wstring cmd4 = L"netsh interface ipv4 set dnsservers name=\"" + aliasW + L"\" source=static address=" + utf8ToWide(targetIp) + L" validate=no";
    int rc4 = runHiddenProcess(cmd4);
    if (enableIpv6) {
        std::wstring cmd6 = L"netsh interface ipv6 set dnsservers name=\"" + aliasW + L"\" source=static address=::1 validate=no";
        runHiddenProcess(cmd6);
    }
    flushWindowsDnsCache();
    if (rc4 == 0) {
        outLog = enableIpv6
            ? "Adapter DNS -> " + targetIp + " + ::1 (" + adapterAlias + "), cache flushed"
            : "Adapter DNS -> " + targetIp + " (" + adapterAlias + "), cache flushed";
        return true;
    }
    outLog = "Failed to set DNS on adapter " + adapterAlias;
    return false;
}

bool WindowsSystem::restoreAdapterDns(const std::string& adapterAlias, std::string& outLog) {
    if (adapterAlias.empty()) {
        outLog = "No network adapter selected";
        return false;
    }
    std::wstring aliasW = utf8ToWide(adapterAlias);
    aliasW.erase(std::remove(aliasW.begin(), aliasW.end(), L'"'), aliasW.end());

    // Prefer restoring backed-up static DNS entries if dns_backup.txt exists and is non-empty
    std::string backupContent;
    {
        std::ifstream ifs(backupDnsPath());
        if (ifs.is_open()) {
            std::getline(ifs, backupContent);
        }
    }
    std::vector<std::string> backedUpV4;
    if (!backupContent.empty()) {
        size_t pos = 0;
        while (pos < backupContent.size()) {
            size_t comma = backupContent.find(',', pos);
            size_t end = (comma == std::string::npos) ? backupContent.size() : comma;
            std::string ip = backupContent.substr(pos, end - pos);
            if (!ip.empty() && ip.rfind("127.0.0.", 0) != 0 && ip.find(':') == std::string::npos) {
                backedUpV4.push_back(ip);
            }
            if (comma == std::string::npos) break;
            pos = comma + 1;
        }
    }

    int rc4 = 0;
    if (!backedUpV4.empty()) {
        rc4 = runHiddenProcess(L"netsh interface ipv4 set dnsservers name=\"" + aliasW + L"\" source=static address=" + utf8ToWide(backedUpV4[0]) + L" validate=no");
        for (size_t i = 1; i < backedUpV4.size(); ++i) {
            runHiddenProcess(L"netsh interface ipv4 add dnsservers name=\"" + aliasW + L"\" address=" + utf8ToWide(backedUpV4[i]) + L" index=" + std::to_wstring(i + 1) + L" validate=no");
        }
    } else {
        rc4 = runHiddenProcess(L"netsh interface ipv4 set dnsservers name=\"" + aliasW + L"\" source=dhcp");
    }
    std::wstring cmd6 = L"netsh interface ipv6 set dnsservers name=\"" + aliasW + L"\" source=dhcp";
    runHiddenProcess(cmd6);
    flushWindowsDnsCache();
    outLog = (rc4 == 0)
        ? (backedUpV4.empty()
            ? "Adapter DNS restored to DHCP (" + adapterAlias + ")"
            : "Adapter DNS restored from backup (" + adapterAlias + ")")
        : "Could not restore DNS on " + adapterAlias + " (run as Admin)";
    return rc4 == 0;
}

bool WindowsSystem::isBrowserDohDisabledByPolicy() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Google\\Chrome", 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    wchar_t buf[64] = {};
    DWORD size = sizeof(buf);
    DWORD type = 0;
    LSTATUS st = RegQueryValueExW(hKey, L"DnsOverHttpsMode", nullptr, &type, reinterpret_cast<BYTE*>(buf), &size);
    RegCloseKey(hKey);
    return (st == ERROR_SUCCESS && wcscmp(buf, L"off") == 0);
}

bool WindowsSystem::setBrowserDohDisabled(bool disable, std::string& outLog) {
    if (!isRunningAsAdmin()) {
        outLog = "Administrator rights required to change browser DoH policy";
        return false;
    }
    const wchar_t* chromeKey = L"SOFTWARE\\Policies\\Google\\Chrome";
    const wchar_t* edgeKey = L"SOFTWARE\\Policies\\Microsoft\\Edge";
    const wchar_t* braveKey = L"SOFTWARE\\Policies\\BraveSoftware\\Brave";
    const wchar_t* ffKey = L"SOFTWARE\\Policies\\Mozilla\\Firefox\\DNSOverHTTPS";

    if (disable) {
        setRegString(HKEY_LOCAL_MACHINE, chromeKey, L"DnsOverHttpsMode", L"off");
        setRegString(HKEY_LOCAL_MACHINE, edgeKey, L"DnsOverHttpsMode", L"off");
        setRegString(HKEY_LOCAL_MACHINE, braveKey, L"DnsOverHttpsMode", L"off");
        setRegDword(HKEY_LOCAL_MACHINE, ffKey, L"Enabled", 0);
        outLog = "✓ Browser built-in DoH disabled by policy (restart browser to apply)";
    } else {
        deleteRegValue(HKEY_LOCAL_MACHINE, chromeKey, L"DnsOverHttpsMode");
        deleteRegValue(HKEY_LOCAL_MACHINE, edgeKey, L"DnsOverHttpsMode");
        deleteRegValue(HKEY_LOCAL_MACHINE, braveKey, L"DnsOverHttpsMode");
        deleteRegValue(HKEY_LOCAL_MACHINE, ffKey, L"Enabled");
        outLog = "✓ Browser built-in DoH policy restored";
    }
    return true;
}

bool WindowsSystem::isWebRtcLeakProtectedByPolicy() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Policies\\Google\\Chrome", 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    wchar_t buf[64] = {};
    DWORD size = sizeof(buf);
    DWORD type = 0;
    LSTATUS st = RegQueryValueExW(hKey, L"WebRtcIPHandlingPolicy", nullptr, &type, reinterpret_cast<BYTE*>(buf), &size);
    RegCloseKey(hKey);
    return (st == ERROR_SUCCESS && wcscmp(buf, L"disable_non_proxied_udp") == 0);
}

bool WindowsSystem::setWebRtcLeakProtected(bool enable, std::string& outLog) {
    static constexpr const wchar_t* kKeys[] = {
        L"Software\\Policies\\Google\\Chrome",
        L"Software\\Policies\\Microsoft\\Edge",
        L"Software\\Policies\\BraveSoftware\\Brave-Browser",
        L"Software\\Policies\\Yandex\\YandexBrowser"
    };
    if (enable) {
        for (const wchar_t* key : kKeys) {
            setRegString(HKEY_CURRENT_USER, key, L"WebRtcIPHandlingPolicy", L"disable_non_proxied_udp");
        }
        outLog = "✓ WebRTC leak protection enabled (disable_non_proxied_udp; restart browser to apply)";
    } else {
        for (const wchar_t* key : kKeys) {
            deleteRegValue(HKEY_CURRENT_USER, key, L"WebRtcIPHandlingPolicy");
        }
        outLog = "✓ WebRTC leak protection policy removed";
    }
    return true;
}

bool WindowsSystem::setQuicFirewallBlocked(bool block, std::string& outLog) {
    if (!isRunningAsAdmin()) {
        outLog = "Administrator rights required for Windows Firewall rules";
        return false;
    }
    runHiddenProcess(L"netsh advfirewall firewall delete rule name=\"VeilDNS Block QUIC UDP 443\"");
    if (block) {
        int rc = runHiddenProcess(
            L"netsh advfirewall firewall add rule name=\"VeilDNS Block QUIC UDP 443\" "
            L"dir=out action=block protocol=UDP remoteport=443 enable=yes");
        outLog = (rc == 0) ? "✓ Firewall rule active: UDP:443 QUIC blocked" : "Failed to add QUIC firewall rule";
        return rc == 0;
    }
    outLog = "✓ Firewall rule removed: UDP:443 QUIC allowed";
    return true;
}

bool WindowsSystem::isAutostartEnabled() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD size = 0;
    LSTATUS st = RegQueryValueExW(hKey, L"VeilDNS", nullptr, nullptr, nullptr, &size);
    RegCloseKey(hKey);
    return st == ERROR_SUCCESS;
}

bool WindowsSystem::setAutostart(bool enable) {
    const wchar_t* runKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
    if (enable) {
        wchar_t exePath[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        std::wstring val = std::wstring(L"\"") + exePath + L"\" --minimized";
        return setRegString(HKEY_CURRENT_USER, runKey, L"VeilDNS", val.c_str());
    }
    deleteRegValue(HKEY_CURRENT_USER, runKey, L"VeilDNS");
    return true;
}

void WindowsSystem::flushWindowsDnsCache() {
    runHiddenProcess(L"ipconfig /flushdns");
}

bool WindowsSystem::downloadHttpsText(const std::string& url, std::string& outBody) {
    outBody.clear();
    std::wstring wurl = utf8ToWide(url);
    URL_COMPONENTS comp{};
    comp.dwStructSize = sizeof(comp);
    wchar_t host[256] = {};
    wchar_t path[1024] = {};
    comp.lpszHostName = host; comp.dwHostNameLength = 256;
    comp.lpszUrlPath = path; comp.dwUrlPathLength = 1024;
    if (!WinHttpCrackUrl(wurl.c_str(), 0, 0, &comp)) return false;

    HINTERNET hSession = WinHttpOpen(L"VeilDNS/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return false;
    WinHttpSetTimeouts(hSession, 5000, 5000, 8000, 12000);

    HINTERNET hConnect = WinHttpConnect(hSession, host, comp.nPort, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); return false; }

    DWORD flags = (comp.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hReq = WinHttpOpenRequest(hConnect, L"GET", path, nullptr,
                                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hReq) { WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); return false; }

    bool ok = false;
    if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hReq, nullptr)) {
        DWORD status = 0;
        DWORD statusLen = sizeof(status);
        WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusLen, WINHTTP_NO_HEADER_INDEX);
        if (status >= 200 && status < 300) {
            DWORD avail = 0;
            while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
                std::vector<char> chunk(avail);
                DWORD read = 0;
                if (WinHttpReadData(hReq, chunk.data(), avail, &read) && read > 0) {
                    outBody.append(chunk.data(), read);
                }
                if (outBody.size() > 25u * 1024u * 1024u) break;
            }
            ok = !outBody.empty();
        }
    }
    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return ok;
}

static HWND findVeilDnsWindow() {
    HWND found = nullptr;
    EnumWindows([](HWND hwnd, LPARAM lParam) -> BOOL {
        if (!IsWindowVisible(hwnd) && !IsIconic(hwnd)) return TRUE;
        wchar_t title[128] = {};
        GetWindowTextW(hwnd, title, 128);
        if (wcsncmp(title, L"VeilDNS Desktop", 15) == 0) {
            *reinterpret_cast<HWND*>(lParam) = hwnd;
            return FALSE;
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&found));
    return found;
}

bool WindowsSystem::openUiWindow(int port) {
    // Prevent opening duplicate windows: if already open, restore and focus it.
    if (HWND existing = findVeilDnsWindow()) {
        if (IsIconic(existing)) ShowWindow(existing, SW_RESTORE);
        SetForegroundWindow(existing);
        return true;
    }

    std::wstring url = L"http://127.0.0.1:" + std::to_wstring(port);
    // Dedicated profile dir so Edge/Chrome honours --window-size even when main browser is open.
    std::wstring profileDir = utf8ToWide(dataDirectoryPath() + "\\ui_profile");
    CreateDirectoryW(profileDir.c_str(), nullptr);

    const wchar_t* edgePaths[] = {
        L"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
        L"C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
        L"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
    };
    bool launched = false;
    for (const auto* exe : edgePaths) {
        if (GetFileAttributesW(exe) != INVALID_FILE_ATTRIBUTES) {
            std::wstring params =
                L"--app=" + url +
                L" --user-data-dir=\"" + profileDir + L"\"" +
                L" --window-size=640,620 --no-first-run --no-default-browser-check";
            HINSTANCE r = ShellExecuteW(nullptr, L"open", exe, params.c_str(), nullptr, SW_SHOWNORMAL);
            if (reinterpret_cast<intptr_t>(r) > 32) {
                launched = true;
                break;
            }
        }
    }
    if (!launched) {
        HINSTANCE r = ShellExecuteW(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        launched = reinterpret_cast<intptr_t>(r) > 32;
    }

    // Explicitly resize & center the app window once it appears (in case OS/browser ignored --window-size).
    std::thread([]() {
        for (int attempt = 0; attempt < 25; ++attempt) {
            Sleep(100);
            HWND found = findVeilDnsWindow();
            if (found) {
                ShowWindow(found, SW_RESTORE);
                const int w = 640;
                const int h = 620;
                const int x = (GetSystemMetrics(SM_CXSCREEN) - w) / 2;
                const int y = (GetSystemMetrics(SM_CYSCREEN) - h) / 2;
                SetWindowPos(found, nullptr, x, y, w, h, SWP_NOZORDER | SWP_SHOWWINDOW);
                break;
            }
        }
    }).detach();

    return launched;
}

void WindowsSystem::closeUiWindow() {
    EnumWindows([](HWND hwnd, LPARAM) -> BOOL {
        if (!IsWindowVisible(hwnd) && !IsIconic(hwnd)) return TRUE;
        wchar_t title[128] = {};
        GetWindowTextW(hwnd, title, 128);
        if (wcsncmp(title, L"VeilDNS Desktop", 15) == 0) {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        return TRUE;
    }, 0);
}

bool WindowsSystem::copyTextToClipboard(const std::string& text) {
    if (!OpenClipboard(nullptr)) return false;
    EmptyClipboard();
    bool ok = false;
    std::wstring wtext = utf8ToWide(text);
    const size_t bytes = (wtext.size() + 1) * sizeof(wchar_t);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hg) {
        void* ptr = GlobalLock(hg);
        if (ptr) {
            std::memcpy(ptr, wtext.c_str(), bytes);
            GlobalUnlock(hg);
            if (SetClipboardData(CF_UNICODETEXT, hg) != nullptr) {
                ok = true;
                hg = nullptr; // ownership transferred to clipboard
            }
        }
        if (hg) GlobalFree(hg);
    }
    CloseClipboard();
    return ok;
}

std::string WindowsSystem::readTextFromClipboard() {
    std::string out;
    if (!OpenClipboard(nullptr)) return out;
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    if (h) {
        const wchar_t* p = static_cast<const wchar_t*>(GlobalLock(h));
        if (p) {
            out = wideToUtf8(p);
            GlobalUnlock(h);
        }
    }
    CloseClipboard();
    return out;
}

bool WindowsSystem::saveTextFile(const std::string& filename, const std::string& text) {
    std::ofstream ofs(filename, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return false;
    ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
    return ofs.good();
}

} // namespace desktop
