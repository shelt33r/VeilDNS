#include "DesktopConfig.hpp"
#include "LocalDnsServer.hpp"
#include "WebUiServer.hpp"
#include "WindowsSystem.hpp"

#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>

#include <cstring>
#include <string>

namespace {

constexpr UINT WM_TRAYICON = WM_APP + 1;
constexpr UINT ID_TRAY_OPEN = 1001;
constexpr UINT ID_TRAY_TOGGLE = 1002;
constexpr UINT ID_TRAY_CLEAR_CACHE = 1003;
constexpr UINT ID_TRAY_EXIT = 1004;

desktop::WebUiServer* g_ui = nullptr;
desktop::LocalDnsServer* g_dns = nullptr;
const desktop::DesktopConfig* g_cfg = nullptr;
NOTIFYICONDATAW g_nid{};
bool g_exiting = false;

void handleTrayCommand(HWND /*hwnd*/, UINT cmd) {
    switch (cmd) {
        case ID_TRAY_OPEN:
            desktop::WindowsSystem::openUiWindow(desktop::WebUiServer::kPort);
            break;
        case ID_TRAY_TOGGLE:
            if (g_ui && g_dns) {
                if (g_dns->isRunning()) g_ui->stopProtection();
                else g_ui->startProtection();
            }
            break;
        case ID_TRAY_CLEAR_CACHE:
            if (g_dns) g_dns->clearCache();
            break;
        case ID_TRAY_EXIT:
            if (!g_exiting) {
                g_exiting = true;
                PostQuitMessage(0);
            }
            break;
    }
}

void showTrayMenu(HWND hwnd) {
    const bool en = (g_cfg && g_cfg->language == "en");
    POINT pt{};
    GetCursorPos(&pt);
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN, en ? L"Open VeilDNS" : L"Открыть VeilDNS");
    AppendMenuW(menu, MF_STRING, ID_TRAY_TOGGLE,
                (g_dns && g_dns->isRunning())
                    ? (en ? L"Stop protection" : L"Остановить защиту")
                    : (en ? L"Enable protection" : L"Включить защиту"));
    AppendMenuW(menu, MF_STRING, ID_TRAY_CLEAR_CACHE, en ? L"Clear DNS cache" : L"Сбросить кэш DNS");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, en ? L"Exit" : L"Выход");
    SetForegroundWindow(hwnd);
    UINT cmd = static_cast<UINT>(TrackPopupMenu(
        menu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, 0, hwnd, nullptr));
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
    if (cmd != 0) {
        handleTrayCommand(hwnd, cmd);
    }
}

LRESULT CALLBACK trayWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_TRAYICON:
            if (lParam == WM_LBUTTONUP || lParam == WM_LBUTTONDBLCLK) {
                desktop::WindowsSystem::openUiWindow(desktop::WebUiServer::kPort);
            } else if (lParam == WM_RBUTTONUP) {
                showTrayMenu(hwnd);
            }
            return 0;
        case WM_COMMAND:
            handleTrayCommand(hwnd, LOWORD(wParam));
            return 0;
        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
        case WM_ENDSESSION:
            if (wParam == TRUE) {
                if (g_dns && g_dns->isRunning() && g_ui) {
                    g_ui->stopProtection();
                }
                Shell_NotifyIconW(NIM_DELETE, &g_nid);
            }
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

} // namespace

int main(int argc, char* argv[]) {
    bool startMinimized = false;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--minimized") == 0) startMinimized = true;
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    // Single instance guard
    HANDLE hMutex = CreateMutexW(nullptr, TRUE, L"Local\\VeilDNS_Desktop_Mutex");
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        desktop::WindowsSystem::openUiWindow(desktop::WebUiServer::kPort);
        if (hMutex) CloseHandle(hMutex);
        WSACleanup();
        return 0;
    }

    desktop::DesktopConfig config;
    desktop::loadConfigFromDisk(config);

    desktop::LocalDnsServer dnsServer;
    desktop::WebUiServer uiServer(config, dnsServer);
    g_dns = &dnsServer;
    g_ui = &uiServer;
    g_cfg = &config;

    if (!uiServer.start()) {
        MessageBoxW(nullptr, L"Не удалось запустить локальный UI сервер (порт 17753).", L"VeilDNS", MB_ICONERROR);
        if (hMutex) CloseHandle(hMutex);
        WSACleanup();
        return 1;
    }

    HINSTANCE hInst = GetModuleHandleW(nullptr);
    HICON appIcon = LoadIconW(hInst, MAKEINTRESOURCEW(101));
    HICON trayIcon = static_cast<HICON>(LoadImageW(
        hInst, MAKEINTRESOURCEW(101), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
    if (!trayIcon) trayIcon = appIcon;
    if (!trayIcon) trayIcon = LoadIconW(nullptr, IDI_APPLICATION);

    WNDCLASSW wc{};
    wc.lpfnWndProc = trayWndProc;
    wc.hInstance = hInst;
    wc.hIcon = appIcon ? appIcon : trayIcon;
    wc.lpszClassName = L"VeilDNSTrayWindow";
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(WS_EX_TOOLWINDOW, wc.lpszClassName, L"VeilDNS", WS_POPUP,
                                0, 0, 0, 0, nullptr, nullptr, wc.hInstance, nullptr);

    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = hwnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    g_nid.uCallbackMessage = WM_TRAYICON;
    g_nid.hIcon = trayIcon;
    wcscpy_s(g_nid.szTip, L"VeilDNS — Local DNS Router");
    Shell_NotifyIconW(NIM_ADD, &g_nid);

    if (!startMinimized) {
        desktop::WindowsSystem::openUiWindow(desktop::WebUiServer::kPort);
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    // Restore adapter DNS & clean up gracefully on exit
    desktop::WindowsSystem::closeUiWindow();
    Shell_NotifyIconW(NIM_DELETE, &g_nid);
    if (dnsServer.isRunning()) {
        uiServer.stopProtection();
    }
    uiServer.stop();
    if (hwnd) DestroyWindow(hwnd);
    if (hMutex) CloseHandle(hMutex);
    WSACleanup();
    ExitProcess(0);
}
