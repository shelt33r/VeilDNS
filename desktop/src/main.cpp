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
NOTIFYICONDATAW g_nid{};

void showTrayMenu(HWND hwnd) {
    POINT pt{};
    GetCursorPos(&pt);
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN, L"Открыть VeilDNS");
    AppendMenuW(menu, MF_STRING, ID_TRAY_TOGGLE,
                (g_dns && g_dns->isRunning()) ? L"Остановить защиту" : L"Включить защиту");
    AppendMenuW(menu, MF_STRING, ID_TRAY_CLEAR_CACHE, L"Сбросить кэш DNS");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, L"Выход");
    SetForegroundWindow(hwnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, nullptr);
    DestroyMenu(menu);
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
            switch (LOWORD(wParam)) {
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
                    PostQuitMessage(0);
                    break;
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

    if (!uiServer.start()) {
        MessageBoxW(nullptr, L"Не удалось запустить локальный UI сервер (порт 17753).", L"VeilDNS", MB_ICONERROR);
        if (hMutex) CloseHandle(hMutex);
        WSACleanup();
        return 1;
    }

    WNDCLASSW wc{};
    wc.lpfnWndProc = trayWndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"VeilDNSTrayWindow";
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"VeilDNS", 0, 0, 0, 0, 0,
                                HWND_MESSAGE, nullptr, wc.hInstance, nullptr);

    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = hwnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    g_nid.uCallbackMessage = WM_TRAYICON;
    HICON appIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(101));
    if (!appIcon) appIcon = LoadIconW(nullptr, IDI_APPLICATION);
    g_nid.hIcon = appIcon;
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
    if (dnsServer.isRunning()) {
        uiServer.stopProtection();
    }
    Shell_NotifyIconW(NIM_DELETE, &g_nid);
    uiServer.stop();
    if (hMutex) CloseHandle(hMutex);
    WSACleanup();
    return 0;
}
