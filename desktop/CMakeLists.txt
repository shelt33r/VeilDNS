cmake_minimum_required(VERSION 3.20)
project(VeilDNSDesktop LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(DNSCORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../DnsCore" ABSOLUTE)

set(DNSCORE_SOURCES
    "${DNSCORE_DIR}/src/PacketParser.cpp"
    "${DNSCORE_DIR}/src/RadixFilter.cpp"
    "${DNSCORE_DIR}/src/LruCache.cpp"
    "${DNSCORE_DIR}/src/TlsFragmenter.cpp"
    "${DNSCORE_DIR}/src/SplitRouter.cpp"
    "${DNSCORE_DIR}/src/IpRouteTable.cpp"
    "${DNSCORE_DIR}/src/WarpCrypto.cpp"
    "${DNSCORE_DIR}/src/WarpSession.cpp"
    "${DNSCORE_DIR}/src/DnsCore_CAPI.cpp"
)

set(DESKTOP_SOURCES
    src/DesktopConfig.cpp
    src/DnsTransport.cpp
    src/LocalDnsServer.cpp
    src/WindowsSystem.cpp
    src/WarpDesktop.cpp
    src/WarpTunnel.cpp
    src/WebUiServer.cpp
    src/main.cpp
    res/veildns.rc
)

add_executable(VeilDNS WIN32 ${DNSCORE_SOURCES} ${DESKTOP_SOURCES})

target_include_directories(VeilDNS PRIVATE
    "${DNSCORE_DIR}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_compile_definitions(VeilDNS PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
)

if(MSVC)
    target_compile_options(VeilDNS PRIVATE /O2 /W4 /WX /EHsc /utf-8)
    target_link_options(VeilDNS PRIVATE /SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup)
else()
    target_compile_options(VeilDNS PRIVATE -O2 -Wall -Wextra -Werror)
endif()

target_link_libraries(VeilDNS PRIVATE
    ws2_32
    winhttp
    bcrypt
    secur32
    crypt32
    iphlpapi
    shell32
    advapi32
    user32
    gdi32
)
