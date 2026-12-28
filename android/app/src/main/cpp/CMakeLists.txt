cmake_minimum_required(VERSION 3.22.1)
project("veildns_native" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(DNSCORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../DnsCore" ABSOLUTE)

if(NOT EXISTS "${DNSCORE_DIR}/include/DnsCore/SplitRouter.hpp")
    message(FATAL_ERROR "DnsCore not found at ${DNSCORE_DIR}")
endif()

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

add_library(veildns_native SHARED
    ${DNSCORE_SOURCES}
    DnsCore_JNI.cpp
    warp/Warp_JNI.cpp
)

target_include_directories(veildns_native PRIVATE
    "${DNSCORE_DIR}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}"
)

target_compile_options(veildns_native PRIVATE
    -Wall
    -Wextra
    -Werror
    -Wno-unused-parameter
    $<$<CONFIG:Release>:-O3 -fvisibility=hidden -ffunction-sections -fdata-sections -DNDEBUG>
    $<$<NOT:$<CONFIG:Release>>:-O2>
)

target_link_options(veildns_native PRIVATE
    $<$<CONFIG:Release>:-Wl,--gc-sections,-s -Wl,--exclude-libs,ALL>
)

target_link_libraries(veildns_native PRIVATE
    android
    log
)
