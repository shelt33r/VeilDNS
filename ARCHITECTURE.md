# VeilDNS Architecture

## Overview
VeilDNS combines a shared **C++17 zero-allocation DNS routing core (`DnsCore`)** with platform-native frontends (Android Jetpack Compose, iOS SwiftUI, Windows Win32/WebUI) and an optional **Cloudflare WARP (WireGuard)** module across Android, iOS, and Windows (Wintun) for bypassing evening ISP congestion.

```
[App DNS Queries / IPv4 Packets]
              │
              ▼
       VeilVpnService (TUN)
     MTU 1500 (DNS-only) | MTU 1280 (WARP)
              │
              ├──► DNS (UDP/53) ──► DnsCore (C++17)
              │       ├─ RadixFilter (Whitelist / AdBlock / AI & Foreign categories)
              │       ├─ LruCache (TTL-aware response cache)
              │       ├─ Anti-Leak (empty NOERROR for AAAA/SVCB/HTTPS on AI domains)
              │       └─ IpRouteTable (records resolved A records -> WARP or Direct)
              │              ├─► Default Upstream (Cloudflare / Google / Quad9 / System)
              │              └─► AI / SmartDNS Upstream (MagicDNS DoH default, DoH/DoT)
              │
              └──► Non-DNS IPv4 (only when WARP enabled)
                      └─ shouldRouteIpToWarp(dstIp, now, mode)
                            ├─ Local/CGNAT & .by/.ru -> Direct bypass
                            └─ Foreign / Split match -> WarpSession (Noise_IKpsk2 UDP)
                                   └─ engage.cloudflareclient.com:2408
```

## Components

### 1. `DnsCore` (C++17, zero allocations on hot path)
- **`RadixFilter`**: contiguous string arena + sorted `DomainSpan` index (~2.7 MB RAM for 105k domains). Supports wildcard matching and off-main-thread paginated search (`searchRules`) for smooth 120 FPS UI filtering.
- **`IpRouteTable`**: fixed-capacity (`8192` slots) open-addressing IPv4 table with TTL expiration. Built-in static CIDR exclusions for `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4` and domestic suffixes (`.by`, `.ru`, `.рф`, `.бел`).
- **`PacketParser`**: parses IPv4/IPv6 UDP/53 DNS queries, builds sinkhole/empty responses, and extracts A-record answers (`extractIpv4Answers`) for dynamic Split-Routing.
- **`SplitRouter`**: coordinates `whitelist_`, `adblock_`, `aiDomains_`, `warpRoutes_`, `directExclusions_`, and `LruCache`.

### 2. Unified WireGuard / Cloudflare WARP (`DnsCore` C++17)
- **`DnsCore/src/WarpCrypto.cpp`**: pure C++17 RFC 7748 `X25519`, RFC 7693 `BLAKE2s`, and RFC 8439 `ChaCha20-Poly1305` AEAD. Zero external SDK or Rust toolchain dependency; compiled identically for Android NDK, iOS arm64 (`-Osize`), and Windows MSVC.
- **`DnsCore/src/WarpSession.cpp`**: `Noise_IKpsk2` handshake initiation/response, 3-byte Cloudflare WARP `client_id` reserved header, monotonic send counter, 64-packet sliding replay window, and keepalive builder exposed via `DnsCore_CAPI.h`.
- **Platform Secure Storage**: Android Keystore AES-256-GCM (`WarpCredentialStore.kt`), iOS Keychain (`WarpKeychainStore.swift`), Windows DPAPI (`WarpDesktop.cpp`).
- **Zero-Overhead invariant**: when `warpEnabled == false`, no registration request, socket, session, or keepalive packet is created.

### 3. Android UI & Lifecycle
- **Jetpack Compose Material 3** with `@Immutable` models and stable `key`/`contentType` in `LazyColumn`.
- **C++17 off-main-thread search**: `DomainsScreen` queries `NativeDnsCore.searchRules` via `Dispatchers.Default` with debounce.
- **Lifecycle safety**: `RootScreen` stops all telemetry/log polling immediately on `ON_STOP`, `ON_PAUSE`, and `Intent.ACTION_SCREEN_OFF`.
- **Localization**: complete EN/RU string tables in `VeilStrings.kt`.

### 4. Windows Desktop (Win32 + Wintun)
- **`LocalDnsServer`**: loopback UDP/53 proxy (`127.0.0.1:53` + `[::1]:53`) backed by `DnsCore::SplitRouter` with an AI-resolved IPv4 callback (`setAiResolvedCallback`) for dynamic WARP Split-Routing.
- **`WarpTunnel`**: optional `wintun.dll` TUN adapter driven by `DnsCore::WarpSession` (`MTU = 1280`, Split `/32` host routes or Full `0.0.0.0/1` + `128.0.0.0/1` with endpoint bypass, all tracked and deleted via `DeleteIpForwardEntry2` on stop).
- **`WarpDesktop`**: Cloudflare WARP API registration, Windows DPAPI credential storage (`%APPDATA%\VeilDNS\warp_creds.dpapi`), and one-click `wintun.dll` downloader.
- **UI & Tray**: embedded 3-tab WebUI (`EmbeddedUi.hpp`) and Win32 tray menu (`main.cpp`) with RU/EN localization and visibility-aware polling (`document.hidden`).
