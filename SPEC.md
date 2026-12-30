# VeilDNS — Unified Product & Technical Specification

**Bundle / Application ID:** `dev.shelt33r.veildns`  
**App Group (iOS):** `group.dev.shelt33r.veildns`  
**Core Engine:** C++17 `DnsCore` (zero platform dependencies, `-Wall -Wextra -Werror`)  
**Platforms:** Android (`minSdk 28`, `targetSdk 35`, Kotlin 2.1.0 + Jetpack Compose Material 3), iOS (`16.0+`, SwiftUI + XcodeGen + PacketTunnel Extension)

---

## 1. Goals & Architecture

VeilDNS is a local DNS router, ad blocker, and split-DNS resolver (DoH / DoT) with anti-DPI protection for accessing AI services. It follows the monorepo architecture of PulseDSP: a single C++17 core (`DnsCore/`) shared via JNI on Android and Objective-C++ bridging inside `PacketTunnelProvider` on iOS.

```mermaid
flowchart LR
    TUN["TUN / NEPacketTunnel\n(10.111.111.1/32)"] --> Parser["PacketParser\n(IPv4/IPv6 + UDP/53)"]
    Parser --> WL{"1. Whitelist"}
    WL -- Hit --> DefUp["Default DoH/DoT\n+ LRU Cache"]
    WL -- Miss --> AB{"2. AdBlock"}
    AB -- Hit --> Sink["0.0.0.0 / Empty AAAA"]
    AB -- Miss --> AI{"3. AI Split-DNS"}
    AI -- "AAAA / SVCB / HTTPS" --> AntiLeak["Empty NOERROR\n(Anti-Leak)"]
    AI -- "A (1)" --> AiUp["AI DoH/DoT\n(Bootstrap IP + 3B Frag)"]
    AI -- Miss --> DefUp
```

---

## 2. Native C++17 Core (`DnsCore/`)

### 2.1 Modules
- `PacketParser`: Zero-allocation parser for IPv4/IPv6 + UDP/53 DNS queries, RFC 1035 label decoder with compression loop protection, lowercase normalization, `NOERROR` empty & `0.0.0.0` sinkhole response builders, and IPv4/UDP checksum computation.
- `RadixFilter`: Memory-compact domain & wildcard (`*.domain.com`) index storing normalized strings in a contiguous arena (`std::string`) with a sorted `DomainSpan` vector (`uint32_t offset`, `uint16_t length`, `uint8_t flags`). Supports plain domains, wildcards (`*.domain.com`), hosts lines (`0.0.0.0 ad.com`), and AdGuard DNS filter lines (`||ad.com^`).
  - **Memory Budget:** 100,000+ domains occupy **~3–4 MB RAM**, keeping total `DnsCore` footprint well under **15 MB** (safe for iOS Network Extension's 50 MB hard cap).
- `LruCache`: Fixed-capacity (default 2048 entries × 512 B payload ≈ 1.6 MB) TTL-aware LRU cache with pre-allocated slot storage and index-based doubly-linked list (zero heap allocations on hot path). Rewrites DNS TXID on hit.
- `TlsFragmenter`: Detects TLS ClientHello (`0x16 0x03 ... 0x01`) and computes zero-allocation slice ranges (default **3-byte** fragments).
- `SplitRouter`: Thread-safe 4-stage router maintaining telemetry counters and a fixed 200-entry ring buffer for live DNS logs.
- `DnsCore_CAPI.h`: Stable C handle API (`VeilDnsHandle`) consumed by Android JNI and iOS Objective-C++.

### 2.2 Anti-DPI Protection
- **Bootstrap IP:** Connects directly to the specified IP address of the DoH/DoT server while preserving TLS SNI and HTTP `Host` header, bypassing ISP DNS hijacking.
- **TLS ClientHello Fragmentation:** Splits the first TLS ClientHello record into 3-byte TCP segments to defeat SNI-based DPI filtering.
- **Ports:** Supports `:443` (DoH), `:8443` (alt DoH/DoT), and `:853` (DoT) with built-in port probing.

---

## 3. Built-in Databases & Defaults

### 3.1 AI Split-DNS Domains (wildcard `*.` enabled automatically)
- **Google AI / Gemini:** `gemini.google.com`, `aistudio.google.com`, `ai.google.dev`, `alkalimakersuite-pa.clients6.googleapis.com`, `generativelanguage.googleapis.com`, `proactivebackend-pa.googleapis.com`, `robinfrontend-pa.googleapis.com`, `geller-pa.googleapis.com`, `assistant-s3-pa.googleapis.com`, `waa-pa.clients6.googleapis.com`, `notebooklm.google.com`, `labs.google`, `jules.google.com`, `deepmind.google`
- **OpenAI / ChatGPT:** `chatgpt.com`, `openai.com`, `oaistatic.com`, `oaiusercontent.com`, `sora.com`
- **Anthropic / Claude:** `claude.ai`, `anthropic.com`, `claudeusercontent.com`
- **xAI / Perplexity / Coding:** `grok.com`, `x.ai`, `perplexity.ai`, `pplx.ai`, `cursor.com`, `cursor.sh`, `copilot.microsoft.com`, `githubcopilot.com`
- **Media GenAI:** `midjourney.com`, `leonardo.ai`, `ideogram.ai`, `runwayml.com`, `klingai.com`, `luma.ai`, `suno.com`, `udio.com`

### 3.2 Built-in DNS Upstreams & AI Categories
- **AI / Foreign Categories:** `v2fly/domain-list-community` (`openai`, `anthropic`, `google-deepmind`, `perplexity`, `xai`, `cursor`, `github-copilot`, `windsurf`, `huggingface`, `poe`, `groq`) plus built-in offline presets (*Dev & GitHub / Maven*, *Google & YouTube*, *Foreign CDN / Media*).
- **AI / SmartDNS (default MagicDNS DoH + verified DoH):** MagicDNS (`https://dns.magicdns.ru/dns-query`, Bootstrap IP `217.144.190.216`, default DoH/443), AdGuard Unfiltered (`unfiltered.adguard-dns.com`), ControlD Uncensored (`freedns.controld.com/p0`), MagicInfo (`api.magicinfo.art`), Zombiez (`dns.zombiez.ru`), GeoHide EU (`eu.geohide.ru`), GeoDema (`dns.geodema.love`), WLRus (`dns.wlrus.cfd`), Zapret.moe (`dns.zapret.moe`), Shecan (`free.shecan.ir`), Bezmezhau (`dns.bezmezhau.com`), Semqka (`dns.semqka.xyz`), Dagami (`dns.dagami.ru`), Lunemi (`lunemi.ru`), plus Custom DoH/DoT.
- **Default DNS:** Cloudflare (`1.1.1.1`), Google (`8.8.8.8`), Quad9 (`9.9.9.9`), System DNS, Custom DoH/DoT.
- **AdBlock Lists:** AdGuard DNS Filter, OISD Small, StevenBlack Hosts + custom rules.

### 3.3 Optional Cloudflare WARP (WireGuard)
- **Zero-Overhead default:** disabled by default (`warpEnabled: false`); no WireGuard session, UDP socket, or keepalive packets are created.
- **Unified `DnsCore` module (`DnsCore/src/WarpCrypto.cpp`, `WarpSession.cpp`, `DnsCore_CAPI.h`):** zero-dependency C++17 `X25519`, `BLAKE2s`, `ChaCha20-Poly1305`, and `Noise_IKpsk2` handshake with Cloudflare WARP 3-byte `client_id` reserved header, shared across Android, iOS, and Windows.
- **Account registration & storage:** `POST https://api.cloudflareclient.com/v0a2158/reg`; keys, `client_id`, `reserved`, and endpoint are stored in Android Keystore AES-256-GCM, iOS Keychain, and Windows DPAPI (`%APPDATA%\VeilDNS\warp_creds.dpapi`).
- **Dynamic Split-Routing (`IpRouteTable`):**
  - `split` (default when WARP is enabled): routes only IPs resolved from AI/foreign domain categories (excluding `.by`, `.ru`, `.рф`, `.бел` and local/CGNAT subnets `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`).
  - `global`: routes all foreign IPv4 traffic excluding local subnets and domestic `.by`/`.ru` domains.
- **MTU:** `1280` when WARP is enabled (`1500` in DNS-only mode).

---

## 4. Platform Implementations

### 4.1 Android (`android/`)
- **VPN:** `VeilVpnService` routes only virtual DNS `10.111.111.1/32` (`addAddress("10.111.111.2", 32)`) for minimal battery usage.
- **Split Tunneling:** Per-app exclusions via `addDisallowedApplication`.
- **Quick Settings Tile:** `VeilTileService` for 1-tap toggle from notification shade.
- **UI:** PulseDSP Material 3 dark/OLED palette (`#0D0D0F`, `#1C1C20`, `#E91E5A`), static ambient backdrop, tabular numbers (`tnum`), 3-tab capsule bar, lifecycle-aware polling (stops on `ON_STOP`/`ON_PAUSE`), RU/EN localization.

### 4.2 iOS (`ios/`)
- **Dual-Mode Engine:**
  1. Primary: `VeilDNSTunnel` (`NEPacketTunnelProvider` + C++17 `DnsCore`, App Group `group.dev.shelt33r.veildns`) for full Split-DNS, Anti-Leak AAAA/SVCB/HTTPS stripping, AdBlock, and ClientHello fragmentation.
  2. Automatic Fallback: `NEDNSSettingsManager` system DoH/DoT when sideloaded without PacketTunnel entitlement.
- **UI:** Native SwiftUI 3-tab capsule bar designed for compact 375 pt width, `monospacedDigit()`, stops refresh timers when `scenePhase != .active`, RU/EN localization.

### 4.3 Windows Desktop (`desktop/`)
- **Native Win32 + WebUI (`VeilDNS.exe`):** system tray app with local DNS proxy (`127.0.0.1:53` + `[::1]:53`), adapter DNS management, browser DoH policy toggle, and optional `UDP:443 QUIC` firewall rule.
- **Optional WARP Tunnel (`WarpTunnel.cpp`):** dynamic `wintun.dll` integration (with one-click download into `%APPDATA%\VeilDNS\wintun.dll`), `MTU = 1280`, Split/Full IPv4 routing via `CreateIpForwardEntry2` (with automatic route cleanup on stop), and DPAPI encrypted credential storage (`WarpDesktop.cpp`).
- **UI & Lifecycle:** 3-tab embedded WebUI (`EmbeddedUi.hpp`) with RU/EN localization, tray menu localization, and visibility-aware polling (stops when `document.hidden`).

---

## 5. Unified Config Format (JSON / Base64)

Both platforms export and import identical JSON configs (or `veildns://<base64>`):

```json
{
  "version": 2,
  "language": "ru",
  "oledMode": false,
  "adBlockEnabled": true,
  "aiSplitEnabled": true,
  "antiLeakEnabled": true,
  "tlsFragmentEnabled": true,
  "tlsFragmentSize": 3,
  "warpEnabled": false,
  "warpRoutingMode": "split",
  "aiUpstreamId": "magicdns",
  "defaultUpstreamId": "cloudflare",
  "aiDomains": ["gemini.google.com", "chatgpt.com"],
  "whitelistDomains": [],
  "customAdBlockRules": [],
  "adBlockLists": [],
  "excludedPackages": []
}
```

---

## 6. CI/CD Workflows

- `.github/workflows/build-android.yml` (`workflow_dispatch`, `push: tags: ['v*']`): C++17 unit tests → `gradle testDebugUnitTest assembleRelease` → `VeilDNS-<version>-<short_sha>.apk` (artifact `VeilDNS-<version>-<short_sha>-apk`).
- `.github/workflows/build-ios.yml` (`workflow_dispatch`, `push: tags: ['v*']`): C++17 unit tests → `xcodegen generate` → unsigned `xcodebuild` Release → `VeilDNS-<version>-<short_sha>.ipa` (artifact `VeilDNS-<version>-<short_sha>-ipa`).
- No UI tests or simulator runs in CI.
