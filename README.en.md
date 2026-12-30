# VeilDNS
![VeilDNS](.github/assets/header.png)

<p align="center"><a href="README.md">Русский</a> | <b>English</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Android-API%2028--35-3DDC84?style=flat-square&logo=android&logoColor=white" alt="Android" />
  <img src="https://img.shields.io/badge/iOS-16.0%2B-000000?style=flat-square&logo=apple&logoColor=white" alt="iOS" />
  <img src="https://img.shields.io/badge/Windows-x64%20Wintun-0078D4?style=flat-square&logo=windows&logoColor=white" alt="Windows" />
  <img src="https://img.shields.io/badge/Core-C%2B%2B17-00599C?style=flat-square&logo=cplusplus&logoColor=white" alt="C++17" />
  <img src="https://img.shields.io/badge/WARP-WireGuard-F38020?style=flat-square&logo=cloudflare&logoColor=white" alt="Cloudflare WARP" />
</p>

Cross-platform local DNS router, ad blocker, and smart split-DNS (DoH / DoT) with anti-DPI protection for AI services, powered by a single native C++17 core (**`DnsCore`**).

---

## Features

- **Unified C++17 core (`DnsCore`)** with zero platform dependencies (`-Wall -Wextra -Werror`) and `< 15 MB` RAM footprint even with `100,000+` domains (~2.7 MB for 105,000 domains).
- **Zero-allocation routing**: IPv4/IPv6 + UDP/53 parser, Whitelist → AdBlock (`0.0.0.0` / empty `AAAA`) → AI Split-DNS + Anti-Leak (`AAAA`/`SVCB`/`HTTPS` → empty `NOERROR`) → Default Upstream + TTL LRU cache.
- **Anti-DPI protection**: Bootstrap IP direct connect (bypasses ISP DNS), 3-byte `TLS ClientHello` fragmentation, `:443` / `:8443` / `:853` port support & probing.
- **Built-in AI domains & auto-update**: default AI services list (wildcard `*.` enabled automatically) + optional categories from `v2fly/domain-list-community` (`openai`, `anthropic`, `google-deepmind`, `perplexity`, `xai`, `cursor`, `github-copilot`, `windsurf`, `huggingface`, `poe`, `groq`).
- **Built-in DNS upstreams**: MagicDNS DoH (`https://dns.magicdns.ru/dns-query`, default), AdGuard Unfiltered, ControlD Uncensored, verified community DoH resolvers (including Lunemi DoH), Cloudflare, Google, Quad9, System DNS + Custom DoH/DoT.
- **Optional Cloudflare WARP (WireGuard)**: disabled by default (zero overhead, no sockets or keepalives), compact native C++17 `X25519` / `BLAKE2s` / `ChaCha20-Poly1305` / `Noise_IKpsk2` module, `split` / `global` (excluding `.by`/`.ru` and local subnets) / `warp_only` modes, `MTU = 1280`, Cloudflare PoP node indicator (`WAW` / `FRA`, etc.), and secure platform credential storage (Android Keystore AES-256-GCM, iOS Keychain, Windows DPAPI).
- **On-demand latency check**: *Ping Servers* button performs a single round-trip measurement on user tap with no background polling.
- **AdBlock filter lists**: AdGuard DNS Filter, OISD Small, StevenBlack Hosts + custom rules.
- **Battery-friendly logging**: fixed 200-entry RAM ring buffer, polled only while the Logs tab is active, plus a toggle to disable DNS logging completely.
- **Android**: `VpnService` routing only `10.111.111.1/32` (minimal battery impact), per-app Split Tunneling, `QuickSettingsTileService`, Jetpack Compose Material 3 (RU/EN, OLED).
- **iOS**: `PacketTunnel Extension` (full mode with C++17 `DnsCore`, AdBlock, Split-DNS, and WARP — requires a certificate with `packet-tunnel-provider` and `App Group`), `NEDNSSettingsManager` fallback (requires `dns-settings`), and built-in **`.mobileconfig` (Encrypted DNS) export** that works with free/sideload certificates without restricted Apple entitlements.
- **Windows Desktop**: native `VeilDNS.exe` (no Electron or .NET) with system tray, local DNS proxy (`127.0.0.1:53` + `[::1]:53`), **Wintun** tunnel support for WARP, adapter selector, browser DoH policy toggle, optional `UDP:443 QUIC` firewall blocking, and deduplicated quick rules with active-list highlighting in logs.
- **Unified config format**: copy/paste JSON or `veildns://<base64>` compatible across Android, iOS, and Windows.

---

## Structure

```text
VeilDNS/
├── DnsCore/                  # C++17 core + unit tests
│   ├── include/DnsCore/
│   ├── src/
│   └── tests/
├── android/                  # Kotlin 2.1.0 + Jetpack Compose Material 3 (API 28–35)
├── ios/                      # SwiftUI (iOS 16.0+) + XcodeGen + PacketTunnel Extension
├── desktop/                  # Windows C++17 native tray app + local DNS proxy
├── .github/workflows/
│   ├── build-android.yml
│   ├── build-ios.yml
│   └── build-desktop.yml
├── LICENSE
├── SECURITY.md
├── SPEC.md
├── README.md                 # Documentation (RU)
└── README.en.md              # Documentation (EN)
```

---

## Tests & Build

### C++17 Unit Tests (`DnsCore/tests/`)
```bash
g++ -std=c++17 -Wall -Wextra -Werror -IDnsCore/include DnsCore/src/*.cpp DnsCore/tests/test_dnscore.cpp -o test_dnscore
./test_dnscore
```

### Android
```bash
gradle -p android testDebugUnitTest assembleDebug
```

### iOS (macOS + XcodeGen)
```bash
cd ios && xcodegen generate
xcodebuild -project VeilDNS.xcodeproj -scheme VeilDNS -configuration Release -sdk iphoneos -destination "generic/platform=iOS" CODE_SIGNING_ALLOWED=NO build
```

### Windows Desktop (CMake + MSVC 2022)
```powershell
cmake -S desktop -B build-desktop -G "Visual Studio 17 2022" -A x64
cmake --build build-desktop --config Release
```

See [SPEC.md](SPEC.md) for the complete technical specification and [SECURITY.md](SECURITY.md) for security and privacy details.

---

## Acknowledgements & Third-Party Licenses

- **VeilDNS** is released under the [MIT License](LICENSE).
- **[v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)** (MIT) — optional auto-updatable AI domain categories (`openai`, `anthropic`, `google-deepmind`, `perplexity`, `xai`, `cursor`, `github-copilot`, etc.).
- **AdBlock Filter Lists** (optional, downloaded directly by the user from their official sources):
  - [AdGuard DNS Filter](https://github.com/AdguardTeam/AdguardSDNSFilter)
  - [OISD](https://oisd.nl/)
  - [StevenBlack/hosts](https://github.com/StevenBlack/hosts) (MIT)
- **Platform & Build Tools:** Android Jetpack / Jetpack Compose & Kotlin (Apache 2.0), XcodeGen (MIT), Windows Schannel / WinHTTP / Winsock2.
- **Design & UX Inspiration:** SecureDNS.
- **Public & Community DNS Resolvers:** Cloudflare, Google, Quad9, MagicDNS, ControlD, AdGuard Unfiltered, Lunemi, and other DoH providers are listed strictly for user convenience. VeilDNS is an independent open-source client and is **not affiliated with or endorsed by** any third-party DNS provider.

## Disclaimer

VeilDNS is provided **"as is"** without warranty of any kind. Users are solely responsible for choosing their upstream DNS providers, configuring local network rules, and complying with applicable laws and terms of service.
