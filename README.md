# VeilDNS
![VeilDNS](.github/assets/header.png)

**Русский** | [English](README.en.md)

Кроссплатформенный локальный DNS-роутер, блокировщик рекламы и умный раздельный DNS (DoH / DoT) с анти-DPI защитой для доступа к нейросетям на базе единого нативного C++17 ядра **`DnsCore`**.

---

## Возможности

- **Единое C++17 ядро (`DnsCore`)** без платформенных зависимостей (`-Wall -Wextra -Werror`), потребление RAM `< 15 МБ` даже при `100 000+` доменах (~2.7 МБ на 105 000 доменах).
- **Zero-Allocation роутинг**: разбор IPv4/IPv6 + UDP/53 запросов, Whitelist → AdBlock (`0.0.0.0` / пустой `AAAA`) → AI Split-DNS + Anti-Leak (`AAAA`/`SVCB`/`HTTPS` → пустой `NOERROR`) → Default Upstream + TTL LRU-кэш.
- **Анти-DPI защита**: Bootstrap IP (прямое подключение к DoH/DoT в обход DNS провайдера), нарезка `TLS ClientHello` по 3 байта, поддержка портов `:443`, `:8443`, `:853`.
- **Встроенные AI-домены и автообновление**: базовый список AI-сервисов (автоматически с `*.`) + опциональные категории из `v2fly/domain-list-community` (`openai`, `anthropic`, `google-deepmind`, `perplexity`, `xai`, `cursor`, `github-copilot`, `windsurf`, `huggingface`, `poe`, `groq`).
- **Встроенные серверы**: MagicDNS DoH (`https://dns.magicdns.ru/dns-query`, по умолчанию), AdGuard Unfiltered, ControlD Uncensored, проверенные DoH-резолверы (включая Lunemi DoH), Cloudflare, Google, Quad9, System DNS + Custom DoH/DoT.
- **Опциональный Cloudflare WARP (WireGuard)**: выключен по умолчанию (zero-overhead без keepalive), компактный нативный C++17 `X25519` / `ChaCha20-Poly1305` / `Noise_IKpsk2` модуль, динамический Split-Routing (только иностранные домены или Global с исключением `.by`/`.ru` и локальных подсетей), `MTU = 1280`, отображение узла Cloudflare (`WAW` / `FRA` и т.д.).
- **Проверка задержки по запросу**: кнопка «Проверить задержку» для разового замера пинга серверов без фоновых опросов.
- **Списки AdBlock**: AdGuard DNS Filter, OISD Small, StevenBlack Hosts + ручные правила.
- **Экономия ресурсов**: живой лог DNS в кольцевом буфере RAM (200 записей), опрашивается только при открытой вкладке «Журнал», плюс тумблер полного отключения журналирования.
- **Android**: локальный `VpnService` (только `10.111.111.1/32`, минимальный расход АКБ), Split Tunneling, `QuickSettingsTileService`, Jetpack Compose Material 3 (RU/EN, OLED).
- **iOS**: двухрежимная архитектура — `PacketTunnel Extension` (полный режим с C++17 `DnsCore`) + автоматический fallback на системный `NEDNSSettingsManager` при sideloading без entitlement.
- **Windows Desktop**: нативный `VeilDNS.exe` (~560 КБ, без Electron и .NET) с системным треем, локальным DNS-прокси (`127.0.0.1:53` + `[::1]:53`), выбором сетевого адаптера, политикой отключения DoH браузеров и опциональной блокировкой `UDP:443 QUIC`.
- **Единый конфиг**: «Копировать конфиг» / «Вставить конфиг» (`veildns://<base64>` / JSON), совместимый между Android, iOS и Windows.

---

## Структура

```text
VeilDNS/
├── DnsCore/                  # Единое C++17 ядро + unit-тесты
│   ├── include/DnsCore/
│   ├── src/
│   └── tests/
├── android/                  # Kotlin 2.1.0 + Jetpack Compose Material 3 (API 28–35)
├── ios/                      # SwiftUI (iOS 16.0+) + XcodeGen + PacketTunnel Extension
├── desktop/                  # Windows C++17 трей-приложение + локальный DNS-прокси
├── .github/workflows/
│   ├── build-android.yml
│   ├── build-ios.yml
│   └── build-desktop.yml
├── LICENSE
├── SECURITY.md
├── SPEC.md
├── README.md                 # Документация (RU)
└── README.en.md              # Документация (EN)
```

---

## Тесты и сборка

### C++17 unit-тесты (`DnsCore/tests/`)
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

Подробная техническая спецификация — в [SPEC.md](SPEC.md), политика безопасности и приватности — в [SECURITY.md](SECURITY.md).

---

## Благодарности и лицензии

- **VeilDNS** распространяется под лицензией [MIT License](LICENSE).
- **[v2fly/domain-list-community](https://github.com/v2fly/domain-list-community)** (MIT) — опциональные автообновляемые категории AI-доменов (`openai`, `anthropic`, `google-deepmind`, `perplexity`, `xai`, `cursor`, `github-copilot` и др.).
- **Списки фильтрации AdBlock** (опционально скачиваются пользователем напрямую из официальных источников):
  - [AdGuard DNS Filter](https://github.com/AdguardTeam/AdguardSDNSFilter)
  - [OISD](https://oisd.nl/)
  - [StevenBlack/hosts](https://github.com/StevenBlack/hosts) (MIT)
- **Инструменты и платформы:** Android Jetpack / Jetpack Compose и Kotlin (Apache 2.0), XcodeGen (MIT), Windows Schannel / WinHTTP / Winsock2.
- **Вдохновение для дизайна и UX:** SecureDNS.
- **Публичные и community DNS-резолверы:** Cloudflare, Google, Quad9, MagicDNS, ControlD, AdGuard Unfiltered, Lunemi и другие DoH-провайдеры указаны исключительно для удобства пользователей. VeilDNS — независимый open-source клиент и **не аффилирован** ни с одним сторонним DNS-провайдером.

## Отказ от ответственности

VeilDNS распространяется по принципу **«как есть» (as is)** без каких-либо гарантий. Пользователь самостоятельно выбирает используемые DNS-серверы, управляет сетевыми правилами и несёт ответственность за соблюдение применимого законодательства и условий использования сторонних сервисов.
