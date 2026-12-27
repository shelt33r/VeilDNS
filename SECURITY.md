# Security Policy / Политика безопасности

## 🇷🇺 Безопасность и приватность

- **100% локальная обработка:** разбор DNS-пакетов, фильтрация рекламы, AI Split-DNS, Anti-Leak (`AAAA`/`SVCB`/`HTTPS`) и LRU-кэш выполняются исключительно на вашем устройстве в нативном C++17 ядре `DnsCore`.
- **Ноль телеметрии и аналитики:** VeilDNS не содержит трекеров, рекламных SDK и не отправляет историю запросов разработчику.
- **Лог запросов:** хранится только в оперативной памяти (кольцевой буфер на 200 записей) и может быть полностью отключён тумблером «Вести журнал DNS».
- **Зачем нужны разрешения:**
  - **Android (`VpnService`):** перехватывает только виртуальный DNS-адрес `10.111.111.1/32` — остальной трафик не проходит через приложение.
  - **iOS (`PacketTunnel` / `NEDNSSettingsManager`):** локальная маршрутизация DNS-запросов без отправки трафика на сторонние VPN-серверы.
  - **Windows (права Администратора):** нужны только для привязки локального порта `53`, переключения DNS выбранного сетевого адаптера на `127.0.0.1` (+ `::1`), опционального отключения встроенного DoH браузеров и правила Firewall `UDP:443`. При остановке или выходе исходный DNS восстанавливается в DHCP.
- **Сообщение об уязвимости:** не публикуйте критичные уязвимости в открытых Issues. Используйте **GitHub Security Advisories** (вкладка *Security → Report a vulnerability*) в репозитории проекта.

## 🇬🇧 Security & Privacy

- **100% local processing:** DNS packet parsing, AdBlock, AI Split-DNS, Anti-Leak (`AAAA`/`SVCB`/`HTTPS`), and the LRU cache run entirely on your device inside the native C++17 `DnsCore` engine.
- **Zero telemetry:** VeilDNS contains no analytics, tracking SDKs, or external telemetry servers.
- **In-memory query log:** stored only in a fixed 200-entry RAM ring buffer and can be completely disabled via the *Enable DNS Log* toggle.
- **Why permissions are requested:**
  - **Android (`VpnService`):** intercepts only the virtual DNS address `10.111.111.1/32`; all other traffic bypasses the tunnel.
  - **iOS (`PacketTunnel` / `NEDNSSettingsManager`):** local DNS routing only.
  - **Windows (Administrator):** required only to bind UDP port `53`, switch the selected adapter DNS to `127.0.0.1` (+ `::1`), optionally apply browser DoH policy / `UDP:443` QUIC firewall rule. Adapter DNS is restored to DHCP on stop/exit.
- **Reporting vulnerabilities:** please use **GitHub Security Advisories** (*Security → Report a vulnerability*) instead of opening public issues for sensitive security bugs.
