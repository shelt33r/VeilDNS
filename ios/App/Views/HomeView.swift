import SwiftUI
import UIKit

struct HomeView: View {
    @EnvironmentObject private var controller: DnsController
    @State private var isUpdatingAi = false
    @State private var diagOut = ""
    @State private var testDomainInput = ""
    @State private var testDomainOut = ""
    @State private var mobileConfigUrl: URL? = nil
    @State private var showShareSheet = false
    private var s: VeilStrings { VeilStrings(controller.config.language) }
    private var oled: Bool { controller.config.oledMode }

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                HStack {
                    Text("VeilDNS")
                        .font(.system(size: 26, weight: .bold))
                        .foregroundColor(.white)
                    if let ver = Bundle.main.infoDictionary?["VeilDNSDisplayVersion"] as? String, !ver.isEmpty {
                        Text(ver)
                            .font(.system(size: 11, weight: .medium).monospacedDigit())
                            .foregroundColor(VeilTheme.secondaryText)
                            .padding(.top, 8)
                    }
                    Spacer()
                    Text(String(format: "%.1f MB", Double(controller.stats.memoryBytes) / (1024.0 * 1024.0)))
                        .font(.system(size: 12, weight: .medium).monospacedDigit())
                        .foregroundColor(VeilTheme.secondaryText)
                }

                // Power Card
                VStack(spacing: 12) {
                    let ring = controller.isActive ? VeilTheme.activeGreen : VeilTheme.accent
                    Button {
                        controller.toggleConnection()
                    } label: {
                        ZStack {
                            Circle()
                                .fill(ring.opacity(0.16))
                                .frame(width: 82, height: 82)
                            Image(systemName: "shield.fill")
                                .font(.system(size: 36))
                                .foregroundColor(ring)
                        }
                    }

                    Text(controller.isActive ? s.statusActive : s.statusStopped)
                        .font(.system(size: 18, weight: .bold))
                        .foregroundColor(.white)

                    Text("\(controller.mode.rawValue) • \(controller.vpnStatusText)")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(VeilTheme.secondaryText)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)

                    if controller.mode == .dnsSettingsFallback {
                        VStack(spacing: 4) {
                            HStack(spacing: 5) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .font(.system(size: 11, weight: .semibold))
                                Text(s.fallbackModeBadge)
                                    .font(.system(size: 11, weight: .bold))
                            }
                            .foregroundColor(VeilTheme.warningAmber)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(VeilTheme.warningAmber.opacity(0.14))
                            .clipShape(Capsule())

                            Text(s.fallbackModeHint)
                                .font(.system(size: 10.5))
                                .foregroundColor(VeilTheme.warningAmber.opacity(0.92))
                                .multilineTextAlignment(.center)
                                .padding(.horizontal, 8)
                        }
                    }

                    if !controller.appGroupOk {
                        Text(s.isRu ? "AppGroup недоступен (cert)" : "AppGroup unavailable (cert)")
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundColor(VeilTheme.warningAmber)
                        if controller.mode == .packetTunnel {
                            Button(s.isRu ? "Включить системный DoH (Fallback)" : "Use System DoH (Fallback)") {
                                controller.switchToDnsSettingsFallback()
                            }
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundColor(VeilTheme.aiBlue)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(VeilTheme.aiBlue.opacity(0.16))
                            .cornerRadius(8)
                        }
                        Button(s.isRu ? "Экспорт .mobileconfig (DoH)" : "Export .mobileconfig (DoH)") {
                            let target = controller.config.activeAiUpstream().protocolType != .system
                                ? controller.config.activeAiUpstream()
                                : controller.config.activeDefaultUpstream()
                            if let url = MobileConfigGenerator.generate(for: target) {
                                mobileConfigUrl = url
                                showShareSheet = true
                            } else {
                                controller.showBanner(s.isRu ? "Выберите DoH/DoT сервер" : "Select a DoH/DoT server")
                            }
                        }
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(VeilTheme.activeGreen)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(VeilTheme.activeGreen.opacity(0.16))
                        .cornerRadius(8)
                        Text(s.isRu ? "Сохраните → откройте в «Файлах» → Настройки → VPN" : "Save → open in Files → Settings → VPN")
                            .font(.system(size: 10))
                            .foregroundColor(VeilTheme.secondaryText)
                            .multilineTextAlignment(.center)
                    }

                    if !controller.lastErrorText.isEmpty {
                        Text(controller.lastErrorText)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(VeilTheme.accent)
                            .multilineTextAlignment(.center)
                            .lineLimit(3)
                            .padding(.horizontal, 8)
                    }

                    Button {
                        controller.toggleConnection()
                    } label: {
                        Text(controller.isActive ? s.btnStop : s.btnStart)
                            .font(.system(size: 15, weight: .bold))
                            .foregroundColor(.white)
                            .padding(.horizontal, 30)
                            .padding(.vertical, 11)
                            .background(ring)
                            .clipShape(Capsule())
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(18)
                .veilCard(oled: oled, cornerRadius: 20)

                // Cloudflare WARP (optional WireGuard congestion bypass)
                VStack(alignment: .leading, spacing: 6) {
                    Toggle(isOn: Binding(
                        get: { controller.config.warpEnabled },
                        set: { v in controller.updateConfig { $0.warpEnabled = v } }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(s.warpCardTitle)
                                .font(.system(size: 13.5, weight: .semibold))
                                .foregroundColor(.white)
                            Text(controller.config.warpEnabled
                                 ? "\(s.warpStatusConnected) • \(controller.config.warpRoutingMode == "global" ? "Global" : (controller.config.warpRoutingMode == "warp_only" ? "WARP Only" : "Split")) • \(s.warpMtuLabel)"
                                 : s.warpStatusOff)
                                .font(.system(size: 11, weight: .medium).monospacedDigit())
                                .foregroundColor(controller.config.warpEnabled ? VeilTheme.activeGreen : VeilTheme.secondaryText)
                        }
                    }
                    .tint(VeilTheme.aiBlue)
                    HStack(spacing: 8) {
                        Button(s.isRu ? "Выкл" : "Off") {
                            controller.updateConfig { $0.warpEnabled = false }
                        }
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(!controller.config.warpEnabled ? .white : VeilTheme.secondaryText)
                        .padding(.horizontal, 10).padding(.vertical, 5)
                        .background(!controller.config.warpEnabled ? VeilTheme.aiBlue.opacity(0.28) : VeilTheme.elevatedSurface)
                        .cornerRadius(8)

                        Button("Split") {
                            controller.updateConfig { $0.warpEnabled = true; $0.warpRoutingMode = "split" }
                        }
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor((controller.config.warpEnabled && controller.config.warpRoutingMode == "split") ? .white : VeilTheme.secondaryText)
                        .padding(.horizontal, 10).padding(.vertical, 5)
                        .background((controller.config.warpEnabled && controller.config.warpRoutingMode == "split") ? VeilTheme.aiBlue.opacity(0.28) : VeilTheme.elevatedSurface)
                        .cornerRadius(8)

                        Button("Global") {
                            controller.updateConfig { $0.warpEnabled = true; $0.warpRoutingMode = "global" }
                        }
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor((controller.config.warpEnabled && controller.config.warpRoutingMode == "global") ? .white : VeilTheme.secondaryText)
                        .padding(.horizontal, 10).padding(.vertical, 5)
                        .background((controller.config.warpEnabled && controller.config.warpRoutingMode == "global") ? VeilTheme.aiBlue.opacity(0.28) : VeilTheme.elevatedSurface)
                        .cornerRadius(8)

                        Spacer()

                        Button(s.btnCheck) {
                            Task {
                                diagOut = "..."
                                let res = await DohDotTransport.shared.testPorts(for: controller.config.activeDefaultUpstream())
                                if let p = res.first(where: { $0.port == 443 }) {
                                    diagOut = p.reachable ? "OK (:443 \(p.latencyMs) ms)" : "UNREACHABLE (:443)"
                                } else {
                                    diagOut = "DONE"
                                }
                            }
                        }
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundColor(VeilTheme.accent)
                        .padding(.horizontal, 10).padding(.vertical, 5)
                        .background(VeilTheme.accent.opacity(0.14))
                        .cornerRadius(8)
                    }
                    if !diagOut.isEmpty {
                        Text(diagOut)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(VeilTheme.secondaryText)
                    }
                    if controller.mode == .dnsSettingsFallback {
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 10.5))
                                .foregroundColor(VeilTheme.warningAmber)
                            Text(s.fallbackModeHint)
                                .font(.system(size: 10.5))
                                .foregroundColor(VeilTheme.warningAmber)
                        }
                        .padding(.top, 2)
                    }
                }
                .padding(14)
                .veilCard(oled: oled)

                // AI Categories (v2fly) quick update + last updated date
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(s.aiCategories)
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundColor(.white)
                        Text(controller.aiLastUpdated.isEmpty
                             ? s.aiNeverUpdated
                             : "\(s.aiUpdatedLabel): \(controller.aiLastUpdated)")
                            .font(.system(size: 11, weight: .medium).monospacedDigit())
                            .foregroundColor(VeilTheme.secondaryText)
                    }
                    Spacer()
                    Button {
                        Task {
                            isUpdatingAi = true
                            let count = await controller.downloadEnabledAiCategories()
                            controller.showBanner("\(s.updateAiCategories): \(count)")
                            isUpdatingAi = false
                        }
                    } label: {
                        Text(isUpdatingAi ? "..." : s.updateAiCategories)
                            .font(.system(size: 11.5, weight: .bold))
                            .foregroundColor(.white)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            .background(VeilTheme.accent)
                            .cornerRadius(8)
                    }
                    .disabled(isUpdatingAi)
                }
                .padding(14)
                .veilCard(oled: oled)

                // Zero-battery on-demand rule tester
                VStack(alignment: .leading, spacing: 8) {
                    Text(s.isRu ? "Проверка правила" : "Rule tester")
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundColor(.white)
                    HStack(spacing: 8) {
                        TextField("chatgpt.com", text: $testDomainInput)
                            .font(.system(size: 13, design: .monospaced))
                            .foregroundColor(.white)
                            .autocapitalization(.none)
                            .disableAutocorrection(true)
                            .padding(8)
                            .background(VeilTheme.elevatedSurface)
                            .cornerRadius(8)
                        Button(s.btnCheck) {
                            let d = testDomainInput.trimmingCharacters(in: .whitespacesAndNewlines)
                            testDomainOut = d.isEmpty ? "" : "\(d) → \(controller.testDomainRule(d, qtype: 1))"
                        }
                        .font(.system(size: 12, weight: .bold))
                        .foregroundColor(.white)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .background(VeilTheme.aiBlue)
                        .cornerRadius(8)
                    }
                    if !testDomainOut.isEmpty {
                        Text(testDomainOut)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(VeilTheme.secondaryText)
                    }
                }
                .padding(14)
                .veilCard(oled: oled)

                // Stats grid (2x2, compact for 375 pt width)
                HStack(spacing: 10) {
                    statBox(s.statAds, value: controller.stats.adsBlocked, color: VeilTheme.accent)
                    statBox(s.statAi, value: controller.stats.aiRouted, color: VeilTheme.aiBlue)
                }
                HStack(spacing: 10) {
                    statBox(s.statLeak, value: controller.stats.antiLeakBlocked, color: VeilTheme.warningAmber)
                    statBox(s.statCache, value: controller.stats.cacheHits, color: VeilTheme.activeGreen)
                }

                // Quick Toggles
                VStack(alignment: .leading, spacing: 6) {
                    Text(s.quickToggles)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(VeilTheme.secondaryText)

                    Toggle(s.toggleAdBlock, isOn: Binding(
                        get: { controller.config.adBlockEnabled },
                        set: { v in controller.updateConfig { $0.adBlockEnabled = v } }
                    ))
                    Toggle(s.toggleAiSplit, isOn: Binding(
                        get: { controller.config.aiSplitEnabled },
                        set: { v in controller.updateConfig { $0.aiSplitEnabled = v } }
                    ))
                    Toggle(s.toggleAntiLeak, isOn: Binding(
                        get: { controller.config.antiLeakEnabled },
                        set: { v in controller.updateConfig { $0.antiLeakEnabled = v } }
                    ))
                    Toggle("\(s.toggleFragment) (\(controller.config.tlsFragmentSize) B)", isOn: Binding(
                        get: { controller.config.tlsFragmentEnabled },
                        set: { v in controller.updateConfig { $0.tlsFragmentEnabled = v } }
                    ))
                }
                .tint(VeilTheme.accent)
                .foregroundColor(.white)
                .padding(14)
                .veilCard(oled: oled)
            }
            .padding(.horizontal, 14)
            .padding(.top, 12)
            .padding(.bottom, 96)
        }
        .sheet(isPresented: $showShareSheet) {
            if let url = mobileConfigUrl {
                VeilShareSheet(items: [url])
            }
        }
    }

    private func statBox(_ label: String, value: UInt64, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.system(size: 12))
                .foregroundColor(VeilTheme.secondaryText)
                .lineLimit(1)
            Text("\(value)")
                .font(.system(size: 22, weight: .bold).monospacedDigit())
                .foregroundColor(color)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .veilCard(oled: oled)
    }
}

private struct VeilShareSheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}
