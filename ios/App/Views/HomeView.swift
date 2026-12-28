import SwiftUI

struct HomeView: View {
    @EnvironmentObject private var controller: DnsController
    private var s: VeilStrings { VeilStrings(controller.config.language) }
    private var oled: Bool { controller.config.oledMode }

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                HStack {
                    Text("VeilDNS")
                        .font(.system(size: 26, weight: .bold))
                        .foregroundColor(.white)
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

                    Text("\(controller.mode.rawValue)")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(VeilTheme.secondaryText)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)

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
