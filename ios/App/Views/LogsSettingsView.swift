import SwiftUI
import UIKit

struct LogsSettingsView: View {
    @EnvironmentObject private var controller: DnsController
    @State private var diagResult: String? = nil

    private var s: VeilStrings { VeilStrings(controller.config.language) }
    private var oled: Bool { controller.config.oledMode }

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 12) {
                Text(s.tabLogs)
                    .font(.system(size: 26, weight: .bold))
                    .foregroundColor(.white)

                // Actions & Diagnostics
                VStack(alignment: .leading, spacing: 8) {
                    Text(s.actions)
                        .font(.system(size: 15, weight: .bold))
                        .foregroundColor(.white)

                    HStack(spacing: 8) {
                        actionButton(s.btnCheck, color: VeilTheme.aiBlue) {
                            Task {
                                let res = await DohDotTransport.shared.testPorts(for: controller.config.activeAiUpstream())
                                let ok = res.first(where: { $0.port == 443 })?.reachable == true
                                diagResult = ok ? "OK (:443 reachable)" : "FAIL (:443 unreachable)"
                            }
                        }
                        actionButton(s.btnPortTest, color: VeilTheme.elevatedSurface) {
                            Task {
                                let res = await DohDotTransport.shared.testPorts(for: controller.config.activeAiUpstream())
                                diagResult = res.map { ":\($0.port) \($0.reachable ? "OK" : "FAIL") (\($0.latencyMs)ms)" }.joined(separator: " | ")
                            }
                        }
                    }

                    HStack(spacing: 8) {
                        actionButton(s.btnClearCache, color: VeilTheme.elevatedSurface) {
                            controller.clearCache()
                        }
                        actionButton(s.btnCopyConfig, color: VeilTheme.accent) {
                            UIPasteboard.general.string = controller.config.encodeBase64()
                            controller.showBanner(s.copied)
                        }
                    }

                    actionButton(s.btnPasteConfig, color: VeilTheme.elevatedSurface) {
                        let raw = UIPasteboard.general.string ?? ""
                        if let decoded = VeilConfig.decode(from: raw) {
                            controller.updateConfig { $0 = decoded }
                            controller.showBanner(s.pasted)
                        } else {
                            controller.showBanner(s.invalidConfig)
                        }
                    }

                    if let diagResult {
                        Text(diagResult)
                            .font(.system(size: 11.5, weight: .medium).monospacedDigit())
                            .foregroundColor(VeilTheme.activeGreen)
                    }
                }
                .padding(14)
                .veilCard(oled: oled)

                // Cloudflare WARP Settings
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text(s.warpModeTitle)
                            .foregroundColor(.white)
                            .font(.system(size: 14, weight: .semibold))
                        Spacer()
                        Text(s.warpMtuLabel)
                            .font(.system(size: 11, weight: .semibold).monospacedDigit())
                            .foregroundColor(VeilTheme.aiBlue)
                    }
                    HStack(spacing: 8) {
                        ForEach([("split", s.warpModeSplit), ("global", s.warpModeGlobal), ("warp_only", s.warpModeOnly)], id: \.0) { mode, label in
                            Button {
                                controller.updateConfig { $0.warpRoutingMode = mode }
                            } label: {
                                Text(label)
                                    .font(.system(size: 11, weight: .semibold))
                                    .foregroundColor(.white)
                                    .lineLimit(2)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 8)
                                    .padding(.horizontal, 6)
                                    .background(controller.config.warpRoutingMode == mode ? VeilTheme.aiBlue : VeilTheme.elevatedSurface)
                                    .cornerRadius(8)
                            }
                        }
                    }
                    actionButton(s.warpRegenerateKeys, color: VeilTheme.elevatedSurface) {
                        Task {
                            if let creds = try? await WarpClient.registerNewAccount() {
                                WarpKeychainStore.shared.save(creds)
                                controller.showBanner(s.warpKeysRegenerated)
                            }
                        }
                    }
                }
                .padding(14)
                .veilCard(oled: oled)

                // Appearance & Language
                VStack(spacing: 8) {
                    Toggle(s.oledMode, isOn: Binding(
                        get: { controller.config.oledMode },
                        set: { v in controller.updateConfig { $0.oledMode = v } }
                    ))
                    .foregroundColor(.white)
                    .tint(VeilTheme.accent)

                    Toggle(s.loggingEnabled, isOn: Binding(
                        get: { controller.config.loggingEnabled },
                        set: { v in
                            controller.updateConfig { $0.loggingEnabled = v }
                            if !v { controller.clearLogs() }
                        }
                    ))
                    .foregroundColor(.white)
                    .tint(VeilTheme.accent)

                    HStack {
                        Text(s.language)
                            .foregroundColor(.white)
                            .font(.system(size: 14))
                        Spacer()
                        ForEach(["ru", "en"], id: \.self) { code in
                            Button {
                                controller.updateConfig { $0.language = code }
                            } label: {
                                Text(code.uppercased())
                                    .font(.system(size: 12, weight: .bold))
                                    .foregroundColor(.white)
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 6)
                                    .background(controller.config.language == code ? VeilTheme.accent : VeilTheme.elevatedSurface)
                                    .cornerRadius(8)
                            }
                        }
                    }
                }
                .padding(14)
                .veilCard(oled: oled)

                // Live Log
                HStack {
                    Text(s.liveLog)
                        .font(.system(size: 16, weight: .bold))
                        .foregroundColor(.white)
                    Spacer()
                    Button(s.clearLogs) { controller.clearLogs() }
                        .font(.system(size: 13))
                        .foregroundColor(VeilTheme.accent)
                }

                ForEach(controller.logs) { entry in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(entry.domain)
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundColor(.white)
                                .lineLimit(1)
                            Spacer()
                            Text("\(entry.qtypeLabel) • \(entry.actionLabel)")
                                .font(.system(size: 11, weight: .medium).monospacedDigit())
                                .foregroundColor(VeilTheme.secondaryText)
                        }
                        HStack(spacing: 6) {
                            chip(s.allow) { controller.addQuickRule(listType: 0, domain: entry.domain) }
                            chip(s.aiRule) { controller.addQuickRule(listType: 1, domain: entry.domain) }
                            chip(s.block) { controller.addQuickRule(listType: 2, domain: entry.domain) }
                        }
                    }
                    .padding(10)
                    .veilCard(oled: oled, cornerRadius: 12)
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 12)
            .padding(.bottom, 96)
        }
    }

    private func actionButton(_ title: String, color: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 12, weight: .semibold))
                .foregroundColor(.white)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 9)
                .background(color)
                .cornerRadius(10)
        }
    }

    private func chip(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(.white.opacity(0.9))
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(VeilTheme.elevatedSurface)
                .cornerRadius(6)
        }
    }
}
