import SwiftUI

struct DomainsView: View {
    @EnvironmentObject private var controller: DnsController
    @State private var aiText: String = ""
    @State private var whitelistText: String = ""
    @State private var isUpdatingAi: Bool = false
    @State private var isPinging: Bool = false

    private var s: VeilStrings { VeilStrings(controller.config.language) }
    private var oled: Bool { controller.config.oledMode }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text(s.tabDomains)
                    .font(.system(size: 26, weight: .bold))
                    .foregroundColor(.white)

                // AI Server Picker
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text(s.aiServer)
                            .font(.system(size: 15, weight: .bold))
                            .foregroundColor(.white)
                        Spacer()
                        Button {
                            isPinging = true
                            Task {
                                await controller.pingAllServers()
                                isPinging = false
                            }
                        } label: {
                            Text(isPinging ? s.pingChecking : s.btnPingServers)
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundColor(.white)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(isPinging ? VeilTheme.elevatedSurface : VeilTheme.aiBlue)
                                .cornerRadius(8)
                        }
                        .disabled(isPinging)
                    }
                    ForEach(VeilDefaults.aiUpstreams + [controller.config.customAiUpstream]) { u in
                        Button {
                            controller.updateConfig { $0.aiUpstreamId = u.id }
                        } label: {
                            HStack {
                                Image(systemName: controller.config.aiUpstreamId == u.id ? "largecircle.fill.circle" : "circle")
                                    .foregroundColor(VeilTheme.accent)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(u.name).foregroundColor(.white).font(.system(size: 14))
                                    Text(u.endpoint).foregroundColor(VeilTheme.secondaryText).font(.system(size: 11)).lineLimit(1)
                                }
                                Spacer()
                                if let ms = controller.serverLatencies[u.id] {
                                    latencyBadge(ms)
                                }
                            }
                        }
                    }
                }
                .padding(14)
                .veilCard(oled: oled)

                // Default Server Picker
                VStack(alignment: .leading, spacing: 8) {
                    Text(s.defaultServer)
                        .font(.system(size: 15, weight: .bold))
                        .foregroundColor(.white)
                    ForEach(VeilDefaults.defaultUpstreams) { u in
                        Button {
                            controller.updateConfig { $0.defaultUpstreamId = u.id }
                        } label: {
                            HStack {
                                Image(systemName: controller.config.defaultUpstreamId == u.id ? "largecircle.fill.circle" : "circle")
                                    .foregroundColor(VeilTheme.aiBlue)
                                Text(u.name).foregroundColor(.white).font(.system(size: 14))
                                Spacer()
                                if let ms = controller.serverLatencies[u.id] {
                                    latencyBadge(ms)
                                }
                            }
                        }
                    }
                }
                .padding(14)
                .veilCard(oled: oled)

                // AI Domains & Whitelist Editor
                VStack(alignment: .leading, spacing: 8) {
                    Text(s.aiDomains)
                        .font(.system(size: 15, weight: .bold))
                        .foregroundColor(.white)
                    TextEditor(text: $aiText)
                        .font(.system(size: 12, design: .monospaced))
                        .frame(minHeight: 120)
                        .scrollContentBackground(.hidden)
                        .background(VeilTheme.elevatedSurface)
                        .cornerRadius(10)

                    Text(s.whitelist)
                        .font(.system(size: 15, weight: .bold))
                        .foregroundColor(.white)
                    TextEditor(text: $whitelistText)
                        .font(.system(size: 12, design: .monospaced))
                        .frame(minHeight: 64)
                        .scrollContentBackground(.hidden)
                        .background(VeilTheme.elevatedSurface)
                        .cornerRadius(10)

                    Button {
                        controller.updateConfig { cfg in
                            cfg.aiDomains = aiText.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                            cfg.whitelistDomains = whitelistText.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                        }
                        controller.showBanner(s.rulesSaved)
                    } label: {
                        Text(s.saveRules)
                            .font(.system(size: 14, weight: .bold))
                            .foregroundColor(.white)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(VeilTheme.accent)
                            .cornerRadius(10)
                    }
                }
                .padding(14)
                .veilCard(oled: oled)

                // AI Categories (v2fly/domain-list-community)
                VStack(alignment: .leading, spacing: 8) {
                    Text(s.aiCategories)
                        .font(.system(size: 15, weight: .bold))
                        .foregroundColor(.white)
                    ForEach(controller.config.aiCategories) { cat in
                        Toggle(cat.name, isOn: Binding(
                            get: { cat.enabled },
                            set: { val in
                                controller.updateConfig { cfg in
                                    if let idx = cfg.aiCategories.firstIndex(where: { $0.id == cat.id }) {
                                        cfg.aiCategories[idx].enabled = val
                                    }
                                }
                            }
                        ))
                        .foregroundColor(.white)
                        .tint(VeilTheme.aiBlue)
                    }
                    Button {
                        isUpdatingAi = true
                        Task {
                            let count = await controller.downloadEnabledAiCategories()
                            isUpdatingAi = false
                            controller.showBanner("\(s.updateAiCategories): \(count)")
                        }
                    } label: {
                        Text(isUpdatingAi ? "..." : s.updateAiCategories)
                            .font(.system(size: 14, weight: .bold))
                            .foregroundColor(.white)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .background(VeilTheme.aiBlue)
                            .cornerRadius(10)
                    }
                    .disabled(isUpdatingAi)
                }
                .padding(14)
                .veilCard(oled: oled)

                // AdBlock Lists
                VStack(alignment: .leading, spacing: 8) {
                    Text(s.adblockLists)
                        .font(.system(size: 15, weight: .bold))
                        .foregroundColor(.white)
                    ForEach(controller.config.adBlockLists) { list in
                        Toggle(list.name, isOn: Binding(
                            get: { list.enabled },
                            set: { val in
                                controller.updateConfig { cfg in
                                    if let idx = cfg.adBlockLists.firstIndex(where: { $0.id == list.id }) {
                                        cfg.adBlockLists[idx].enabled = val
                                    }
                                }
                            }
                        ))
                        .foregroundColor(.white)
                        .tint(VeilTheme.accent)
                    }
                }
                .padding(14)
                .veilCard(oled: oled)
            }
            .padding(.horizontal, 14)
            .padding(.top, 12)
            .padding(.bottom, 96)
        }
        .onAppear {
            aiText = controller.config.aiDomains.joined(separator: "\n")
            whitelistText = controller.config.whitelistDomains.joined(separator: "\n")
        }
    }

    private func latencyBadge(_ ms: Int) -> some View {
        let color: Color = ms < 0 ? VeilTheme.accent : (ms < 250 ? VeilTheme.activeGreen : (ms < 600 ? VeilTheme.warningAmber : VeilTheme.accent))
        let text = ms < 0 ? "ERR" : "\(ms) ms"
        return Text(text)
            .font(.system(size: 11, weight: .bold).monospacedDigit())
            .foregroundColor(color)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(color.opacity(0.14))
            .cornerRadius(6)
    }
}
