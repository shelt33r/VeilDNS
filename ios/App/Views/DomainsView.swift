import SwiftUI

private enum DomainsSubTab: String, CaseIterable, Hashable {
    case servers
    case aiDomains
    case categories

    func title(_ s: VeilStrings) -> String {
        switch self {
        case .servers: return s.subTabServers
        case .aiDomains: return s.subTabAiDomains
        case .categories: return s.subTabCategories
        }
    }
}

struct DomainsView: View {
    @EnvironmentObject private var controller: DnsController
    @State private var selectedSubTab: DomainsSubTab = .servers
    @State private var visitedSubTabs: Set<DomainsSubTab> = [.servers]
    @State private var aiText: String = ""
    @State private var whitelistText: String = ""
    @State private var searchQuery: String = ""
    @State private var filteredAiDomains: [String] = []
    @State private var searchTask: Task<Void, Never>? = nil
    @State private var isUpdatingAi: Bool = false
    @State private var isPinging: Bool = false
    @State private var hasLoadedDomainText: Bool = false

    private var s: VeilStrings { VeilStrings(controller.config.language) }
    private var oled: Bool { controller.config.oledMode }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(s.tabDomains)
                .font(.system(size: 26, weight: .bold))
                .foregroundColor(.white)
                .padding(.horizontal, 14)
                .padding(.top, 12)

            // Segmented sub-tab switcher (Servers / AI Domains / Categories)
            HStack(spacing: 4) {
                ForEach(DomainsSubTab.allCases, id: \.rawValue) { tab in
                    let active = (tab == selectedSubTab)
                    Button {
                        selectedSubTab = tab
                        visitedSubTabs.insert(tab)
                    } label: {
                        Text(tab.title(s))
                            .font(.system(size: 12, weight: active ? .bold : .medium))
                            .foregroundColor(active ? .white : Color.white.opacity(0.7))
                            .lineLimit(1)
                            .minimumScaleFactor(0.85)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 8)
                            .background(active ? VeilTheme.aiBlue : Color.clear)
                            .cornerRadius(9)
                    }
                }
            }
            .padding(4)
            .veilCard(oled: oled)
            .padding(.horizontal, 14)

            // Lazily-mounted sub-tabs preserving scroll position and state
            ZStack {
                if visitedSubTabs.contains(.servers) {
                    let active = (selectedSubTab == .servers)
                    serversSubTab
                        .opacity(active ? 1 : 0)
                        .allowsHitTesting(active)
                        .zIndex(active ? 1 : 0)
                }

                if visitedSubTabs.contains(.aiDomains) {
                    let active = (selectedSubTab == .aiDomains)
                    aiDomainsSubTab
                        .opacity(active ? 1 : 0)
                        .allowsHitTesting(active)
                        .zIndex(active ? 1 : 0)
                }

                if visitedSubTabs.contains(.categories) {
                    let active = (selectedSubTab == .categories)
                    categoriesSubTab
                        .opacity(active ? 1 : 0)
                        .allowsHitTesting(active)
                        .zIndex(active ? 1 : 0)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .onChange(of: selectedSubTab) { next in
            if next == .aiDomains && !hasLoadedDomainText {
                loadDomainTextsOffMain()
            }
        }
        .onChange(of: searchQuery) { query in
            scheduleDomainSearch(query)
        }
    }

    private var serversSubTab: some View {
        let allAiUpstreams = VeilDefaults.aiUpstreams + [controller.config.customAiUpstream]
        return ScrollView {
            LazyVStack(alignment: .leading, spacing: 14) {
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
                    ForEach(allAiUpstreams) { u in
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
                                    latencyBadge(ms, errorLabel: controller.serverErrors[u.id])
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
                                    latencyBadge(ms, errorLabel: controller.serverErrors[u.id])
                                }
                            }
                        }
                    }
                }
                .padding(14)
                .veilCard(oled: oled)
            }
            .padding(.horizontal, 14)
            .padding(.top, 4)
            .padding(.bottom, 96)
        }
    }

    private var aiDomainsSubTab: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 12) {
                TextField(s.searchDomainsHint, text: $searchQuery)
                    .font(.system(size: 13))
                    .foregroundColor(.white)
                    .autocapitalization(.none)
                    .disableAutocorrection(true)
                    .padding(10)
                    .background(VeilTheme.elevatedSurface)
                    .cornerRadius(10)

                if !searchQuery.trimmingCharacters(in: .whitespaces).isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(Array(filteredAiDomains.enumerated()), id: \.offset) { _, domain in
                            Text(domain)
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundColor(.white)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.vertical, 4)
                        }
                    }
                    .padding(12)
                    .veilCard(oled: oled)
                }

                VStack(alignment: .leading, spacing: 8) {
                    Text(s.aiDomains)
                        .font(.system(size: 15, weight: .bold))
                        .foregroundColor(.white)
                    TextEditor(text: $aiText)
                        .font(.system(size: 12, design: .monospaced))
                        .frame(minHeight: 140)
                        .scrollContentBackground(.hidden)
                        .background(VeilTheme.elevatedSurface)
                        .cornerRadius(10)

                    Text(s.whitelist)
                        .font(.system(size: 15, weight: .bold))
                        .foregroundColor(.white)
                    TextEditor(text: $whitelistText)
                        .font(.system(size: 12, design: .monospaced))
                        .frame(minHeight: 72)
                        .scrollContentBackground(.hidden)
                        .background(VeilTheme.elevatedSurface)
                        .cornerRadius(10)

                    Button {
                        saveDomainTextsOffMain()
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
            }
            .padding(.horizontal, 14)
            .padding(.top, 4)
            .padding(.bottom, 96)
        }
        .onAppear {
            if !hasLoadedDomainText {
                loadDomainTextsOffMain()
            }
        }
    }

    private var categoriesSubTab: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 14) {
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
                    HStack {
                        Text(s.adblockLists)
                            .font(.system(size: 15, weight: .bold))
                            .foregroundColor(.white)
                        Spacer()
                        Button {
                            Task {
                                let count = await controller.downloadEnabledAdBlockLists()
                                controller.showBanner("\(s.adblockLists): \(count)")
                            }
                        } label: {
                            Text(s.isRu ? "Обновить" : "Update")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundColor(VeilTheme.accent)
                        }
                    }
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
            .padding(.top, 4)
            .padding(.bottom, 96)
        }
    }

    private func loadDomainTextsOffMain() {
        hasLoadedDomainText = true
        let aiList = controller.config.aiDomains
        let wlList = controller.config.whitelistDomains
        Task.detached(priority: .userInitiated) {
            let aiJoined = aiList.joined(separator: "\n")
            let wlJoined = wlList.joined(separator: "\n")
            await MainActor.run {
                aiText = aiJoined
                whitelistText = wlJoined
            }
        }
    }

    private func saveDomainTextsOffMain() {
        let aiRaw = aiText
        let wlRaw = whitelistText
        let savedMsg = s.rulesSaved
        Task.detached(priority: .userInitiated) {
            let aiParsed = aiRaw.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            let wlParsed = wlRaw.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            await MainActor.run {
                controller.updateConfig { cfg in
                    cfg.aiDomains = aiParsed
                    cfg.whitelistDomains = wlParsed
                }
                controller.showBanner(savedMsg)
            }
        }
    }

    private func scheduleDomainSearch(_ query: String) {
        searchTask?.cancel()
        let trimmed = query.trimmingCharacters(in: .whitespaces).lowercased()
        let source = controller.config.aiDomains
        if trimmed.isEmpty {
            filteredAiDomains = []
            return
        }
        searchTask = Task.detached(priority: .userInitiated) {
            try? await Task.sleep(nanoseconds: 180_000_000)
            guard !Task.isCancelled else { return }
            let matches = source.filter { $0.lowercased().contains(trimmed) }
            await MainActor.run {
                guard !Task.isCancelled else { return }
                filteredAiDomains = matches
            }
        }
    }

    private func latencyBadge(_ ms: Int, errorLabel: String? = nil) -> some View {
        let color: Color = ms < 0 ? VeilTheme.accent : (ms < 250 ? VeilTheme.activeGreen : (ms < 600 ? VeilTheme.warningAmber : VeilTheme.accent))
        let text = ms < 0 ? (errorLabel ?? "ERR") : "\(ms) ms"
        return Text(text)
            .font(.system(size: 11, weight: .bold).monospacedDigit())
            .foregroundColor(color)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(color.opacity(0.14))
            .cornerRadius(6)
    }
}
