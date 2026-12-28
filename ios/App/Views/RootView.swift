import SwiftUI

enum VeilTab: Int, CaseIterable {
    case home = 0
    case domains = 1
    case logs = 2

    var icon: String {
        switch self {
        case .home: return "shield.fill"
        case .domains: return "network"
        case .logs: return "slider.horizontal.3"
        }
    }

    func title(_ s: VeilStrings) -> String {
        switch self {
        case .home: return s.tabHome
        case .domains: return s.tabDomains
        case .logs: return s.tabLogs
        }
    }
}

struct RootView: View {
    @EnvironmentObject private var controller: DnsController
    @Environment(\.scenePhase) private var scenePhase
    @State private var selectedTab: VeilTab = .home
    @State private var visitedTabs: Set<VeilTab> = [.home]
    @State private var refreshTimer: Timer? = nil

    private var s: VeilStrings { VeilStrings(controller.config.language) }

    var body: some View {
        ZStack(alignment: .bottom) {
            VeilTheme.bg(oled: controller.config.oledMode)
                .ignoresSafeArea()

            ZStack {
                if visitedTabs.contains(.home) {
                    let active = (selectedTab == .home)
                    HomeView()
                        .opacity(active ? 1 : 0)
                        .allowsHitTesting(active)
                        .zIndex(active ? 1 : 0)
                }
                if visitedTabs.contains(.domains) {
                    let active = (selectedTab == .domains)
                    DomainsView()
                        .opacity(active ? 1 : 0)
                        .allowsHitTesting(active)
                        .zIndex(active ? 1 : 0)
                }
                if visitedTabs.contains(.logs) {
                    let active = (selectedTab == .logs)
                    LogsSettingsView()
                        .opacity(active ? 1 : 0)
                        .allowsHitTesting(active)
                        .zIndex(active ? 1 : 0)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            if let banner = controller.statusBanner {
                VStack {
                    Text(banner)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundColor(.white)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                        .background(Color.black.opacity(0.9))
                        .clipShape(Capsule())
                        .overlay(Capsule().stroke(Color.white.opacity(0.14), lineWidth: 0.5))
                        .padding(.top, 10)
                    Spacer()
                }
                .allowsHitTesting(false)
            }

            capsuleTabBar
                .padding(.horizontal, 12)
                .padding(.bottom, 6)
        }
        .onAppear { startTimerIfActive() }
        .onDisappear { stopTimer() }
        .onChange(of: scenePhase) { phase in
            if phase == .active {
                startTimerIfActive()
            } else {
                stopTimer()
            }
        }
        .onChange(of: selectedTab) { next in
            visitedTabs.insert(next)
            startTimerIfActive()
        }
    }

    private var capsuleTabBar: some View {
        HStack(spacing: 4) {
            ForEach(VeilTab.allCases, id: \.rawValue) { tab in
                let active = (tab == selectedTab)
                Button {
                    selectedTab = tab
                } label: {
                    VStack(spacing: 3) {
                        Image(systemName: tab.icon)
                            .font(.system(size: 17, weight: .medium))
                        Text(tab.title(s))
                            .font(.system(size: 10.5, weight: active ? .bold : .medium))
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                    }
                    .foregroundColor(active ? VeilTheme.accent : Color.white.opacity(0.75))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 7)
                    .background(
                        Capsule().fill(active ? VeilTheme.accent.opacity(0.18) : Color.clear)
                    )
                }
            }
        }
        .padding(5)
        .background(Color.black)
        .clipShape(Capsule())
        .overlay(
            Capsule().stroke(controller.config.oledMode ? VeilTheme.oledBorder : Color.white.opacity(0.10), lineWidth: 0.5)
        )
        .shadow(color: .black.opacity(0.45), radius: 14, y: 6)
    }

    private func startTimerIfActive() {
        stopTimer()
        guard scenePhase == .active, selectedTab != .domains else { return }
        let includeLogs = (selectedTab == .logs)
        controller.refreshTelemetry(includeLogs: includeLogs)
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { _ in
            Task { @MainActor in
                controller.refreshTelemetry(includeLogs: selectedTab == .logs)
            }
        }
    }

    private func stopTimer() {
        refreshTimer?.invalidate()
        refreshTimer = nil
    }
}
