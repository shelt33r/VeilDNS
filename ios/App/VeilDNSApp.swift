import SwiftUI

@main
struct VeilDNSApp: App {
    @StateObject private var controller = DnsController()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(controller)
                .preferredColorScheme(.dark)
        }
    }
}
