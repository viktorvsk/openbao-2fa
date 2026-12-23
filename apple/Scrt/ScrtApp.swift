import SwiftUI

@main
struct ScrtApp: App {
    @State private var store = VaultStore()

    var body: some Scene {
        WindowGroup {
            RootView(store: store)
                .task {
                    await store.bootstrap()
                }
                .onOpenURL { url in
                    store.handleIncomingURL(url)
                }
        }
    }
}
