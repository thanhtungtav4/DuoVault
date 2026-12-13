import SwiftUI

@main
struct DuoVaultApp: App {
    var body: some Scene {
        WindowGroup {
            HomeView(model: HomeViewModel())
                .preferredColorScheme(.dark)
        }
    }
}
