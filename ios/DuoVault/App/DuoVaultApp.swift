import SwiftUI

@main
struct DuoVaultApp: App {
    var body: some Scene {
        WindowGroup {
            ShellView(model: ShellViewModel())
                .preferredColorScheme(.dark)
        }
    }
}
