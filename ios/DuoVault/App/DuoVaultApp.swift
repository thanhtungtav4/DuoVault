import SwiftUI

@main
struct DuoVaultApp: App {
    var body: some Scene {
        WindowGroup {
            #if DEBUG
            ShellView(
                model: ShellViewModel(),
                shield: PrivacyShieldModel(readIsCaptured: { UIScreen.main.isCaptured })
            )
                .preferredColorScheme(.dark)
            #else
            ReleaseLockedView().preferredColorScheme(.dark)
            #endif
        }
    }
}
