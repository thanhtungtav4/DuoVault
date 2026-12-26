import SwiftUI

/// Release does not instantiate the demo shell or expose any unlock action.
struct ReleaseLockedView: View {
    var body: some View {
        ZStack {
            Theme.background.ignoresSafeArea()
            VStack(spacing: Theme.Spacing.medium) {
                Text("release.locked.title", tableName: "Release")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(Theme.text)
                    .accessibilityAddTraits(.isHeader)
                Text("release.locked.body", tableName: "Release")
                    .font(.body)
                    .foregroundStyle(Theme.textSecondary)
                    .multilineTextAlignment(.center)
            }
            .padding(Theme.Spacing.large)
        }
    }
}
