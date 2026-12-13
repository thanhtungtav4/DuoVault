import SwiftUI

struct HomeView: View {
    @StateObject private var model: HomeViewModel

    init(model: @autoclosure @escaping () -> HomeViewModel) {
        _model = StateObject(wrappedValue: model())
    }

    var body: some View {
        ZStack {
            Theme.background.ignoresSafeArea()
            VStack(spacing: Theme.Spacing.medium) {
                Text("home.title")
                    .font(.system(size: 30, weight: .semibold))
                    .foregroundStyle(Theme.text)
                Text(model.state == .locked ? "home.locked" : "home.unlocked")
                    .font(.system(size: 15))
                    .foregroundStyle(Theme.textSecondary)
                Button(action: model.toggleLock) {
                    Text(model.state == .locked ? "home.unlock" : "home.lock")
                        .font(.system(size: 15, weight: .semibold))
                        .frame(maxWidth: .infinity, minHeight: 48)
                }
                .foregroundStyle(Theme.onAccent)
                .background(Theme.accent, in: Capsule())
                .padding(.top, Theme.Spacing.large)
            }
            .padding(Theme.Spacing.large)
        }
    }
}

#Preview {
    HomeView(model: HomeViewModel())
        .preferredColorScheme(.dark)
}
