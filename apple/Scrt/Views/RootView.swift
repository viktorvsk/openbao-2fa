import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

struct RootView: View {
    @Bindable var store: VaultStore
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        ZStack(alignment: .bottom) {
            content
                .frame(maxWidth: .infinity, maxHeight: .infinity)

            if let toast = store.toast {
                ToastBanner(message: toast)
                    .padding(.horizontal, 20)
                    .padding(.bottom, 24)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                    .zIndex(100)
            }
        }
        .animation(.snappy, value: store.toast)
        .onChange(of: scenePhase) { _, newPhase in
            store.handleScenePhaseChange(newPhase)
        }
        #if canImport(UIKit)
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.willEnterForegroundNotification)) { _ in
            store.handleAppBecameActive()
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)) { _ in
            store.handleAppBecameActive()
        }
        #endif
    }

    @ViewBuilder
    private var content: some View {
        switch store.screenState {
        case .loading:
            ProgressView()
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color(.systemGroupedBackground))

        case .biometricLock:
            BiometricLockView(store: store)

        case .sealed(let status):
            UnsealView(store: store, initialStatus: status)

        case .signedOut:
            SignInView(store: store)

        case .ready:
            VaultHomeView(store: store)
        }
    }
}

private struct BiometricLockView: View {
    @Bindable var store: VaultStore

    var body: some View {
        VStack(spacing: 24) {
            Spacer()
            Image(systemName: BiometricAuthenticator.biometrySystemImage)
                .font(.system(size: 52, weight: .semibold))
                .foregroundStyle(.tint)
                .symbolRenderingMode(.hierarchical)

            Text("scrt is Locked")
                .font(.title2.bold())

            Button {
                Task { await store.unlockWithBiometrics(automatic: false) }
            } label: {
                Text("Unlock with \(BiometricAuthenticator.biometryLabel)")
                    .fontWeight(.semibold)
                    .frame(maxWidth: 260)
                    .padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .buttonBorderShape(.roundedRectangle(radius: 14))

            Spacer()

            Button("Sign Out", role: .destructive) {
                Task { await store.signOut(revokeRemote: false) }
            }
            .font(.footnote)
            .padding(.bottom, 20)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(.systemGroupedBackground))
        .task {
            await store.unlockWithBiometrics(automatic: true)
        }
    }
}

private struct ToastBanner: View {
    let message: VaultStore.ToastMessage

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: message.systemImage)
                .font(.footnote.weight(.semibold))
            Text(message.text)
                .font(.subheadline.weight(.medium))
        }
        .foregroundStyle(.primary)
        .padding(.horizontal, 16)
        .padding(.vertical, 11)
        .background(.regularMaterial, in: Capsule())
        .shadow(color: .black.opacity(0.14), radius: 12, y: 4)
    }
}
