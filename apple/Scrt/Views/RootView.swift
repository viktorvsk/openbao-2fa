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
        // Only trigger active-state hooks on didBecomeActive (not willEnterForeground) so
        // Face ID LAContext is never called while the window is still transitioning.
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
        VStack(spacing: 0) {
            Spacer()

            VStack(spacing: 16) {
                ZStack {
                    Circle()
                        .fill(Color.accentColor.opacity(0.12))
                        .frame(width: 84, height: 84)
                    Image(systemName: "key.shield.fill")
                        .font(.system(size: 38, weight: .semibold))
                        .foregroundStyle(.tint)
                        .symbolRenderingMode(.hierarchical)
                }

                VStack(spacing: 4) {
                    Text("scrt")
                        .font(.title2.bold())
                    Text(store.isScanningBiometrics ? "Authenticating..." : "Locked")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
            }

            Button {
                Task { await store.unlockWithBiometrics(automatic: false) }
            } label: {
                HStack(spacing: 8) {
                    if store.isScanningBiometrics {
                        ProgressView()
                            .tint(.white)
                    } else {
                        Image(systemName: BiometricAuthenticator.biometrySystemImage)
                            .font(.body.weight(.semibold))
                    }
                    Text("Unlock with \(BiometricAuthenticator.biometryLabel)")
                        .font(.body.weight(.semibold))
                }
                .padding(.horizontal, 24)
                .padding(.vertical, 6)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .buttonBorderShape(.capsule)
            .disabled(store.isScanningBiometrics)
            .padding(.top, 28)

            Spacer()

            Button("Sign Out", role: .destructive) {
                Task { await store.signOut(revokeRemote: false) }
            }
            .font(.subheadline)
            .padding(.bottom, 24)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(.systemGroupedBackground))
        .task {
            store.scheduleAutomaticBiometricUnlock()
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
