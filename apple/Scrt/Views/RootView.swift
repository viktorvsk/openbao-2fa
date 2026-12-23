import SwiftUI

struct RootView: View {
    @Bindable var store: VaultStore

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
    }

    @ViewBuilder
    private var content: some View {
        switch store.screenState {
        case .loading:
            VStack(spacing: 16) {
                Image(systemName: "key.shield.fill")
                    .font(.system(size: 52))
                    .foregroundStyle(.tint)
                ProgressView("Connecting to vault...")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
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
            ZStack {
                Circle()
                    .fill(.tint.opacity(0.12))
                    .frame(width: 96, height: 96)
                Image(systemName: BiometricAuthenticator.biometrySystemImage)
                    .font(.system(size: 42))
                    .foregroundStyle(.tint)
            }

            VStack(spacing: 8) {
                Text("scrt is Locked")
                    .font(.title2.bold())
                Text("Authenticate with \(BiometricAuthenticator.biometryLabel) to access your OpenBao secrets.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 32)
            }

            Button {
                Task { await store.unlockWithBiometrics() }
            } label: {
                Label("Unlock with \(BiometricAuthenticator.biometryLabel)", systemImage: BiometricAuthenticator.biometrySystemImage)
                    .font(.headline)
                    .frame(maxWidth: 280)
                    .padding(.vertical, 14)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)

            Spacer()

            Button("Sign Out", role: .destructive) {
                Task { await store.signOut(revokeRemote: false) }
            }
            .font(.footnote)
            .padding(.bottom, 20)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(.systemGroupedBackground))
    }
}

private struct ToastBanner: View {
    let message: VaultStore.ToastMessage

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: message.systemImage)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.white)
            Text(message.text)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(.white)
                .lineLimit(2)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(.black.opacity(0.86), in: Capsule())
        .shadow(color: .black.opacity(0.2), radius: 10, y: 4)
    }
}
