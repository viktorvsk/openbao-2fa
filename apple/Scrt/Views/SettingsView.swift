import SwiftUI

struct SettingsView: View {
    @Bindable var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    @State private var showingSignOutConfirm: Bool = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Account") {
                    LabeledContent("Server", value: store.serverURL)
                    if let info = store.tokenInfo {
                        LabeledContent("Session Expires", value: info.remainingDescription)
                    }
                    Button("Sign Out", role: .destructive) {
                        showingSignOutConfirm = true
                    }
                }

                Section("Security") {
                    Toggle(isOn: $store.requireBiometrics) {
                        Label(BiometricAuthenticator.biometryLabel, systemImage: BiometricAuthenticator.biometrySystemImage)
                    }
                    if store.requireBiometrics {
                        Toggle("Lock on Background", isOn: $store.lockOnBackground)
                    }
                    Picker("Clear Clipboard", selection: $store.clipboardClearSeconds) {
                        Text("30s").tag(30)
                        Text("60s").tag(60)
                        Text("2m").tag(120)
                    }
                }

                Section("Vault") {
                    if let status = store.sealStatus {
                        LabeledContent("Status") {
                            Label(status.sealed ? "Sealed" : "Unsealed", systemImage: status.sealed ? "lock.fill" : "checkmark.circle.fill")
                                .foregroundStyle(status.sealed ? .orange : .green)
                        }
                    }

                    Button {
                        dismiss()
                        Task { await store.openUnsealScreen() }
                    } label: {
                        Label("Unseal Vault", systemImage: "lock.shield")
                    }

                    if let webUI = store.webUIURL {
                        Link(destination: webUI) {
                            Label("Open Web UI", systemImage: "safari")
                        }
                    }
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .confirmationDialog("Sign out and revoke this session?", isPresented: $showingSignOutConfirm, titleVisibility: .visible) {
                Button("Sign Out", role: .destructive) {
                    dismiss()
                    Task { await store.signOut(revokeRemote: true) }
                }
                Button("Cancel", role: .cancel) {}
            }
        }
    }
}
