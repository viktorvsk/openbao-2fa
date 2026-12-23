import SwiftUI

struct SettingsView: View {
    @Bindable var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    @State private var showingSignOutConfirm: Bool = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Account") {
                    LabeledContent("Server") {
                        Text(store.serverURL)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .foregroundStyle(.secondary)
                    }
                    if let info = store.tokenInfo {
                        LabeledContent("Session Expires", value: info.remainingDescription)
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
                    Button {
                        dismiss()
                        Task { await store.openUnsealScreen() }
                    } label: {
                        HStack {
                            Label("Vault Status", systemImage: "lock.shield")
                                .foregroundStyle(.primary)
                            Spacer()
                            if let status = store.sealStatus {
                                Text(status.sealed ? "Sealed" : "Unsealed")
                                    .foregroundStyle(status.sealed ? .orange : .green)
                            }
                            Image(systemName: "chevron.right")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.tertiary)
                        }
                    }

                    if let webUI = store.webUIURL {
                        Link(destination: webUI) {
                            HStack {
                                Label("Open Web UI", systemImage: "safari")
                                    .foregroundStyle(.primary)
                                Spacer()
                                Image(systemName: "arrow.up.right")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.tertiary)
                            }
                        }
                    }
                }

                Section {
                    Button("Sign Out", role: .destructive) {
                        showingSignOutConfirm = true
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
