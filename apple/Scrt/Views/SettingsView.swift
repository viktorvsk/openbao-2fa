import SwiftUI

struct SettingsView: View {
    @Bindable var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    @State private var showingSignOutConfirm: Bool = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Session (KV-Admin)") {
                    LabeledContent("Server", value: store.serverURL)
                    LabeledContent("KV Mount", value: "\(store.kvMount)/")
                    if let info = store.tokenInfo {
                        LabeledContent("Identity", value: info.displayName)
                        LabeledContent("Policies", value: info.policies.joined(separator: ", "))
                        LabeledContent("Expires In", value: info.remainingDescription)
                            .foregroundStyle(.primary)
                    }
                }

                Section {
                    Toggle(isOn: $store.requireBiometrics) {
                        Label("Require \(BiometricAuthenticator.biometryLabel)", systemImage: BiometricAuthenticator.biometrySystemImage)
                    }
                    if store.requireBiometrics {
                        Toggle("Lock When Backgrounded", isOn: $store.lockOnBackground)
                    }
                    Picker("Auto-Clear Clipboard", selection: $store.clipboardClearSeconds) {
                        Text("30 seconds").tag(30)
                        Text("60 seconds").tag(60)
                        Text("2 minutes").tag(120)
                    }
                } header: {
                    Text("Security")
                } footer: {
                    Text("Your 30-day KV-admin token is stored device-only in iOS Keychain (never synced to iCloud) and copied secrets stay local-only with automatic pasteboard expiration.")
                }

                Section("OpenBao Vault") {
                    if let status = store.sealStatus {
                        LabeledContent("Status") {
                            Label(status.sealed ? "Sealed" : "Unsealed", systemImage: status.sealed ? "lock.fill" : "checkmark.circle.fill")
                                .foregroundStyle(status.sealed ? .orange : .green)
                        }
                        if let storage = status.storageType, !storage.isEmpty {
                            LabeledContent("Storage", value: storage.uppercased())
                        }
                        if !status.version.isEmpty {
                            LabeledContent("Version", value: "v\(status.version)")
                        }
                    }

                    Button {
                        dismiss()
                        Task { await store.openUnsealScreen() }
                    } label: {
                        Label("Unseal / Check Seal Status", systemImage: "lock.shield")
                    }

                    if let webUI = store.webUIURL {
                        Link(destination: webUI) {
                            Label("Open Native OpenBao Web UI", systemImage: "safari")
                        }
                    }
                }

                Section {
                    Button(role: .destructive) {
                        showingSignOutConfirm = true
                    } label: {
                        Label("Sign Out & Revoke Token", systemImage: "rectangle.portrait.and.arrow.right")
                    }
                } footer: {
                    Text("Revokes this device's KV-admin token on OpenBao and removes it from Keychain.")
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .confirmationDialog("Sign out and revoke this device token?", isPresented: $showingSignOutConfirm, titleVisibility: .visible) {
                Button("Sign Out & Revoke", role: .destructive) {
                    dismiss()
                    Task { await store.signOut(revokeRemote: true) }
                }
                Button("Cancel", role: .cancel) {}
            }
        }
    }
}
