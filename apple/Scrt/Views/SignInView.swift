import SwiftUI

struct SignInView: View {
    @Bindable var store: VaultStore
    @State private var showManualToken: Bool = false
    @State private var manualToken: String = ""
    @State private var unwrapManualToken: Bool = false
    @State private var isSubmittingManual: Bool = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(spacing: 14) {
                        ZStack {
                            RoundedRectangle(cornerRadius: 20, style: .continuous)
                                .fill(.tint.opacity(0.14))
                                .frame(width: 72, height: 72)
                            Image(systemName: "key.shield.fill")
                                .font(.system(size: 34))
                                .foregroundStyle(.tint)
                        }

                        VStack(spacing: 4) {
                            Text("scrt")
                                .font(.title.bold())
                            Text("Personal OpenBao Secrets Manager")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }

                        if let status = store.sealStatus {
                            HStack(spacing: 6) {
                                Image(systemName: status.sealed ? "lock.fill" : "checkmark.circle.fill")
                                Text(status.sealed ? "Vault Sealed" : "Vault Unsealed · \(status.storageType?.uppercased() ?? "OpenBao") v\(status.version)")
                            }
                            .font(.caption.weight(.medium))
                            .foregroundStyle(status.sealed ? .orange : .green)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 5)
                            .background((status.sealed ? Color.orange : Color.green).opacity(0.12), in: Capsule())
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }

                Section {
                    TextField("https://openbao-2fa.fibe.live", text: $store.serverURL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } header: {
                    Text("Server")
                }

                Section {
                    if let pending = store.pendingTelegramLogin {
                        VStack(spacing: 14) {
                            Text("Verify Code in Telegram")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.secondary)

                            Text(pending.verifyCode)
                                .font(.system(size: 36, weight: .bold, design: .monospaced))
                                .tracking(4)
                                .foregroundStyle(.primary)
                                .padding(.horizontal, 20)
                                .padding(.vertical, 12)
                                .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                                        .strokeBorder(.tint.opacity(0.35), lineWidth: 1.5)
                                )

                            HStack(spacing: 8) {
                                ProgressView()
                                    .controlSize(.small)
                                Text(store.telegramLoginStatusMessage ?? "Waiting for your approval...")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }

                            Button("Cancel Request", role: .destructive) {
                                store.cancelTelegramLogin()
                            }
                            .font(.footnote.weight(.medium))
                            .padding(.top, 4)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                    } else {
                        Button {
                            Task { await store.startTelegramLogin() }
                        } label: {
                            HStack {
                                Spacer()
                                if store.isWaitingForTelegram {
                                    ProgressView()
                                        .padding(.trailing, 6)
                                } else {
                                    Image(systemName: "paperplane.fill")
                                }
                                Text("Sign in with Telegram")
                                    .fontWeight(.semibold)
                                Spacer()
                            }
                            .padding(.vertical, 4)
                        }
                        .disabled(store.isWaitingForTelegram)
                    }
                } header: {
                    Text("Owner Login (30-Day KV-Admin)")
                } footer: {
                    Text("Sends a confirmation card strictly to your owner Telegram account. Or send /login in your scrt Telegram bot and tap Open in scrt App.")
                }

                if let err = store.errorBanner {
                    Section {
                        Label(err, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.footnote)
                    }
                }

                Section {
                    DisclosureGroup("Use Wrap Token or Direct Token", isExpanded: $showManualToken) {
                        HStack {
                            SecureField("hvs.CAES... or hvs....", text: $manualToken)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .font(.system(.body, design: .monospaced))

                            Button("Paste") {
                                if let pasted = ClipboardManager.pasteString() {
                                    manualToken = pasted.trimmingCharacters(in: .whitespacesAndNewlines)
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }

                        Toggle("Unwrap single-use wrap token", isOn: $unwrapManualToken)

                        Button {
                            Task {
                                isSubmittingManual = true
                                await store.signInWithToken(manualToken, unwrapFirst: unwrapManualToken)
                                isSubmittingManual = false
                                manualToken = ""
                            }
                        } label: {
                            HStack {
                                Spacer()
                                if isSubmittingManual {
                                    ProgressView().padding(.trailing, 6)
                                }
                                Text("Sign In with Token")
                                    .fontWeight(.semibold)
                                Spacer()
                            }
                        }
                        .disabled(isSubmittingManual || manualToken.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }

                Section("Vault Actions") {
                    Button {
                        Task { await store.openUnsealScreen() }
                    } label: {
                        Label("Check Seal Status / Unseal Vault", systemImage: "lock.shield")
                    }
                    if let webUI = store.webUIURL {
                        Link(destination: webUI) {
                            Label("Open Native OpenBao Web UI", systemImage: "safari")
                        }
                    }
                }
            }
            .navigationTitle("Sign In")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}
