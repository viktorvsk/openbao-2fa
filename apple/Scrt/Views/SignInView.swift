import SwiftUI

struct SignInView: View {
    @Bindable var store: VaultStore
    @State private var showingTokenSheet: Bool = false
    @State private var manualToken: String = ""
    @State private var isSubmittingManual: Bool = false
    @FocusState private var urlFocused: Bool

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 28) {
                    Spacer(minLength: 28)

                    // Minimal, Apple-native hero (no boxed card clutter)
                    VStack(spacing: 12) {
                        Image(systemName: "key.shield.fill")
                            .font(.system(size: 56, weight: .semibold))
                            .foregroundStyle(.tint)
                            .symbolRenderingMode(.hierarchical)

                        Text("scrt")
                            .font(.largeTitle.bold())

                        Text("OpenBao Secrets")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    if let pending = store.pendingTelegramLogin {
                        pendingApprovalCard(pending)
                    } else {
                        signInControls
                    }

                    if let err = store.errorBanner {
                        Label(err, systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote)
                            .foregroundStyle(.red)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 8)
                    }

                    Spacer(minLength: 20)
                }
                .padding(.horizontal, 24)
            }
            .scrollDismissesKeyboard(.interactively)
            .background(Color(.systemGroupedBackground))
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button {
                            Task { await store.openUnsealScreen() }
                        } label: {
                            Label("Unseal Vault", systemImage: "lock.shield")
                        }
                        .disabled(!store.hasValidServerURL)

                        if let webUI = store.webUIURL {
                            Link(destination: webUI) {
                                Label("Open Web UI", systemImage: "safari")
                            }
                        }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                    }
                    .accessibilityLabel("Vault Options")
                }
            }
            .sheet(isPresented: $showingTokenSheet) {
                tokenSheet
            }
        }
    }

    private var signInControls: some View {
        VStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 8) {
                Text("Server")
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(.secondary)
                    .padding(.leading, 4)

                HStack(spacing: 8) {
                    TextField("https://vault.example.com", text: $store.serverURL)
                        .keyboardType(.URL)
                        .textContentType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .submitLabel(.go)
                        .focused($urlFocused)
                        .onSubmit {
                            Task { await store.startTelegramLogin() }
                        }

                    if !store.serverURL.isEmpty {
                        Button {
                            store.serverURL = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.tertiary)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 14)
                .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            }

            Button {
                urlFocused = false
                Task { await store.startTelegramLogin() }
            } label: {
                HStack(spacing: 8) {
                    if store.isWaitingForTelegram {
                        ProgressView()
                            .tint(.white)
                    } else {
                        Image(systemName: "paperplane.fill")
                    }
                    Text("Sign in with Telegram")
                        .fontWeight(.semibold)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .buttonBorderShape(.roundedRectangle(radius: 14))
            .disabled(store.isWaitingForTelegram || !store.hasValidServerURL)

            Button("Use Token Instead") {
                urlFocused = false
                manualToken = ""
                showingTokenSheet = true
            }
            .font(.subheadline)
            .foregroundStyle(.secondary)
            .padding(.top, 4)
            .disabled(!store.hasValidServerURL)
        }
    }

    private func pendingApprovalCard(_ pending: TelegramLoginStart) -> some View {
        VStack(spacing: 20) {
            VStack(spacing: 10) {
                Text("Match this code in Telegram")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                Text(pending.verifyCode)
                    .font(.system(size: 38, weight: .bold, design: .monospaced))
                    .tracking(4)
                    .padding(.horizontal, 24)
                    .padding(.vertical, 14)
                    .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16, style: .continuous))

                HStack(spacing: 8) {
                    ProgressView()
                        .controlSize(.small)
                    Text(store.telegramLoginStatusMessage ?? "Waiting for approval...")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }

            VStack(spacing: 12) {
                if let tgURL = URL(string: "tg://") {
                    Link(destination: tgURL) {
                        Label("Open Telegram", systemImage: "paperplane.fill")
                            .fontWeight(.semibold)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .buttonBorderShape(.roundedRectangle(radius: 14))
                }

                HStack(spacing: 24) {
                    Button("Check Now") {
                        store.checkTelegramApprovalNow()
                    }
                    .font(.subheadline.weight(.medium))

                    Button("Cancel", role: .cancel) {
                        store.cancelTelegramLogin()
                    }
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                }
                .padding(.top, 4)
            }
        }
    }

    private var tokenSheet: some View {
        NavigationStack {
            Form {
                Section {
                    HStack {
                        SecureField("Token or wrap token", text: $manualToken)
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
                } footer: {
                    Text("Accepts either an OpenBao token or a single-use wrap token.")
                }

                Section {
                    Button {
                        Task {
                            isSubmittingManual = true
                            await store.signInWithToken(manualToken)
                            isSubmittingManual = false
                            if store.screenState == .ready {
                                showingTokenSheet = false
                            }
                        }
                    } label: {
                        HStack {
                            Spacer()
                            if isSubmittingManual {
                                ProgressView().padding(.trailing, 6)
                            }
                            Text("Sign In").fontWeight(.semibold)
                            Spacer()
                        }
                    }
                    .disabled(isSubmittingManual || manualToken.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .navigationTitle("Sign In with Token")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { showingTokenSheet = false }
                }
            }
        }
        .presentationDetents([.medium])
    }
}
