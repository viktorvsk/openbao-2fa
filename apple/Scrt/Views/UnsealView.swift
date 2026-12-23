import SwiftUI

struct UnsealView: View {
    @Bindable var store: VaultStore
    @State private var status: SealStatus
    @State private var keyShare: String = ""
    @State private var showKeyText: Bool = false
    @State private var isSubmitting: Bool = false
    @State private var localError: String?

    init(store: VaultStore, initialStatus: SealStatus) {
        self.store = store
        _status = State(initialValue: initialStatus)
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 28) {
                    Spacer(minLength: 24)

                    VStack(spacing: 12) {
                        Image(systemName: status.sealed ? "lock.shield.fill" : "lock.open.fill")
                            .font(.system(size: 54, weight: .semibold))
                            .foregroundStyle(status.sealed ? .orange : .green)
                            .symbolRenderingMode(.hierarchical)

                        Text(status.initialized ? "Vault is Sealed" : "Vault Not Initialized")
                            .font(.title2.bold())

                        if status.initialized && status.t > 0 {
                            VStack(spacing: 8) {
                                HStack(spacing: 10) {
                                    ForEach(0..<status.t, id: \.self) { idx in
                                        Circle()
                                            .fill(idx < status.progress ? Color.green : Color.secondary.opacity(0.25))
                                            .frame(width: 12, height: 12)
                                    }
                                }
                                Text("\(status.progress) of \(status.t) unseal keys entered")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }

                    if status.initialized {
                        VStack(spacing: 14) {
                            HStack(spacing: 10) {
                                Group {
                                    if showKeyText {
                                        TextField("Unseal key \(status.progress + 1)", text: $keyShare)
                                            .textInputAutocapitalization(.never)
                                            .autocorrectionDisabled()
                                            .font(.system(.body, design: .monospaced))
                                    } else {
                                        SecureField("Unseal key \(status.progress + 1)", text: $keyShare)
                                            .textInputAutocapitalization(.never)
                                            .autocorrectionDisabled()
                                            .font(.system(.body, design: .monospaced))
                                    }
                                }

                                Button {
                                    showKeyText.toggle()
                                } label: {
                                    Image(systemName: showKeyText ? "eye.slash" : "eye")
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)

                                Button("Paste") {
                                    if let pasted = ClipboardManager.pasteString() {
                                        keyShare = pasted.trimmingCharacters(in: .whitespacesAndNewlines)
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 14)
                            .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

                            Button {
                                Task { await submitShare() }
                            } label: {
                                HStack(spacing: 8) {
                                    if isSubmitting { ProgressView().tint(.white) }
                                    Text("Unseal")
                                        .fontWeight(.semibold)
                                }
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 10)
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.large)
                            .buttonBorderShape(.roundedRectangle(radius: 14))
                            .disabled(isSubmitting || keyShare.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                            if status.progress > 0 {
                                Button("Reset Progress", role: .destructive) {
                                    Task { await resetProgress() }
                                }
                                .font(.subheadline)
                                .disabled(isSubmitting)
                            }
                        }
                    } else {
                        Text("Initialize OpenBao from CLI first, then tap Refresh.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }

                    if let err = localError ?? store.errorBanner {
                        Label(err, systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote)
                            .foregroundStyle(.red)
                            .multilineTextAlignment(.center)
                    }

                    Spacer()
                }
                .padding(.horizontal, 24)
            }
            .scrollDismissesKeyboard(.interactively)
            .background(Color(.systemGroupedBackground))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(status.sealed ? "Close" : "Done") {
                        if status.sealed {
                            store.dismissUnsealScreen()
                        } else {
                            Task { await store.bootstrap() }
                        }
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button {
                            Task { await refreshStatus() }
                        } label: {
                            Label("Refresh Status", systemImage: "arrow.clockwise")
                        }
                        if let webUI = store.webUIURL {
                            Link(destination: webUI) {
                                Label("Open Web UI", systemImage: "safari")
                            }
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                    }
                    .accessibilityLabel("Vault Options")
                }
            }
        }
    }

    private func submitShare() async {
        let share = keyShare.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !share.isEmpty else { return }
        isSubmitting = true
        localError = nil
        defer { isSubmitting = false }

        do {
            let updated = try await store.submitUnsealShare(share)
            status = updated
            keyShare = ""
        } catch {
            localError = error.localizedDescription
        }
    }

    private func resetProgress() async {
        isSubmitting = true
        localError = nil
        defer { isSubmitting = false }
        do {
            status = try await store.resetUnseal()
            keyShare = ""
        } catch {
            localError = error.localizedDescription
        }
    }

    private func refreshStatus() async {
        localError = nil
        do {
            let client = try OpenBaoClient(baseURLString: store.normalizedServerURL)
            let updated = try await client.sealStatus()
            status = updated
            store.sealStatus = updated
            if !updated.sealed {
                await store.bootstrap()
            }
        } catch {
            localError = error.localizedDescription
        }
    }
}
