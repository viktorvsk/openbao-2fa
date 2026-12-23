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
            Form {
                Section {
                    VStack(spacing: 16) {
                        ZStack {
                            Circle()
                                .fill(status.sealed ? Color.orange.opacity(0.15) : Color.green.opacity(0.15))
                                .frame(width: 76, height: 76)
                            Image(systemName: status.sealed ? "lock.shield.fill" : "lock.open.fill")
                                .font(.system(size: 34))
                                .foregroundStyle(status.sealed ? .orange : .green)
                        }

                        VStack(spacing: 4) {
                            Text(status.initialized ? "OpenBao is Sealed" : "OpenBao Not Initialized")
                                .font(.title3.bold())
                            Text(store.serverURL)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        if status.initialized && status.t > 0 {
                            VStack(spacing: 8) {
                                HStack(spacing: 10) {
                                    ForEach(0..<status.t, id: \.self) { idx in
                                        Circle()
                                            .fill(idx < status.progress ? Color.green : Color.secondary.opacity(0.25))
                                            .frame(width: 14, height: 14)
                                            .overlay {
                                                if idx < status.progress {
                                                    Image(systemName: "checkmark")
                                                        .font(.system(size: 8, weight: .bold))
                                                        .foregroundStyle(.white)
                                                }
                                            }
                                    }
                                }
                                Text("\(status.progress) of \(status.t) unseal shares entered (\(status.n) total)")
                                    .font(.footnote.weight(.medium))
                                    .foregroundStyle(.secondary)
                            }
                        }

                        HStack(spacing: 12) {
                            if let storage = status.storageType, !storage.isEmpty {
                                Label(storage.uppercased(), systemImage: "externaldrive.fill")
                            }
                            if !status.version.isEmpty {
                                Label("v\(status.version)", systemImage: "server.rack")
                            }
                        }
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }

                if status.initialized {
                    Section {
                        HStack(spacing: 10) {
                            Group {
                                if showKeyText {
                                    TextField("Paste unseal key share \(status.progress + 1)", text: $keyShare)
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                        .font(.system(.body, design: .monospaced))
                                } else {
                                    SecureField("Paste unseal key share \(status.progress + 1)", text: $keyShare)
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

                        Button {
                            Task { await submitShare() }
                        } label: {
                            HStack {
                                Spacer()
                                if isSubmitting {
                                    ProgressView()
                                        .padding(.trailing, 6)
                                }
                                Text("Submit Unseal Share")
                                    .fontWeight(.semibold)
                                Spacer()
                            }
                        }
                        .disabled(isSubmitting || keyShare.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                        if status.progress > 0 {
                            Button("Reset Unseal Progress", role: .destructive) {
                                Task { await resetProgress() }
                            }
                            .disabled(isSubmitting)
                        }
                    } header: {
                        Text("Unseal Key Share")
                    } footer: {
                        Text("Unseal keys are sent directly over HTTPS to /v1/sys/unseal and are never saved on this device.")
                    }
                } else {
                    Section {
                        Text("Initialize this OpenBao cluster from CLI first (`POST /v1/sys/init`), save your Shamir shares safely, then tap Refresh.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }

                if let err = localError ?? store.errorBanner {
                    Section {
                        Label(err, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.footnote)
                    }
                }

                Section("Server") {
                    TextField("Server URL", text: $store.serverURL)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button("Refresh Seal Status") {
                        Task { await refreshStatus() }
                    }
                    if let webUI = store.webUIURL {
                        Link(destination: webUI) {
                            Label("Open OpenBao Web UI", systemImage: "safari")
                        }
                    }
                }
            }
            .navigationTitle("Unseal Vault")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if !status.sealed {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Continue") {
                            Task { await store.bootstrap() }
                        }
                    }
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
            let client = try OpenBaoClient(baseURLString: store.serverURL)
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
