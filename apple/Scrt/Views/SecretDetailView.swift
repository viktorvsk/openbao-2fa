import SwiftUI

struct SecretDetailView: View {
    @Bindable var store: VaultStore
    let path: String

    @Environment(\.dismiss) private var dismiss
    @State private var detail: SecretDetail?
    @State private var isLoading: Bool = true
    @State private var errorMessage: String?
    @State private var revealedKeys: Set<String> = []
    @State private var showingEditor: Bool = false
    @State private var confirmingDelete: Bool = false

    private var titleName: String {
        path.split(separator: "/").last.map(String.init) ?? path
    }

    var body: some View {
        Group {
            if isLoading && detail == nil {
                ProgressView("Loading secret...")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let errorMessage, detail == nil {
                ContentUnavailableView {
                    Label("Unable to Load Secret", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(errorMessage)
                } actions: {
                    Button("Retry") {
                        Task { await loadSecret() }
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else if let detail {
                List {
                    Section {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(titleName)
                                .font(.title2.bold())
                            Text(detail.path)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 4)
                    }

                    Section("Fields") {
                        ForEach(detail.fields) { field in
                            fieldRow(field)
                        }
                    }

                    Section("Metadata") {
                        LabeledContent("Path", value: detail.path)
                        LabeledContent("Version", value: "v\(detail.version)")
                        if let updated = detail.createdTime {
                            LabeledContent("Updated", value: updated.formatted(date: .abbreviated, time: .shortened))
                        }
                        LabeledContent("Fields", value: "\(detail.fields.count)")
                    }

                    Section {
                        Button {
                            let dotenv = DotEnvParser.format(detail.fields)
                            store.copySecretValue(dotenv, label: ".env snippet", sensitive: true)
                        } label: {
                            Label("Copy All as .env", systemImage: "doc.on.clipboard")
                        }

                        Button(role: .destructive) {
                            confirmingDelete = true
                        } label: {
                            Label("Delete Secret", systemImage: "trash")
                        }
                    }
                }
                .listStyle(.insetGrouped)
                .refreshable {
                    await loadSecret()
                }
            }
        }
        .navigationTitle(titleName)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                if detail != nil {
                    Button("Edit") {
                        showingEditor = true
                    }
                    .fontWeight(.semibold)
                }
            }
        }
        .task {
            await loadSecret()
        }
        .sheet(isPresented: $showingEditor) {
            if let detail {
                SecretEditorView(
                    store: store,
                    mode: .edit(detail)
                ) {
                    Task { await loadSecret() }
                }
            }
        }
        .confirmationDialog("Delete \(path)?", isPresented: $confirmingDelete, titleVisibility: .visible) {
            Button("Delete Secret", role: .destructive) {
                Task {
                    try? await store.deleteSecret(path: path)
                    dismiss()
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This removes the secret and all its versions from OpenBao.")
        }
    }

    @ViewBuilder
    private func fieldRow(_ field: SecretField) -> some View {
        let isHidden = field.isSensitive && !revealedKeys.contains(field.key)

        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center) {
                Text(field.key)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .textCase(nil)

                Spacer()

                if field.isSensitive {
                    Button {
                        withAnimation(.snappy) {
                            if revealedKeys.contains(field.key) {
                                revealedKeys.remove(field.key)
                            } else {
                                revealedKeys.insert(field.key)
                            }
                        }
                    } label: {
                        Image(systemName: isHidden ? "eye" : "eye.slash")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(isHidden ? "Reveal \(field.key)" : "Hide \(field.key)")
                }

                if field.isURL, let url = URL(string: field.value.trimmingCharacters(in: .whitespacesAndNewlines)) {
                    Link(destination: url) {
                        Image(systemName: "safari")
                            .font(.subheadline)
                    }
                    .buttonStyle(.plain)
                }

                Button {
                    store.copySecretValue(field.value, label: field.key, sensitive: field.isSensitive)
                } label: {
                    Image(systemName: "doc.on.doc")
                        .font(.subheadline)
                        .foregroundStyle(.tint)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Copy \(field.key)")
            }

            if isHidden {
                Text(String(repeating: "•", count: min(max(field.value.count, 10), 22)))
                    .font(.system(.body, design: .monospaced))
                    .foregroundStyle(.primary)
                    .onTapGesture {
                        store.copySecretValue(field.value, label: field.key, sensitive: true)
                    }
            } else if field.isMultiline {
                ScrollView(.horizontal, showsIndicators: true) {
                    Text(field.value)
                        .font(.system(.footnote, design: .monospaced))
                        .foregroundStyle(.primary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(10)
                .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            } else {
                Text(field.value.isEmpty ? "(empty)" : field.value)
                    .font(field.isSensitive ? .system(.body, design: .monospaced) : .body)
                    .foregroundStyle(field.value.isEmpty ? .tertiary : .primary)
                    .textSelection(.enabled)
            }
        }
        .padding(.vertical, 4)
    }

    private func loadSecret() async {
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }
        do {
            detail = try await store.readSecret(path: path)
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
