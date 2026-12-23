import SwiftUI

struct SecretDetailView: View {
    @Bindable var store: VaultStore
    let path: String
    var highlightQuery: String = ""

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

    private var parentPath: String {
        let parts = path.split(separator: "/")
        guard parts.count > 1 else { return "" }
        return parts.dropLast().joined(separator: "/")
    }

    private var normalizedHighlight: String {
        highlightQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    private func orderedFields(_ fields: [SecretField]) -> [SecretField] {
        guard !normalizedHighlight.isEmpty else { return fields }
        let matched = fields.filter { $0.key.lowercased().contains(normalizedHighlight) }
        let rest = fields.filter { !$0.key.lowercased().contains(normalizedHighlight) }
        return matched + rest
    }

    var body: some View {
        Group {
            if isLoading && detail == nil {
                ProgressView()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let errorMessage, detail == nil {
                ContentUnavailableView {
                    Label("Couldn't Load Secret", systemImage: "exclamationmark.triangle")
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
                        ForEach(orderedFields(detail.fields)) { field in
                            fieldRow(field)
                        }
                    } header: {
                        if !parentPath.isEmpty {
                            Text(parentPath)
                                .textCase(nil)
                                .font(.caption)
                        }
                    } footer: {
                        if let updated = detail.createdTime {
                            Text("Version \(detail.version) · Updated \(updated.formatted(date: .abbreviated, time: .shortened))")
                        } else {
                            Text("Version \(detail.version)")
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
        .navigationBarTitleDisplayMode(.large)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                if let detail {
                    Button("Edit") {
                        showingEditor = true
                    }

                    Menu {
                        Button {
                            let dotenv = DotEnvParser.format(detail.fields)
                            store.copySecretValue(dotenv, label: ".env", sensitive: true)
                        } label: {
                            Label("Copy as .env", systemImage: "doc.on.clipboard")
                        }

                        Button(role: .destructive) {
                            confirmingDelete = true
                        } label: {
                            Label("Delete", systemImage: "trash")
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                    }
                    .accessibilityLabel("More Options")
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
        .confirmationDialog("Delete \(titleName)?", isPresented: $confirmingDelete, titleVisibility: .visible) {
            Button("Delete", role: .destructive) {
                Task {
                    try? await store.deleteSecret(path: path)
                    dismiss()
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This permanently deletes \(path) from OpenBao.")
        }
    }

    @ViewBuilder
    private func fieldRow(_ field: SecretField) -> some View {
        let isHidden = field.isSensitive && !revealedKeys.contains(field.key)
        let isHighlighted = !normalizedHighlight.isEmpty && field.key.lowercased().contains(normalizedHighlight)

        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .center, spacing: 14) {
                Text(field.key)
                    .font(.caption.weight(isHighlighted ? .semibold : .medium))
                    .foregroundStyle(isHighlighted ? Color.accentColor : Color.secondary)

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
                Text(String(repeating: "•", count: min(max(field.value.count, 10), 20)))
                    .font(.system(.body, design: .monospaced))
                    .foregroundStyle(.primary)
            } else if field.isMultiline {
                ScrollView(.horizontal, showsIndicators: false) {
                    Text(field.value)
                        .font(.system(.footnote, design: .monospaced))
                        .foregroundStyle(.primary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(10)
                .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            } else {
                Text(field.value.isEmpty ? "Empty" : field.value)
                    .font(field.isSensitive ? .system(.body, design: .monospaced) : .body)
                    .foregroundStyle(field.value.isEmpty ? .tertiary : .primary)
                    .textSelection(.enabled)
            }
        }
        .contentShape(Rectangle())
        .onTapGesture {
            if !field.value.isEmpty {
                store.copySecretValue(field.value, label: field.key, sensitive: field.isSensitive)
            }
        }
        .padding(.vertical, 3)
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
