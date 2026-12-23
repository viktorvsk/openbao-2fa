import SwiftUI

struct VaultHomeView: View {
    @Bindable var store: VaultStore
    @State private var searchText: String = ""
    @State private var selectedFolder: String? = nil
    @State private var showingNewSecret: Bool = false
    @State private var showingSettings: Bool = false
    @State private var secretToDelete: SecretPathItem?

    private var filteredSecrets: [SecretPathItem] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return store.secretPaths.filter { item in
            if let folder = selectedFolder, item.topFolder != folder {
                return false
            }
            if query.isEmpty {
                return true
            }
            return item.path.lowercased().contains(query)
        }
    }

    private var groupedByParent: [(folder: String, items: [SecretPathItem])] {
        let dict = Dictionary(grouping: filteredSecrets) { item in
            item.parentPath.isEmpty ? "General" : item.parentPath
        }
        return dict.keys
            .sorted { $0.localizedStandardCompare($1) == .orderedAscending }
            .map { ($0, dict[$0] ?? []) }
    }

    var body: some View {
        NavigationStack {
            List {
                if let err = store.errorBanner {
                    Section {
                        Label(err, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.footnote)
                    }
                }

                if searchText.isEmpty && store.topFoldersWithCounts.count > 1 {
                    Section {
                        FolderFilterBar(
                            totalCount: store.secretPaths.count,
                            folders: store.topFoldersWithCounts,
                            selectedFolder: $selectedFolder
                        )
                        .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                        .listRowBackground(Color.clear)
                    }
                }

                if filteredSecrets.isEmpty && !store.isRefreshing {
                    ContentUnavailableView {
                        Label(
                            searchText.isEmpty ? "No Passwords" : "No Results",
                            systemImage: searchText.isEmpty ? "key.slash" : "magnifyingglass"
                        )
                    } description: {
                        Text(searchText.isEmpty
                             ? "Tap + to add your first secret."
                             : "Try a different search term.")
                    } actions: {
                        if selectedFolder != nil {
                            Button("Show All") { selectedFolder = nil }
                        } else if searchText.isEmpty {
                            Button("New Secret") { showingNewSecret = true }
                                .buttonStyle(.borderedProminent)
                        }
                    }
                    .listRowBackground(Color.clear)
                } else if !searchText.isEmpty {
                    Section {
                        ForEach(filteredSecrets) { item in
                            secretRow(item)
                        }
                    }
                } else {
                    ForEach(groupedByParent, id: \.folder) { group in
                        Section(group.folder) {
                            ForEach(group.items) { item in
                                secretRow(item)
                            }
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(selectedFolder ?? "Passwords")
            .searchable(text: $searchText, prompt: "Search")
            .refreshable {
                await store.syncVaultAndSecrets()
            }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    if store.requireBiometrics {
                        Button {
                            store.lockNow()
                        } label: {
                            Image(systemName: "lock.fill")
                        }
                        .accessibilityLabel("Lock")
                    }
                }

                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        showingSettings = true
                    } label: {
                        Image(systemName: "gearshape")
                    }
                    .accessibilityLabel("Settings")

                    Button {
                        showingNewSecret = true
                    } label: {
                        Image(systemName: "plus")
                            .fontWeight(.semibold)
                    }
                    .accessibilityLabel("New Secret")
                }
            }
            .sheet(isPresented: $showingNewSecret) {
                SecretEditorView(
                    store: store,
                    mode: .create(initialFolder: selectedFolder)
                )
            }
            .sheet(isPresented: $showingSettings) {
                SettingsView(store: store)
            }
            .confirmationDialog(
                "Delete \(secretToDelete?.displayName ?? "secret")?",
                isPresented: Binding(
                    get: { secretToDelete != nil },
                    set: { if !$0 { secretToDelete = nil } }
                ),
                titleVisibility: .visible
            ) {
                Button("Delete", role: .destructive) {
                    if let target = secretToDelete {
                        secretToDelete = nil
                        Task { try? await store.deleteSecret(path: target.path) }
                    }
                }
                Button("Cancel", role: .cancel) {
                    secretToDelete = nil
                }
            } message: {
                Text("This permanently deletes \(secretToDelete?.path ?? "") from OpenBao.")
            }
        }
    }

    private func secretRow(_ item: SecretPathItem) -> some View {
        NavigationLink {
            SecretDetailView(store: store, path: item.path)
        } label: {
            HStack(spacing: 12) {
                Image(systemName: folderSymbol(item.topFolder))
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(folderTint(item.topFolder))
                    .frame(width: 32, height: 32)
                    .background(folderTint(item.topFolder).opacity(0.14), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

                VStack(alignment: .leading, spacing: 2) {
                    Text(item.displayName)
                        .font(.body.weight(.medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if !item.parentPath.isEmpty {
                        Text(item.parentPath)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
            }
            .padding(.vertical, 2)
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            Button(role: .destructive) {
                secretToDelete = item
            } label: {
                Label("Delete", systemImage: "trash")
            }
        }
    }

    private func folderSymbol(_ folder: String) -> String {
        switch folder.lowercased() {
        case "ssh": return "terminal.fill"
        case "prod", "production": return "bolt.shield.fill"
        case "personal": return "person.fill"
        case "work": return "briefcase.fill"
        case "cloud", "aws", "gcp", "infra": return "cloud.fill"
        case "api", "apps": return "key.horizontal.fill"
        default: return "key.fill"
        }
    }

    private func folderTint(_ folder: String) -> Color {
        switch folder.lowercased() {
        case "ssh": return .purple
        case "prod", "production": return .red
        case "personal": return .green
        case "work": return .blue
        case "cloud", "aws", "gcp", "infra": return .cyan
        default:
            let palette: [Color] = [.blue, .indigo, .teal, .orange, .mint]
            let hash = folder.unicodeScalars.reduce(0) { $0 + Int($1.value) }
            return palette[hash % palette.count]
        }
    }
}

private struct FolderFilterBar: View {
    let totalCount: Int
    let folders: [(name: String, count: Int)]
    @Binding var selectedFolder: String?

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                filterPill(title: "All", count: totalCount, isSelected: selectedFolder == nil) {
                    withAnimation(.snappy) { selectedFolder = nil }
                }
                ForEach(folders, id: \.name) { folder in
                    filterPill(title: folder.name, count: folder.count, isSelected: selectedFolder == folder.name) {
                        withAnimation(.snappy) {
                            selectedFolder = (selectedFolder == folder.name) ? nil : folder.name
                        }
                    }
                }
            }
            .padding(.horizontal, 4)
        }
    }

    private func filterPill(title: String, count: Int, isSelected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Text(title)
                    .font(.subheadline.weight(.medium))
                Text("\(count)")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(isSelected ? .white.opacity(0.85) : .secondary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .foregroundStyle(isSelected ? .white : .primary)
            .background(
                Capsule()
                    .fill(isSelected ? Color.accentColor : Color(.secondarySystemGroupedBackground))
            )
        }
        .buttonStyle(.plain)
    }
}
