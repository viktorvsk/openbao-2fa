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

                if searchText.isEmpty && !store.topFoldersWithCounts.isEmpty {
                    Section {
                        FolderCategoryGrid(
                            totalCount: store.secretPaths.count,
                            folders: store.topFoldersWithCounts,
                            selectedFolder: $selectedFolder
                        )
                        .listRowInsets(EdgeInsets(top: 6, leading: 0, bottom: 6, trailing: 0))
                        .listRowBackground(Color.clear)
                    }
                }

                if filteredSecrets.isEmpty && !store.isRefreshing {
                    ContentUnavailableView {
                        Label(
                            searchText.isEmpty ? "No Secrets Yet" : "No Matching Secrets",
                            systemImage: searchText.isEmpty ? "key.slash" : "magnifyingglass"
                        )
                    } description: {
                        Text(searchText.isEmpty
                             ? "Tap + to create your first secret in OpenBao."
                             : "Try a different path or clear the folder filter.")
                    } actions: {
                        if selectedFolder != nil {
                            Button("Show All Folders") { selectedFolder = nil }
                        } else if searchText.isEmpty {
                            Button("New Secret") { showingNewSecret = true }
                                .buttonStyle(.borderedProminent)
                        }
                    }
                    .listRowBackground(Color.clear)
                } else if !searchText.isEmpty {
                    Section("Results (\(filteredSecrets.count))") {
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
            .searchable(text: $searchText, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search secrets or paths")
            .refreshable {
                await store.syncVaultAndSecrets()
            }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    if selectedFolder != nil {
                        Button {
                            withAnimation { selectedFolder = nil }
                        } label: {
                            Label("All", systemImage: "chevron.left")
                        }
                    } else if store.requireBiometrics {
                        Button {
                            store.lockNow()
                        } label: {
                            Image(systemName: "lock.fill")
                        }
                        .accessibilityLabel("Lock Vault")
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
                "Delete \(secretToDelete?.path ?? "secret")?",
                isPresented: Binding(
                    get: { secretToDelete != nil },
                    set: { if !$0 { secretToDelete = nil } }
                ),
                titleVisibility: .visible
            ) {
                Button("Delete Secret", role: .destructive) {
                    if let target = secretToDelete {
                        secretToDelete = nil
                        Task { try? await store.deleteSecret(path: target.path) }
                    }
                }
                Button("Cancel", role: .cancel) {
                    secretToDelete = nil
                }
            } message: {
                Text("This permanently removes the secret metadata and all versions from OpenBao.")
            }
        }
    }

    private func secretRow(_ item: SecretPathItem) -> some View {
        NavigationLink {
            SecretDetailView(store: store, path: item.path)
        } label: {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(folderTint(item.topFolder).opacity(0.14))
                        .frame(width: 36, height: 36)
                    Image(systemName: folderSymbol(item.topFolder))
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(folderTint(item.topFolder))
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(item.displayName)
                        .font(.body.weight(.medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(item.path)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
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
        case "fibe": return "cube.fill"
        case "vibrez": return "waveform"
        case "personal": return "person.fill"
        case "work": return "briefcase.fill"
        default: return "key.fill"
        }
    }

    private func folderTint(_ folder: String) -> Color {
        switch folder.lowercased() {
        case "ssh": return .purple
        case "prod", "production": return .red
        case "fibe": return .blue
        case "vibrez": return .teal
        case "personal": return .green
        case "other": return .orange
        default: return .indigo
        }
    }
}

private struct FolderCategoryGrid: View {
    let totalCount: Int
    let folders: [(name: String, count: Int)]
    @Binding var selectedFolder: String?

    private let columns = [
        GridItem(.flexible(), spacing: 10),
        GridItem(.flexible(), spacing: 10)
    ]

    var body: some View {
        LazyVGrid(columns: columns, spacing: 10) {
            categoryCard(title: "All", count: totalCount, symbol: "key.fill", tint: .blue, isSelected: selectedFolder == nil) {
                withAnimation(.snappy) { selectedFolder = nil }
            }

            ForEach(folders.prefix(5), id: \.name) { folder in
                categoryCard(
                    title: folder.name,
                    count: folder.count,
                    symbol: icon(for: folder.name),
                    tint: tint(for: folder.name),
                    isSelected: selectedFolder == folder.name
                ) {
                    withAnimation(.snappy) {
                        selectedFolder = (selectedFolder == folder.name) ? nil : folder.name
                    }
                }
            }
        }
    }

    private func categoryCard(title: String, count: Int, symbol: String, tint: Color, isSelected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    ZStack {
                        Circle()
                            .fill(isSelected ? .white.opacity(0.24) : tint.opacity(0.16))
                            .frame(width: 30, height: 30)
                        Image(systemName: symbol)
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(isSelected ? .white : tint)
                    }
                    Spacer()
                    Text("\(count)")
                        .font(.title3.bold())
                        .foregroundStyle(isSelected ? .white : .primary)
                }

                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(isSelected ? .white : .secondary)
                    .lineLimit(1)
            }
            .padding(12)
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(isSelected ? tint : Color(.secondarySystemGroupedBackground))
            )
        }
        .buttonStyle(.plain)
    }

    private func icon(for name: String) -> String {
        switch name.lowercased() {
        case "ssh": return "terminal.fill"
        case "prod": return "bolt.shield.fill"
        case "fibe": return "cube.fill"
        case "vibrez": return "waveform"
        case "other": return "folder.fill"
        default: return "folder.fill"
        }
    }

    private func tint(for name: String) -> Color {
        switch name.lowercased() {
        case "ssh": return .purple
        case "prod": return .red
        case "fibe": return .blue
        case "vibrez": return .teal
        case "other": return .orange
        default: return .indigo
        }
    }
}
