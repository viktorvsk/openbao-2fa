import SwiftUI

struct SecretEditorView: View {
    enum Mode {
        case create(initialFolder: String?)
        case edit(SecretDetail)
    }

    private enum FocusField: Hashable {
        case path
        case key(UUID)
        case value(UUID)
    }

    @Bindable var store: VaultStore
    let mode: Mode
    var onSaved: (() -> Void)? = nil

    @Environment(\.dismiss) private var dismiss
    @State private var pathText: String
    @State private var fields: [SecretField]
    @State private var isSaving: Bool = false
    @State private var errorMessage: String?
    @State private var generatorFieldID: UUID?
    @State private var showingDotEnvSheet: Bool = false
    @State private var dotEnvInput: String = ""
    @FocusState private var focusedField: FocusField?

    private var isEditing: Bool {
        if case .edit = mode { return true }
        return false
    }

    init(store: VaultStore, mode: Mode, onSaved: (() -> Void)? = nil) {
        self.store = store
        self.mode = mode
        self.onSaved = onSaved

        switch mode {
        case .create(let initialFolder):
            let prefix = initialFolder.map { "\($0)/" } ?? ""
            _pathText = State(initialValue: prefix)
            _fields = State(initialValue: [SecretField(key: "", value: "")])
        case .edit(let detail):
            _pathText = State(initialValue: detail.path)
            _fields = State(initialValue: detail.fields.isEmpty ? [SecretField(key: "", value: "")] : detail.fields)
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Path") {
                    TextField("folder/name", text: $pathText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                        .submitLabel(.next)
                        .focused($focusedField, equals: .path)
                        .disabled(isEditing)
                        .onSubmit {
                            if let first = fields.first {
                                focusedField = .key(first.id)
                            }
                        }

                    if !isEditing && !store.existingFolders.isEmpty {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 8) {
                                ForEach(store.existingFolders.prefix(10), id: \.self) { folder in
                                    Button("\(folder)/") {
                                        let tail = pathText.split(separator: "/").last.map(String.init) ?? ""
                                        if pathText.hasSuffix("/") || pathText.isEmpty {
                                            pathText = "\(folder)/"
                                        } else {
                                            pathText = "\(folder)/\(tail)"
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }

                ForEach(Array($fields.enumerated()), id: \.element.id) { index, $field in
                    Section {
                        LabeledContent("Key") {
                            TextField("e.g. API_KEY", text: $field.key)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .multilineTextAlignment(.trailing)
                                .font(.system(.body, design: .monospaced))
                                .submitLabel(.next)
                                .focused($focusedField, equals: .key(field.id))
                                .onSubmit {
                                    focusedField = .value(field.id)
                                }
                        }

                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text("Value")
                                    .foregroundStyle(.secondary)
                                Spacer()
                                if field.value.isEmpty {
                                    Button {
                                        if let pasted = ClipboardManager.pasteString() {
                                            field.value = pasted
                                        }
                                    } label: {
                                        Label("Paste", systemImage: "doc.on.clipboard")
                                            .font(.caption.weight(.medium))
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                }
                                Button {
                                    generatorFieldID = field.id
                                } label: {
                                    Label("Generate", systemImage: "wand.and.stars")
                                        .font(.caption.weight(.medium))
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.mini)
                            }

                            TextField("Enter secret value", text: $field.value, axis: .vertical)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .font(.system(.body, design: .monospaced))
                                .lineLimit(1...8)
                                .focused($focusedField, equals: .value(field.id))
                        }
                        .padding(.vertical, 2)
                    } header: {
                        HStack {
                            Text(fields.count > 1 ? "Field \(index + 1)" : "Field")
                            Spacer()
                            if fields.count > 1 {
                                Button("Remove", role: .destructive) {
                                    withAnimation(.snappy) {
                                        fields.removeAll { $0.id == field.id }
                                    }
                                }
                                .font(.caption)
                                .textCase(nil)
                            }
                        }
                    }
                }

                Section {
                    Button {
                        let newField = SecretField(key: "", value: "")
                        withAnimation(.snappy) {
                            fields.append(newField)
                        }
                        focusedField = .key(newField.id)
                    } label: {
                        Label("Add Field", systemImage: "plus.circle.fill")
                    }
                }

                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.footnote)
                    }
                }
            }
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle(isEditing ? "Edit" : "New Secret")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }

                // Always keep Save on the left and bare ellipsis on the very right for HIG consistency.
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        Task { await save() }
                    } label: {
                        if isSaving {
                            ProgressView()
                        } else {
                            Text("Save").fontWeight(.semibold)
                        }
                    }
                    .disabled(isSaving || !canSave)

                    Menu {
                        Button {
                            dotEnvInput = ""
                            showingDotEnvSheet = true
                        } label: {
                            Label("Paste .env", systemImage: "doc.on.clipboard")
                        }

                        Button {
                            appendLoginFields()
                        } label: {
                            Label("Add Login Fields", systemImage: "person.badge.key")
                        }
                    } label: {
                        Image(systemName: "ellipsis")
                    }
                    .accessibilityLabel("More Options")
                }
            }
            .onAppear {
                if !isEditing && pathText.trimmingCharacters(in: CharacterSet(charactersIn: "/")).isEmpty {
                    focusedField = .path
                }
            }
            .sheet(isPresented: Binding(
                get: { generatorFieldID != nil },
                set: { if !$0 { generatorFieldID = nil } }
            )) {
                PasswordGeneratorSheet { generated in
                    if let targetID = generatorFieldID,
                       let idx = fields.firstIndex(where: { $0.id == targetID }) {
                        fields[idx].value = generated
                    }
                    generatorFieldID = nil
                }
            }
            .sheet(isPresented: $showingDotEnvSheet) {
                NavigationStack {
                    TextEditor(text: $dotEnvInput)
                        .font(.system(.footnote, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .padding()
                        .navigationTitle("Paste .env")
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar {
                            ToolbarItem(placement: .cancellationAction) {
                                Button("Cancel") { showingDotEnvSheet = false }
                            }
                            ToolbarItem(placement: .confirmationAction) {
                                Button("Import") {
                                    let parsed = DotEnvParser.parse(dotEnvInput)
                                    if !parsed.isEmpty {
                                        let nonEmpty = fields.filter { !$0.key.trimmingCharacters(in: .whitespaces).isEmpty || !$0.value.isEmpty }
                                        fields = nonEmpty + parsed
                                    }
                                    showingDotEnvSheet = false
                                }
                                .fontWeight(.semibold)
                            }
                        }
                }
                .presentationDetents([.medium])
            }
        }
    }

    private func appendLoginFields() {
        let nonEmpty = fields.filter { !$0.key.trimmingCharacters(in: .whitespaces).isEmpty || !$0.value.isEmpty }
        let existingKeys = Set(nonEmpty.map { $0.key.lowercased() })
        var additions: [SecretField] = []
        for key in ["username", "password", "url"] where !existingKeys.contains(key) {
            additions.append(SecretField(key: key, value: ""))
        }
        fields = nonEmpty + additions
        if fields.isEmpty {
            fields = [SecretField(key: "", value: "")]
        }
    }

    private var canSave: Bool {
        let cleanPath = pathText.trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
        let hasValidField = fields.contains { !$0.key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
        return !cleanPath.isEmpty && hasValidField
    }

    private func save() async {
        let cleanPath = pathText.trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
        isSaving = true
        errorMessage = nil
        defer { isSaving = false }

        do {
            try await store.saveSecret(path: cleanPath, fields: fields)
            onSaved?()
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
