import SwiftUI

struct SecretEditorView: View {
    enum Mode {
        case create(initialFolder: String?)
        case edit(SecretDetail)
    }

    @Bindable var store: VaultStore
    let mode: Mode
    var onSaved: (() -> Void)? = nil

    @Environment(\.dismiss) private var dismiss
    @State private var pathText: String
    @State private var fields: [SecretField]
    @State private var selectedTemplate: SecretTemplate = .login
    @State private var isSaving: Bool = false
    @State private var errorMessage: String?
    @State private var generatorFieldID: UUID?
    @State private var showingDotEnvSheet: Bool = false
    @State private var dotEnvInput: String = ""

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
            _fields = State(initialValue: SecretTemplate.login.defaultFields())
        case .edit(let detail):
            _pathText = State(initialValue: detail.path)
            _fields = State(initialValue: detail.fields.isEmpty ? [SecretField(key: "", value: "")] : detail.fields)
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("e.g. personal/github or prod/stripe", text: $pathText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                        .disabled(isEditing)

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
                } header: {
                    Text("Secret Path")
                } footer: {
                    Text(isEditing
                         ? "Saving creates a new KV v2 version at this path."
                         : "Use slashes for folders, e.g. personal/bank or fibe/api-key.")
                }

                if !isEditing {
                    Section("Template") {
                        Picker("Template", selection: $selectedTemplate) {
                            ForEach(SecretTemplate.allCases) { tpl in
                                Label(tpl.rawValue, systemImage: tpl.systemImage).tag(tpl)
                            }
                        }
                        .pickerStyle(.segmented)
                        .onChange(of: selectedTemplate) { _, newValue in
                            fields = newValue.defaultFields()
                        }

                        Button {
                            dotEnvInput = ""
                            showingDotEnvSheet = true
                        } label: {
                            Label("Import from .env Snippet", systemImage: "doc.text.fill")
                        }
                    }
                }

                Section {
                    ForEach($fields) { $field in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                TextField("Key (e.g. password)", text: $field.key)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    .font(.system(.subheadline, design: .monospaced).weight(.semibold))

                                Button {
                                    generatorFieldID = field.id
                                } label: {
                                    Image(systemName: "wand.and.stars")
                                        .font(.subheadline)
                                        .foregroundStyle(.tint)
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel("Generate Password")

                                Button {
                                    field.isMultiline.toggle()
                                } label: {
                                    Image(systemName: field.isMultiline ? "text.alignleft" : "text.justify.left")
                                        .font(.subheadline)
                                        .foregroundStyle(field.isMultiline ? Color.accentColor : Color.secondary)
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel("Toggle Multiline")
                            }

                            if field.isMultiline {
                                TextEditor(text: $field.value)
                                    .font(.system(.footnote, design: .monospaced))
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    .frame(minHeight: 84)
                                    .padding(6)
                                    .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                            } else {
                                TextField("Value", text: $field.value)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    .font(field.isSensitive ? .system(.body, design: .monospaced) : .body)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                    .onDelete { offsets in
                        fields.remove(atOffsets: offsets)
                        if fields.isEmpty {
                            fields.append(SecretField(key: "", value: ""))
                        }
                    }

                    Button {
                        fields.append(SecretField(key: "", value: ""))
                    } label: {
                        Label("Add Field", systemImage: "plus.circle.fill")
                    }
                } header: {
                    Text("Key / Value Fields")
                }

                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.footnote)
                    }
                }
            }
            .navigationTitle(isEditing ? "Edit Secret" : "New Secret")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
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
                    VStack(alignment: .leading, spacing: 12) {
                        Text("Paste KEY=VALUE lines below. Existing blank fields will be replaced.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        TextEditor(text: $dotEnvInput)
                            .font(.system(.footnote, design: .monospaced))
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .padding(8)
                            .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    }
                    .padding()
                    .navigationTitle("Import .env")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("Cancel") { showingDotEnvSheet = false }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button("Import") {
                                let parsed = DotEnvParser.parse(dotEnvInput)
                                if !parsed.isEmpty {
                                    let nonEmpty = fields.filter { !$0.key.trimmingCharacters(in: .whitespaces).isEmpty && !$0.value.isEmpty }
                                    fields = nonEmpty + parsed
                                }
                                showingDotEnvSheet = false
                            }
                            .fontWeight(.semibold)
                        }
                    }
                }
                .presentationDetents([.medium, .large])
            }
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
