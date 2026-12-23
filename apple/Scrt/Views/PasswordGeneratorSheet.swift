import SwiftUI

struct PasswordGeneratorSheet: View {
    let onUse: (String) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var options = PasswordGeneratorOptions()
    @State private var generated: String = PasswordGenerator.generate()

    private var entropyBits: Int {
        PasswordGenerator.estimatedEntropyBits(options: options)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(alignment: .leading, spacing: 12) {
                        Text(generated)
                            .font(.system(.title3, design: .monospaced).weight(.semibold))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(14)
                            .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                        HStack {
                            Label("~\(entropyBits) bits entropy", systemImage: "shield.lefthalf.filled")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(entropyBits >= 80 ? .green : .orange)
                            Spacer()
                            Button {
                                regenerate()
                            } label: {
                                Label("Regenerate", systemImage: "arrow.clockwise")
                                    .font(.subheadline.weight(.medium))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                    .padding(.vertical, 4)
                }

                Section("Style") {
                    Picker("Mode", selection: $options.mode) {
                        ForEach(PasswordGeneratorOptions.Mode.allCases) { mode in
                            Text(mode.rawValue).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)

                    if options.mode == .random {
                        Stepper("Length: \(options.length)", value: $options.length, in: 12...64, step: 2)
                        Toggle("Uppercase (A–Z)", isOn: $options.includeUppercase)
                        Toggle("Lowercase (a–z)", isOn: $options.includeLowercase)
                        Toggle("Digits (0–9)", isOn: $options.includeDigits)
                        Toggle("Symbols (!@#$...)", isOn: $options.includeSymbols)
                        Toggle("Avoid Ambiguous (0/O, 1/l/I)", isOn: $options.avoidAmbiguous)
                    } else {
                        Stepper("Words: \(options.wordCount)", value: $options.wordCount, in: 3...8)
                        Toggle("Include Random Number", isOn: $options.includeNumberInPassphrase)
                    }
                }
            }
            .onChange(of: options) { _, _ in
                regenerate()
            }
            .navigationTitle("Generate Password")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Use") {
                        onUse(generated)
                        dismiss()
                    }
                    .fontWeight(.semibold)
                }
            }
        }
        .presentationDetents([.medium, .large])
    }

    private func regenerate() {
        generated = PasswordGenerator.generate(options: options)
    }
}
