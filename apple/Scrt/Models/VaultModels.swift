import Foundation

struct SealStatus: Codable, Sendable, Equatable {
    let type: String
    let initialized: Bool
    let sealed: Bool
    let t: Int
    let n: Int
    let progress: Int
    let version: String
    let storageType: String?
    let clusterName: String?

    enum CodingKeys: String, CodingKey {
        case type, initialized, sealed, t, n, progress, version
        case storageType = "storage_type"
        case clusterName = "cluster_name"
    }
}

struct TokenInfo: Sendable, Equatable {
    let displayName: String
    let policies: [String]
    let ttlSeconds: Int
    let expireTime: Date?
    let renewable: Bool
    let entityID: String?
    let meta: [String: String]

    var remainingDescription: String {
        let seconds: Int
        if let expireTime {
            seconds = max(0, Int(expireTime.timeIntervalSinceNow))
        } else {
            seconds = max(0, ttlSeconds)
        }
        if seconds == 0 {
            return expireTime == nil && ttlSeconds == 0 ? "No expiry" : "Expired"
        }
        let days = seconds / 86_400
        let hours = (seconds % 86_400) / 3_600
        let minutes = (seconds % 3_600) / 60
        if days > 0 {
            return "\(days)d \(hours)h"
        }
        if hours > 0 {
            return "\(hours)h \(minutes)m"
        }
        return "\(max(1, minutes))m"
    }
}

struct SecretPathItem: Identifiable, Hashable, Sendable {
    var id: String { path }
    let path: String

    var topFolder: String {
        let parts = path.split(separator: "/")
        return parts.count > 1 ? String(parts[0]) : "General"
    }

    var parentPath: String {
        let parts = path.split(separator: "/")
        guard parts.count > 1 else { return "" }
        return parts.dropLast().joined(separator: "/")
    }

    var displayName: String {
        path.split(separator: "/").last.map(String.init) ?? path
    }
}

struct SecretField: Identifiable, Hashable, Sendable {
    let id: UUID
    var key: String
    var value: String
    var isMultiline: Bool

    init(id: UUID = UUID(), key: String, value: String, isMultiline: Bool? = nil) {
        self.id = id
        self.key = key
        self.value = value
        self.isMultiline = isMultiline ?? (value.contains("\n") || value.count > 80)
    }

    var isSensitive: Bool {
        Self.keyLooksSensitive(key)
    }

    var isURL: Bool {
        let lower = key.lowercased()
        if lower == "url" || lower == "website" || lower == "homepage" || lower == "endpoint" || lower.hasSuffix("_url") {
            return URL(string: value.trimmingCharacters(in: .whitespacesAndNewlines))?.scheme?.hasPrefix("http") == true
        }
        return false
    }

    static func keyLooksSensitive(_ key: String) -> Bool {
        let lower = key.lowercased()
        let publicHints = ["username", "user", "email", "login", "url", "host", "hostname", "port", "region", "endpoint", "public_key", "pub_key", "account", "env", "name", "note", "notes", "description", "comment", "domain", "issuer", "org", "team"]
        if publicHints.contains(where: { lower == $0 || lower.hasSuffix("_\($0)") }) {
            return false
        }
        let secretHints = ["pass", "pwd", "secret", "token", "key", "private", "pem", "cred", "auth", "jwt", "cookie", "pin", "cvv", "seed", "mnemonic", "recovery", "otp", "totp", "cert", "dsn", "connection_string", "webhook"]
        return secretHints.contains { lower.contains($0) }
    }
}

struct SecretDetail: Sendable, Equatable {
    let path: String
    let fields: [SecretField]
    let version: Int
    let createdTime: Date?
    let customMetadata: [String: String]
}

enum SecretTemplate: String, CaseIterable, Identifiable {
    case login = "Login"
    case apiKey = "API Key"
    case sshKey = "SSH Key"
    case custom = "Custom"

    var id: String { rawValue }

    var systemImage: String {
        switch self {
        case .login: return "person.badge.key"
        case .apiKey: return "key.horizontal"
        case .sshKey: return "terminal"
        case .custom: return "doc.plaintext"
        }
    }

    func defaultFields() -> [SecretField] {
        switch self {
        case .login:
            return [
                SecretField(key: "username", value: ""),
                SecretField(key: "password", value: ""),
                SecretField(key: "url", value: ""),
                SecretField(key: "notes", value: "", isMultiline: true)
            ]
        case .apiKey:
            return [
                SecretField(key: "api_key", value: ""),
                SecretField(key: "endpoint", value: ""),
                SecretField(key: "notes", value: "", isMultiline: true)
            ]
        case .sshKey:
            return [
                SecretField(key: "host", value: ""),
                SecretField(key: "user", value: ""),
                SecretField(key: "private_key", value: "", isMultiline: true),
                SecretField(key: "public_key", value: "", isMultiline: true)
            ]
        case .custom:
            return [
                SecretField(key: "", value: "")
            ]
        }
    }
}

struct TelegramLoginStart: Codable, Sendable {
    let challengeID: String
    let pollSecret: String
    let verifyCode: String
    let expiresIn: Int
    let tokenTTL: String?

    enum CodingKeys: String, CodingKey {
        case challengeID = "challenge_id"
        case pollSecret = "poll_secret"
        case verifyCode = "verify_code"
        case expiresIn = "expires_in"
        case tokenTTL = "token_ttl"
    }
}

struct TelegramLoginPoll: Codable, Sendable {
    let status: String
    let wrapToken: String?
    let wrapTTL: Int?
    let tokenTTL: String?
    let expiresIn: Int?

    enum CodingKeys: String, CodingKey {
        case status
        case wrapToken = "wrap_token"
        case wrapTTL = "wrap_ttl"
        case tokenTTL = "token_ttl"
        case expiresIn = "expires_in"
    }
}

enum VaultError: LocalizedError, Sendable {
    case invalidURL
    case sealed(SealStatus?)
    case unauthorized(String)
    case notFound(String)
    case rateLimited(String)
    case serverError(Int, String)
    case decodingError(String)
    case transientNetwork(String)
    case network(String)

    var errorDescription: String? {
        switch self {
        case .invalidURL:
            return "Enter a valid server URL (e.g. https://vault.example.com)."
        case .sealed:
            return "Vault is sealed. Unseal it to continue."
        case .unauthorized(let msg):
            return msg.isEmpty ? "Session expired. Please sign in again." : msg
        case .notFound(let msg):
            return msg.isEmpty ? "Secret not found." : msg
        case .rateLimited(let msg):
            return msg.isEmpty ? "Too many requests. Please wait a moment." : msg
        case .serverError(let code, let msg):
            return msg.isEmpty ? "Server returned HTTP \(code)." : msg
        case .decodingError(let msg):
            return "Unexpected server response: \(msg)"
        case .transientNetwork(let msg), .network(let msg):
            return msg
        }
    }
}

enum DotEnvParser {
    static func parse(_ raw: String) -> [SecretField] {
        var result: [SecretField] = []
        for rawLine in raw.components(separatedBy: .newlines) {
            var line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") {
                continue
            }
            if line.hasPrefix("export ") {
                line = String(line.dropFirst(7)).trimmingCharacters(in: .whitespaces)
            }
            guard let eqIdx = line.firstIndex(of: "=") else { continue }
            let key = String(line[..<eqIdx]).trimmingCharacters(in: .whitespaces)
            var value = String(line[line.index(after: eqIdx)...]).trimmingCharacters(in: .whitespaces)
            if (value.hasPrefix("\"") && value.hasSuffix("\"") && value.count >= 2) ||
               (value.hasPrefix("'") && value.hasSuffix("'") && value.count >= 2) {
                value = String(value.dropFirst().dropLast())
            }
            if !key.isEmpty {
                result.append(SecretField(key: key, value: value))
            }
        }
        return result
    }

    static func format(_ fields: [SecretField]) -> String {
        fields.map { field in
            let safeKey = field.key.trimmingCharacters(in: .whitespacesAndNewlines)
            let escaped = field.value
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
                .replacingOccurrences(of: "\n", with: "\\n")
            return "\(safeKey)=\"\(escaped)\""
        }.joined(separator: "\n")
    }
}
