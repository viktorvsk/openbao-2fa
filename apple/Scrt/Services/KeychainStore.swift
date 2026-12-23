import Foundation
import LocalAuthentication
import Security

struct StoredSession: Codable, Sendable, Equatable {
    let serverURL: String
    let token: String
    let kvMount: String
    let savedAt: Date
}

enum KeychainError: LocalizedError {
    case unexpectedStatus(OSStatus)
    case encodingFailed

    var errorDescription: String? {
        switch self {
        case .unexpectedStatus(let status):
            if let message = SecCopyErrorMessageString(status, nil) as String? {
                return "Keychain error: \(message) (\(status))"
            }
            return "Keychain error (\(status))"
        case .encodingFailed:
            return "Failed to encode Keychain payload."
        }
    }
}

final class KeychainStore: Sendable {
    static let defaultService = "com.viktorvsk.scrt.vault"
    static let sessionAccount = "kv-admin-session"

    private let service: String
    private let accessGroup: String?

    init(service: String = KeychainStore.defaultService, accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    func saveSession(_ session: StoredSession) throws {
        let data: Data
        do {
            data = try JSONEncoder().encode(session)
        } catch {
            throw KeychainError.encodingFailed
        }

        // Delete existing item first so accessibility attributes update cleanly.
        try? deleteSession()

        var query = baseQuery()
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    func loadSession() throws -> StoredSession? {
        var query = baseQuery()
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = item as? Data else {
            throw KeychainError.unexpectedStatus(status)
        }
        return try JSONDecoder().decode(StoredSession.self, from: data)
    }

    func deleteSession() throws {
        let status = SecItemDelete(baseQuery() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    private func baseQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: Self.sessionAccount
        ]
        if let accessGroup, !accessGroup.isEmpty {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }
}

enum BiometricAuthOutcome: Sendable, Equatable {
    case authenticated
    case userCancelled
    case retryableFailure
}

enum BiometricAuthenticator {
    static var biometryLabel: String {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            return "Passcode"
        }
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        case .opticID: return "Optic ID"
        default: return "Passcode"
        }
    }

    static var biometrySystemImage: String {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            return "lock.fill"
        }
        switch context.biometryType {
        case .faceID: return "faceid"
        case .touchID: return "touchid"
        case .opticID: return "opticid"
        default: return "lock.fill"
        }
    }

    static func authenticate(reason: String = "Unlock scrt") async -> BiometricAuthOutcome {
        let context = LAContext()
        context.localizedFallbackTitle = "Use Passcode"
        var canEvalError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &canEvalError) else {
            // Simulator or device without passcode configured.
            return .authenticated
        }
        return await withCheckedContinuation { continuation in
            context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, error in
                if success {
                    continuation.resume(returning: .authenticated)
                    return
                }
                if let laError = error as? LAError {
                    switch laError.code {
                    case .userCancel:
                        continuation.resume(returning: .userCancelled)
                    default:
                        // e.g. .appCancel, .systemCancel, .notInteractive during foreground transition
                        continuation.resume(returning: .retryableFailure)
                    }
                } else {
                    continuation.resume(returning: .retryableFailure)
                }
            }
        }
    }
}
