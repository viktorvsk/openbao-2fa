import Foundation
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

@Observable
@MainActor
final class VaultStore {
    static let defaultServerURL = "https://openbao-2fa.fibe.live"

    enum ScreenState: Equatable {
        case loading
        case biometricLock
        case sealed(SealStatus)
        case signedOut
        case ready
    }

    struct ToastMessage: Equatable, Identifiable {
        let id = UUID()
        let text: String
        let systemImage: String
    }

    var screenState: ScreenState = .loading
    var serverURL: String {
        didSet {
            UserDefaults.standard.set(serverURL, forKey: "scrt.serverURL")
        }
    }
    var kvMount: String = "secret"

    var requireBiometrics: Bool {
        didSet {
            UserDefaults.standard.set(requireBiometrics, forKey: "scrt.requireBiometrics")
        }
    }
    var lockOnBackground: Bool {
        didSet {
            UserDefaults.standard.set(lockOnBackground, forKey: "scrt.lockOnBackground")
        }
    }
    var clipboardClearSeconds: Int {
        didSet {
            UserDefaults.standard.set(clipboardClearSeconds, forKey: "scrt.clipboardClearSeconds")
        }
    }

    var sealStatus: SealStatus?
    var tokenInfo: TokenInfo?
    var secretPaths: [SecretPathItem] = []
    var isRefreshing: Bool = false
    var errorBanner: String?
    var toast: ToastMessage?

    // Pending Telegram login state
    var pendingTelegramLogin: TelegramLoginStart?
    var isWaitingForTelegram: Bool = false
    var telegramLoginStatusMessage: String?

    private let keychain: KeychainStore
    private var activeToken: String?
    private var telegramPollTask: Task<Void, Never>?
    private var toastTask: Task<Void, Never>?
    private var pendingDeepLinkWrap: (server: String?, wrapToken: String)?

    init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
        self.serverURL = UserDefaults.standard.string(forKey: "scrt.serverURL") ?? Self.defaultServerURL
        if UserDefaults.standard.object(forKey: "scrt.requireBiometrics") == nil {
            self.requireBiometrics = true
        } else {
            self.requireBiometrics = UserDefaults.standard.bool(forKey: "scrt.requireBiometrics")
        }
        if UserDefaults.standard.object(forKey: "scrt.lockOnBackground") == nil {
            self.lockOnBackground = true
        } else {
            self.lockOnBackground = UserDefaults.standard.bool(forKey: "scrt.lockOnBackground")
        }
        let savedClear = UserDefaults.standard.integer(forKey: "scrt.clipboardClearSeconds")
        self.clipboardClearSeconds = savedClear > 0 ? savedClear : 60
    }

    // MARK: - Startup & Lifecycle

    func bootstrap() async {
        errorBanner = nil

        if let saved = try? keychain.loadSession() {
            serverURL = saved.serverURL
            kvMount = saved.kvMount
            if requireBiometrics {
                screenState = .biometricLock
                await unlockWithBiometrics()
                return
            }
            activeToken = saved.token
            await syncVaultAndSecrets()
            return
        }

        // No stored session: check if server is sealed first, or process pending deep link.
        if let pending = pendingDeepLinkWrap {
            pendingDeepLinkWrap = nil
            await completeDeepLinkPairing(server: pending.server, wrapToken: pending.wrapToken)
            return
        }

        await checkSealStatusForSignedOut()
    }

    func unlockWithBiometrics() async {
        let ok = await BiometricAuthenticator.authenticate(reason: "Unlock scrt secrets vault")
        guard ok else {
            screenState = .biometricLock
            return
        }

        if let pending = pendingDeepLinkWrap {
            pendingDeepLinkWrap = nil
            await completeDeepLinkPairing(server: pending.server, wrapToken: pending.wrapToken)
            return
        }

        if let saved = try? keychain.loadSession() {
            serverURL = saved.serverURL
            kvMount = saved.kvMount
            activeToken = saved.token
            await syncVaultAndSecrets()
        } else {
            await checkSealStatusForSignedOut()
        }
    }

    func handleScenePhaseChange(_ phase: ScenePhase) {
        if phase == .background && lockOnBackground && requireBiometrics && screenState == .ready {
            activeToken = nil
            screenState = .biometricLock
        }
    }

    func lockNow() {
        guard requireBiometrics else { return }
        activeToken = nil
        screenState = .biometricLock
    }

    // MARK: - Deep Link (`gg.fibe.scrt://pair?server=...&wrap=...`)

    func handleIncomingURL(_ url: URL) {
        guard url.scheme?.lowercased() == "gg.fibe.scrt" else { return }
        let components = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let items = components?.queryItems ?? []
        let wrap = items.first(where: { $0.name == "wrap" })?.value?.trimmingCharacters(in: .whitespacesAndNewlines)
        let server = items.first(where: { $0.name == "server" })?.value?.trimmingCharacters(in: .whitespacesAndNewlines)

        guard let wrap, !wrap.isEmpty else { return }

        if screenState == .loading {
            pendingDeepLinkWrap = (server, wrap)
            return
        }
        Task {
            await completeDeepLinkPairing(server: server, wrapToken: wrap)
        }
    }

    func completeDeepLinkPairing(server: String?, wrapToken: String) async {
        cancelTelegramLogin()
        if let server, !server.isEmpty {
            serverURL = server
        }
        errorBanner = nil
        do {
            let client = try OpenBaoClient(baseURLString: serverURL)
            let status = try await client.sealStatus()
            sealStatus = status
            if status.sealed {
                screenState = .sealed(status)
                errorBanner = "Unseal OpenBao first, then send /login again."
                return
            }
            let realToken = try await client.unwrapClientToken(wrapToken: wrapToken)
            try await finishSignIn(token: realToken, client: client)
            showToast("Signed in via Telegram", systemImage: "checkmark.shield.fill")
        } catch {
            errorBanner = error.localizedDescription
            if activeToken == nil {
                screenState = .signedOut
            }
        }
    }

    // MARK: - Seal / Unseal

    func checkSealStatusForSignedOut() async {
        do {
            let client = try OpenBaoClient(baseURLString: serverURL)
            let status = try await client.sealStatus()
            sealStatus = status
            if status.sealed {
                screenState = .sealed(status)
            } else {
                screenState = .signedOut
            }
        } catch {
            // Keep sign-in screen accessible so user can inspect or adjust Server URL.
            screenState = .signedOut
            errorBanner = error.localizedDescription
        }
    }

    func openUnsealScreen() async {
        do {
            let client = try OpenBaoClient(baseURLString: serverURL)
            let status = try await client.sealStatus()
            sealStatus = status
            screenState = .sealed(status)
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func submitUnsealShare(_ share: String) async throws -> SealStatus {
        errorBanner = nil
        let client = try OpenBaoClient(baseURLString: serverURL)
        let updated = try await client.submitUnsealKey(share)
        sealStatus = updated
        if updated.sealed {
            screenState = .sealed(updated)
        } else {
            showToast("OpenBao unsealed", systemImage: "lock.open.fill")
            if let saved = try? keychain.loadSession() {
                activeToken = saved.token
                await syncVaultAndSecrets()
            } else {
                screenState = .signedOut
            }
        }
        return updated
    }

    func resetUnseal() async throws -> SealStatus {
        let client = try OpenBaoClient(baseURLString: serverURL)
        let updated = try await client.resetUnsealProgress()
        sealStatus = updated
        screenState = .sealed(updated)
        return updated
    }

    // MARK: - Telegram Login Flow

    func startTelegramLogin() async {
        cancelTelegramLogin()
        errorBanner = nil
        telegramLoginStatusMessage = "Sending approval prompt to your Telegram..."
        isWaitingForTelegram = true

        do {
            let client = try OpenBaoClient(baseURLString: serverURL)
            let status = try await client.sealStatus()
            sealStatus = status
            if status.sealed {
                isWaitingForTelegram = false
                telegramLoginStatusMessage = nil
                screenState = .sealed(status)
                return
            }

            let deviceName = currentDeviceName()
            let start = try await client.startTelegramLogin(deviceName: deviceName)
            pendingTelegramLogin = start
            telegramLoginStatusMessage = "Open Telegram and tap Approve if the code matches."

            telegramPollTask = Task { [weak self] in
                await self?.pollTelegramLoop(client: client, start: start)
            }
        } catch {
            isWaitingForTelegram = false
            telegramLoginStatusMessage = nil
            errorBanner = error.localizedDescription
        }
    }

    func cancelTelegramLogin() {
        telegramPollTask?.cancel()
        telegramPollTask = nil
        pendingTelegramLogin = nil
        isWaitingForTelegram = false
        telegramLoginStatusMessage = nil
    }

    private func pollTelegramLoop(client: OpenBaoClient, start: TelegramLoginStart) async {
        while !Task.isCancelled {
            do {
                let poll = try await client.pollTelegramLogin(
                    challengeID: start.challengeID,
                    pollSecret: start.pollSecret
                )
                if Task.isCancelled { return }

                switch poll.status {
                case "approved":
                    guard let wrapToken = poll.wrapToken, !wrapToken.isEmpty else {
                        errorBanner = "Approval succeeded without a wrap token."
                        cancelTelegramLogin()
                        return
                    }
                    telegramLoginStatusMessage = "Unwrapping 30-day KV-admin token..."
                    let clientToken = try await client.unwrapClientToken(wrapToken: wrapToken)
                    cancelTelegramLogin()
                    try await finishSignIn(token: clientToken, client: client)
                    showToast("Signed in via Telegram", systemImage: "checkmark.shield.fill")
                    return

                case "denied":
                    cancelTelegramLogin()
                    errorBanner = "Login request was denied in Telegram."
                    return

                case "expired":
                    cancelTelegramLogin()
                    errorBanner = "Login request expired. Tap Sign in with Telegram to try again."
                    return

                default:
                    continue
                }
            } catch {
                if Task.isCancelled { return }
                cancelTelegramLogin()
                errorBanner = error.localizedDescription
                return
            }
        }
    }

    // MARK: - Manual / Wrap Token Sign-In

    func signInWithToken(_ rawToken: String, unwrapFirst: Bool) async {
        let trimmed = rawToken.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            errorBanner = "Paste a wrap token or OpenBao token."
            return
        }
        cancelTelegramLogin()
        errorBanner = nil

        do {
            let client = try OpenBaoClient(baseURLString: serverURL)
            let status = try await client.sealStatus()
            sealStatus = status
            if status.sealed {
                screenState = .sealed(status)
                return
            }

            let resolvedToken: String
            if unwrapFirst {
                resolvedToken = try await client.unwrapClientToken(wrapToken: trimmed)
            } else {
                // Auto-fallback: if direct lookup fails with 403, try unwrapping in case user pasted a wrap token.
                do {
                    _ = try await client.lookupSelf(token: trimmed)
                    resolvedToken = trimmed
                } catch VaultError.unauthorized {
                    resolvedToken = try await client.unwrapClientToken(wrapToken: trimmed)
                }
            }
            try await finishSignIn(token: resolvedToken, client: client)
            showToast("Signed in", systemImage: "checkmark.shield.fill")
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    private func finishSignIn(token: String, client: OpenBaoClient) async throws {
        let info = try await client.lookupSelf(token: token)
        try keychain.saveSession(StoredSession(
            serverURL: serverURL,
            token: token,
            kvMount: kvMount,
            savedAt: Date()
        ))
        activeToken = token
        tokenInfo = info
        await syncVaultAndSecrets()
    }

    func signOut(revokeRemote: Bool = true) async {
        cancelTelegramLogin()
        if revokeRemote, let token = activeToken, let client = try? OpenBaoClient(baseURLString: serverURL) {
            await client.revokeSelf(token: token)
        }
        try? keychain.deleteSession()
        activeToken = nil
        tokenInfo = nil
        secretPaths = []
        errorBanner = nil
        screenState = .signedOut
        showToast("Signed out", systemImage: "rectangle.portrait.and.arrow.right")
    }

    // MARK: - Vault Sync & Secret Operations

    func syncVaultAndSecrets() async {
        guard let token = activeToken else {
            screenState = .signedOut
            return
        }
        isRefreshing = true
        errorBanner = nil
        defer { isRefreshing = false }

        do {
            let client = try OpenBaoClient(baseURLString: serverURL)
            let status = try await client.sealStatus()
            sealStatus = status
            if status.sealed {
                screenState = .sealed(status)
                return
            }

            async let infoTask = client.lookupSelf(token: token)
            async let pathsTask = client.listAllSecretPaths(token: token, kvMount: kvMount)
            let (info, paths) = try await (infoTask, pathsTask)
            tokenInfo = info
            secretPaths = paths
            screenState = .ready
        } catch VaultError.sealed {
            if let client = try? OpenBaoClient(baseURLString: serverURL),
               let status = try? await client.sealStatus() {
                sealStatus = status
                screenState = .sealed(status)
            } else {
                screenState = .sealed(SealStatus(type: "shamir", initialized: true, sealed: true, t: 2, n: 3, progress: 0, version: "", storageType: "raft", clusterName: nil))
            }
        } catch VaultError.unauthorized(let msg) {
            try? keychain.deleteSession()
            activeToken = nil
            tokenInfo = nil
            secretPaths = []
            screenState = .signedOut
            errorBanner = msg.isEmpty ? "Your 30-day KV-admin token expired. Sign in again via Telegram." : msg
        } catch {
            errorBanner = error.localizedDescription
            if screenState == .loading {
                screenState = .ready
            }
        }
    }

    func readSecret(path: String) async throws -> SecretDetail {
        guard let token = activeToken else {
            throw VaultError.unauthorized("Not signed in.")
        }
        do {
            let client = try OpenBaoClient(baseURLString: serverURL)
            return try await client.readSecret(token: token, path: path, kvMount: kvMount)
        } catch VaultError.sealed {
            await openUnsealScreen()
            throw VaultError.sealed(sealStatus)
        } catch VaultError.unauthorized(let msg) {
            await signOut(revokeRemote: false)
            errorBanner = msg.isEmpty ? "Session expired. Sign in again via Telegram." : msg
            throw VaultError.unauthorized(msg)
        }
    }

    func saveSecret(path: String, fields: [SecretField]) async throws {
        guard let token = activeToken else {
            throw VaultError.unauthorized("Not signed in.")
        }
        do {
            let client = try OpenBaoClient(baseURLString: serverURL)
            try await client.writeSecret(token: token, path: path, fields: fields, kvMount: kvMount)
            await syncVaultAndSecrets()
            showToast("Saved \(path)", systemImage: "checkmark.circle.fill")
        } catch VaultError.sealed {
            await openUnsealScreen()
            throw VaultError.sealed(sealStatus)
        }
    }

    func deleteSecret(path: String) async throws {
        guard let token = activeToken else {
            throw VaultError.unauthorized("Not signed in.")
        }
        do {
            let client = try OpenBaoClient(baseURLString: serverURL)
            try await client.deleteSecret(token: token, path: path, kvMount: kvMount)
            secretPaths.removeAll { $0.path == path }
            showToast("Deleted \(path)", systemImage: "trash")
        } catch VaultError.sealed {
            await openUnsealScreen()
            throw VaultError.sealed(sealStatus)
        }
    }

    // MARK: - Helpers

    var existingFolders: [String] {
        var set = Set<String>()
        for item in secretPaths {
            if !item.parentPath.isEmpty {
                set.insert(item.parentPath)
            }
            if item.topFolder != "General" {
                set.insert(item.topFolder)
            }
        }
        return set.sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }

    var topFoldersWithCounts: [(name: String, count: Int)] {
        var counts: [String: Int] = [:]
        for item in secretPaths {
            counts[item.topFolder, default: 0] += 1
        }
        return counts.map { ($0.key, $0.value) }
            .sorted { lhs, rhs in
                if lhs.count != rhs.count { return lhs.count > rhs.count }
                return lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
            }
    }

    var webUIURL: URL? {
        let clean = serverURL.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return URL(string: clean + "/ui/")
    }

    func copySecretValue(_ value: String, label: String, sensitive: Bool) {
        if sensitive {
            ClipboardManager.copySensitive(value, clearAfterSeconds: TimeInterval(clipboardClearSeconds))
            showToast("Copied \(label) · clears in \(clipboardClearSeconds)s", systemImage: "doc.on.doc.fill")
        } else {
            ClipboardManager.copyPlain(value)
            showToast("Copied \(label)", systemImage: "doc.on.doc")
        }
    }

    func showToast(_ text: String, systemImage: String) {
        toastTask?.cancel()
        withAnimation(.snappy) {
            toast = ToastMessage(text: text, systemImage: systemImage)
        }
        toastTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(2.4))
            guard !Task.isCancelled else { return }
            withAnimation(.easeOut) {
                self?.toast = nil
            }
        }
    }

    private func currentDeviceName() -> String {
        #if canImport(UIKit)
        return UIDevice.current.name
        #else
        return Host.current().localizedName ?? "Mac"
        #endif
    }
}
