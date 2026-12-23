import Foundation
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

@Observable
@MainActor
final class VaultStore {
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

    // Pending Telegram login state (persists seamlessly across switching to Telegram and back)
    var pendingTelegramLogin: TelegramLoginStart?
    var isWaitingForTelegram: Bool = false
    var telegramLoginStatusMessage: String?

    private let keychain: KeychainStore
    private let clientFactory: (String) throws -> OpenBaoClient
    private var activeToken: String?
    private var activeScenePhase: ScenePhase = .active
    private var telegramPollTask: Task<Void, Never>?
    private var pendingTelegramExpiresAt: Date?
    private var pendingTelegramServerURL: String?
    private var isCompletingTelegramLogin: Bool = false
    private var lastPollRestartAt: Date = .distantPast
    private var toastTask: Task<Void, Never>?
    private var pendingDeepLinkWrap: (server: String?, wrapToken: String)?

    init(
        keychain: KeychainStore = KeychainStore(),
        clientFactory: @escaping (String) throws -> OpenBaoClient = { try OpenBaoClient(baseURLString: $0) }
    ) {
        self.keychain = keychain
        self.clientFactory = clientFactory
        self.serverURL = UserDefaults.standard.string(forKey: "scrt.serverURL") ?? ""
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

    var normalizedServerURL: String {
        var trimmed = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if !trimmed.isEmpty && !trimmed.contains("://") {
            trimmed = "https://" + trimmed
        }
        return trimmed
    }

    var hasValidServerURL: Bool {
        guard let url = URL(string: normalizedServerURL),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              let host = url.host, !host.isEmpty else {
            return false
        }
        return true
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

        if let pending = pendingDeepLinkWrap {
            pendingDeepLinkWrap = nil
            await completeDeepLinkPairing(server: pending.server, wrapToken: pending.wrapToken)
            return
        }

        if hasValidServerURL {
            await checkSealStatusForSignedOut()
        } else {
            screenState = .signedOut
        }
    }

    func unlockWithBiometrics() async {
        let ok = await BiometricAuthenticator.authenticate(reason: "Unlock scrt")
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
        } else if hasValidServerURL {
            await checkSealStatusForSignedOut()
        } else {
            screenState = .signedOut
        }
    }

    func handleScenePhaseChange(_ phase: ScenePhase) {
        activeScenePhase = phase

        switch phase {
        case .background:
            if lockOnBackground && requireBiometrics && screenState == .ready {
                activeToken = nil
                screenState = .biometricLock
            }
            // Cancel the in-flight TCP poll cleanly on backgrounding (keeping the pending
            // challenge intact) so iOS never surfaces a stale socket drop error.
            if pendingTelegramLogin != nil && !isCompletingTelegramLogin {
                telegramPollTask?.cancel()
                telegramPollTask = nil
            }

        case .active:
            handleAppBecameActive()

        default:
            break
        }
    }

    func handleAppBecameActive() {
        activeScenePhase = .active
        if let pending = pendingTelegramLogin, !isCompletingTelegramLogin {
            // Coalesce back-to-back willEnterForeground + didBecomeActive + scenePhase(.active).
            if telegramPollTask != nil && Date().timeIntervalSince(lastPollRestartAt) < 1.0 {
                return
            }
            resumeTelegramPolling(for: pending)
        }
    }

    /// Immediately fires a fresh poll for the pending Telegram login (called on foreground
    /// resume or manual tap if the user wants to re-check right away).
    func checkTelegramApprovalNow() {
        guard let pending = pendingTelegramLogin, !isCompletingTelegramLogin else { return }
        lastPollRestartAt = .distantPast
        resumeTelegramPolling(for: pending)
    }

    func lockNow() {
        guard requireBiometrics else { return }
        activeToken = nil
        screenState = .biometricLock
    }

    // MARK: - Deep Link (`scrt://pair?server=...&wrap=...`)

    func handleIncomingURL(_ url: URL) {
        let scheme = url.scheme?.lowercased() ?? ""
        guard scheme == "scrt" else { return }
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
            let client = try clientFactory(normalizedServerURL)
            let status = try await client.sealStatus()
            sealStatus = status
            if status.sealed {
                screenState = .sealed(status)
                errorBanner = "Unseal the vault first, then sign in again."
                return
            }
            let realToken = try await client.unwrapClientToken(wrapToken: wrapToken)
            try await finishSignIn(token: realToken, client: client)
            showToast("Signed in", systemImage: "checkmark.shield.fill")
        } catch {
            errorBanner = error.localizedDescription
            if activeToken == nil {
                screenState = .signedOut
            }
        }
    }

    // MARK: - Seal / Unseal

    func checkSealStatusForSignedOut() async {
        guard hasValidServerURL else {
            screenState = .signedOut
            return
        }
        do {
            let client = try clientFactory(normalizedServerURL)
            let status = try await client.sealStatus()
            sealStatus = status
            screenState = status.sealed ? .sealed(status) : .signedOut
        } catch {
            screenState = .signedOut
        }
    }

    func openUnsealScreen() async {
        guard hasValidServerURL else {
            errorBanner = "Enter your server URL first."
            return
        }
        errorBanner = nil
        do {
            let client = try clientFactory(normalizedServerURL)
            let status = try await client.sealStatus()
            sealStatus = status
            screenState = .sealed(status)
        } catch {
            errorBanner = error.localizedDescription
        }
    }

    func submitUnsealShare(_ share: String) async throws -> SealStatus {
        errorBanner = nil
        let client = try OpenBaoClient(baseURLString: normalizedServerURL)
        let updated = try await client.submitUnsealKey(share)
        sealStatus = updated
        if updated.sealed {
            screenState = .sealed(updated)
        } else {
            showToast("Vault unsealed", systemImage: "lock.open.fill")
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
        let client = try OpenBaoClient(baseURLString: normalizedServerURL)
        let updated = try await client.resetUnsealProgress()
        sealStatus = updated
        screenState = .sealed(updated)
        return updated
    }

    // MARK: - Telegram Login Flow (Background-Safe)

    func startTelegramLogin() async {
        guard hasValidServerURL else {
            errorBanner = "Enter your server URL first."
            return
        }
        cancelTelegramLogin()
        errorBanner = nil
        isWaitingForTelegram = true
        telegramLoginStatusMessage = "Sending request to Telegram..."

        let targetURL = normalizedServerURL
        serverURL = targetURL

        do {
            let client = try clientFactory(targetURL)
            let status = try await client.sealStatus()
            sealStatus = status
            if status.sealed {
                isWaitingForTelegram = false
                telegramLoginStatusMessage = nil
                screenState = .sealed(status)
                return
            }

            let start = try await client.startTelegramLogin(deviceName: currentDeviceName())
            pendingTelegramLogin = start
            pendingTelegramServerURL = targetURL
            pendingTelegramExpiresAt = Date().addingTimeInterval(TimeInterval(start.expiresIn + 120))
            telegramLoginStatusMessage = "Approve in Telegram, then return here."
            resumeTelegramPolling(for: start)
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
        pendingTelegramExpiresAt = nil
        pendingTelegramServerURL = nil
        isCompletingTelegramLogin = false
        isWaitingForTelegram = false
        telegramLoginStatusMessage = nil
    }

    private func clearPendingTelegramStateWithoutCancellingCurrentTask() {
        telegramPollTask = nil
        pendingTelegramLogin = nil
        pendingTelegramExpiresAt = nil
        pendingTelegramServerURL = nil
        isCompletingTelegramLogin = false
        isWaitingForTelegram = false
        telegramLoginStatusMessage = nil
    }

    private func resumeTelegramPolling(for start: TelegramLoginStart) {
        if isCompletingTelegramLogin { return }
        if let expiresAt = pendingTelegramExpiresAt, Date() >= expiresAt {
            cancelTelegramLogin()
            errorBanner = "Login request expired. Try again."
            return
        }
        telegramPollTask?.cancel()
        lastPollRestartAt = Date()
        errorBanner = nil
        isWaitingForTelegram = true
        telegramLoginStatusMessage = "Approve in Telegram, then return here."

        let targetURL = pendingTelegramServerURL ?? normalizedServerURL
        guard let client = try? clientFactory(targetURL) else {
            cancelTelegramLogin()
            errorBanner = VaultError.invalidURL.localizedDescription
            return
        }

        telegramPollTask = Task { [weak self] in
            await self?.pollTelegramLoop(client: client, start: start)
        }
    }

    private func pollTelegramLoop(client: OpenBaoClient, start: TelegramLoginStart) async {
        while !Task.isCancelled {
            if let expiresAt = pendingTelegramExpiresAt, Date() >= expiresAt {
                clearPendingTelegramStateWithoutCancellingCurrentTask()
                errorBanner = "Login request expired. Try again."
                return
            }

            do {
                let poll = try await client.pollTelegramLogin(
                    challengeID: start.challengeID,
                    pollSecret: start.pollSecret
                )
                if Task.isCancelled { return }

                switch poll.status {
                case "approved":
                    guard !isCompletingTelegramLogin else { return }
                    guard let wrapToken = poll.wrapToken, !wrapToken.isEmpty else {
                        clearPendingTelegramStateWithoutCancellingCurrentTask()
                        errorBanner = "Approval succeeded without a token."
                        return
                    }
                    isCompletingTelegramLogin = true
                    telegramLoginStatusMessage = "Signing in..."
                    do {
                        // Do NOT cancel telegramPollTask while running inside it;
                        // finish unwrap + lookupSelf + vault sync first, then clear pending state.
                        let clientToken = try await client.unwrapClientToken(wrapToken: wrapToken)
                        try await finishSignIn(token: clientToken, client: client)
                        clearPendingTelegramStateWithoutCancellingCurrentTask()
                        showToast("Signed in", systemImage: "checkmark.shield.fill")
                    } catch {
                        clearPendingTelegramStateWithoutCancellingCurrentTask()
                        errorBanner = error.localizedDescription
                    }
                    return

                case "denied":
                    clearPendingTelegramStateWithoutCancellingCurrentTask()
                    errorBanner = "Login request was denied in Telegram."
                    return

                case "expired":
                    clearPendingTelegramStateWithoutCancellingCurrentTask()
                    errorBanner = "Login request expired. Try again."
                    return

                default:
                    continue
                }
            } catch VaultError.transientNetwork {
                if Task.isCancelled { return }
                // Keep polling across transient drops (switching to Telegram and returning).
                try? await Task.sleep(for: .milliseconds(800))
                continue
            } catch is CancellationError {
                return
            } catch {
                if Task.isCancelled { return }
                // Retry briefly rather than silently abandoning the loop.
                try? await Task.sleep(for: .seconds(1))
                continue
            }
        }
    }

    // MARK: - Manual / Wrap Token Sign-In

    func signInWithToken(_ rawToken: String) async {
        guard hasValidServerURL else {
            errorBanner = "Enter your server URL first."
            return
        }
        let trimmed = rawToken.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            errorBanner = "Paste a token first."
            return
        }
        cancelTelegramLogin()
        errorBanner = nil

        let targetURL = normalizedServerURL
        serverURL = targetURL

        do {
            let client = try clientFactory(targetURL)
            let status = try await client.sealStatus()
            sealStatus = status
            if status.sealed {
                screenState = .sealed(status)
                return
            }

            // Auto-detect whether this is a direct OpenBao token or a single-use wrap token.
            let resolvedToken: String
            do {
                _ = try await client.lookupSelf(token: trimmed)
                resolvedToken = trimmed
            } catch VaultError.unauthorized {
                resolvedToken = try await client.unwrapClientToken(wrapToken: trimmed)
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
            serverURL: normalizedServerURL,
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
        if revokeRemote, let token = activeToken, let client = try? clientFactory(normalizedServerURL) {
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
            let client = try clientFactory(normalizedServerURL)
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
            if let client = try? clientFactory(normalizedServerURL),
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
            errorBanner = msg.isEmpty ? "Session expired. Sign in again." : msg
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
            let client = try clientFactory(normalizedServerURL)
            return try await client.readSecret(token: token, path: path, kvMount: kvMount)
        } catch VaultError.sealed {
            await openUnsealScreen()
            throw VaultError.sealed(sealStatus)
        } catch VaultError.unauthorized(let msg) {
            await signOut(revokeRemote: false)
            errorBanner = msg.isEmpty ? "Session expired. Sign in again." : msg
            throw VaultError.unauthorized(msg)
        }
    }

    func saveSecret(path: String, fields: [SecretField]) async throws {
        guard let token = activeToken else {
            throw VaultError.unauthorized("Not signed in.")
        }
        do {
            let client = try clientFactory(normalizedServerURL)
            try await client.writeSecret(token: token, path: path, fields: fields, kvMount: kvMount)
            await syncVaultAndSecrets()
            showToast("Saved", systemImage: "checkmark.circle.fill")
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
            let client = try clientFactory(normalizedServerURL)
            try await client.deleteSecret(token: token, path: path, kvMount: kvMount)
            secretPaths.removeAll { $0.path == path }
            showToast("Deleted", systemImage: "trash")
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
        guard hasValidServerURL else { return nil }
        return URL(string: normalizedServerURL + "/ui/")
    }

    func copySecretValue(_ value: String, label: String, sensitive: Bool) {
        if sensitive {
            ClipboardManager.copySensitive(value, clearAfterSeconds: TimeInterval(clipboardClearSeconds))
            showToast("Copied \(label)", systemImage: "checkmark")
        } else {
            ClipboardManager.copyPlain(value)
            showToast("Copied \(label)", systemImage: "checkmark")
        }
    }

    func showToast(_ text: String, systemImage: String) {
        toastTask?.cancel()
        withAnimation(.snappy) {
            toast = ToastMessage(text: text, systemImage: systemImage)
        }
        toastTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(2.0))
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
