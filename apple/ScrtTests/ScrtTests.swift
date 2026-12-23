import Foundation
import os
import XCTest
@testable import Scrt

final class ScrtTests: XCTestCase {
    func testSensitiveKeyHeuristics() {
        XCTAssertTrue(SecretField.keyLooksSensitive("password"))
        XCTAssertTrue(SecretField.keyLooksSensitive("db_pass"))
        XCTAssertTrue(SecretField.keyLooksSensitive("STRIPE_API_KEY"))
        XCTAssertTrue(SecretField.keyLooksSensitive("private_key"))
        XCTAssertTrue(SecretField.keyLooksSensitive("bot_token"))
        XCTAssertTrue(SecretField.keyLooksSensitive("client_secret"))

        XCTAssertFalse(SecretField.keyLooksSensitive("username"))
        XCTAssertFalse(SecretField.keyLooksSensitive("email"))
        XCTAssertFalse(SecretField.keyLooksSensitive("url"))
        XCTAssertFalse(SecretField.keyLooksSensitive("public_key"))
        XCTAssertFalse(SecretField.keyLooksSensitive("notes"))
        XCTAssertFalse(SecretField.keyLooksSensitive("host"))
    }

    func testDotEnvParseAndFormat() {
        let input = """
        # Comment line
        export STRIPE_KEY="sk_live_123"
        DB_HOST = postgres.internal
        NOTES='hello world'
        """
        let fields = DotEnvParser.parse(input)
        XCTAssertEqual(fields.count, 3)
        XCTAssertEqual(fields[0].key, "STRIPE_KEY")
        XCTAssertEqual(fields[0].value, "sk_live_123")
        XCTAssertEqual(fields[1].key, "DB_HOST")
        XCTAssertEqual(fields[1].value, "postgres.internal")
        XCTAssertEqual(fields[2].key, "NOTES")
        XCTAssertEqual(fields[2].value, "hello world")

        let formatted = DotEnvParser.format(fields)
        XCTAssertTrue(formatted.contains("STRIPE_KEY=\"sk_live_123\""))
        XCTAssertTrue(formatted.contains("DB_HOST=\"postgres.internal\""))
    }

    func testPasswordGeneratorRandomAndPassphrase() {
        var opts = PasswordGeneratorOptions()
        opts.mode = .random
        opts.length = 28
        opts.avoidAmbiguous = true

        let pwd = PasswordGenerator.generate(options: opts)
        XCTAssertEqual(pwd.count, 28)
        for ch in ["0", "O", "o", "1", "l", "I", "|"] {
            XCTAssertFalse(pwd.contains(ch), "Ambiguous char \(ch) should be excluded")
        }
        XCTAssertGreaterThan(PasswordGenerator.estimatedEntropyBits(options: opts), 100)

        var phraseOpts = PasswordGeneratorOptions()
        phraseOpts.mode = .passphrase
        phraseOpts.wordCount = 4
        phraseOpts.includeNumberInPassphrase = true
        let phrase = PasswordGenerator.generate(options: phraseOpts)
        XCTAssertEqual(phrase.split(separator: "-").count, 5)
    }

    func testSealStatusDecodingMatchesOpenBao27() throws {
        let json = """
        {
          "type": "shamir",
          "initialized": true,
          "sealed": true,
          "t": 2,
          "n": 3,
          "progress": 1,
          "version": "2.7.4",
          "storage_type": "raft",
          "cluster_name": "vault-cluster-123"
        }
        """
        let status = try JSONDecoder().decode(SealStatus.self, from: Data(json.utf8))
        XCTAssertTrue(status.initialized)
        XCTAssertTrue(status.sealed)
        XCTAssertEqual(status.t, 2)
        XCTAssertEqual(status.n, 3)
        XCTAssertEqual(status.progress, 1)
        XCTAssertEqual(status.storageType, "raft")
        XCTAssertEqual(status.version, "2.7.4")
    }

    func testSecretPathItemFolders() {
        let nested = SecretPathItem(path: "work/payments/stripe")
        XCTAssertEqual(nested.topFolder, "work")
        XCTAssertEqual(nested.parentPath, "work/payments")
        XCTAssertEqual(nested.displayName, "stripe")

        let root = SecretPathItem(path: "root-secret")
        XCTAssertEqual(root.topFolder, "General")
        XCTAssertEqual(root.parentPath, "")
        XCTAssertEqual(root.displayName, "root-secret")
    }

    @MainActor
    func testTelegramLoginEndToEndAcrossBackgroundSwitch() async throws {
        MockVaultURLProtocol.reset()
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [MockVaultURLProtocol.self]

        let testKeychain = KeychainStore(service: "com.viktorvsk.scrt.tests.\(UUID().uuidString)")
        defer { try? testKeychain.deleteSession() }

        let store = VaultStore(keychain: testKeychain) { url in
            try OpenBaoClient(baseURLString: url, sessionConfiguration: cfg)
        }
        store.requireBiometrics = false
        store.serverURL = "https://vault.test.local"

        // 1. Start Telegram login -> enters pending state with verify code.
        await store.startTelegramLogin()
        XCTAssertEqual(store.pendingTelegramLogin?.verifyCode, "E2E-777")
        XCTAssertNil(store.errorBanner)

        // 2. Simulate user switching to Telegram (.background).
        store.handleScenePhaseChange(.background)
        XCTAssertNotNil(store.pendingTelegramLogin, "Pending login must survive backgrounding")

        // 3. Server marks challenge approved while app is backgrounded.
        MockVaultURLProtocol.setApproved(true)

        // 4. Simulate rapid iOS foreground callbacks (willEnterForeground + didBecomeActive + scenePhase).
        store.handleAppBecameActive()
        store.handleAppBecameActive()
        store.handleScenePhaseChange(.active)

        // 5. Wait for unwrap + lookup-self + secret list to transition cleanly to .ready.
        let deadline = Date().addingTimeInterval(5)
        while store.screenState != .ready && Date() < deadline {
            try await Task.sleep(for: .milliseconds(30))
        }

        XCTAssertEqual(store.screenState, .ready, "Expected ready state, errorBanner=\(store.errorBanner ?? "nil")")
        XCTAssertNil(store.errorBanner)
        XCTAssertNil(store.pendingTelegramLogin)
        XCTAssertEqual(store.secretPaths.map(\.path), ["personal/github", "prod/stripe"])
        XCTAssertEqual(store.tokenInfo?.policies, ["scrt-kv-admin"])

        // 6. Wait briefly for background key-name indexing and verify search by individual key name ("Anth").
        let indexDeadline = Date().addingTimeInterval(3)
        while store.indexedKeysByPath["prod/stripe"] == nil && Date() < indexDeadline {
            try await Task.sleep(for: .milliseconds(25))
        }
        let keyMatches = store.searchMatches(query: "Anth", folder: nil)
        XCTAssertEqual(keyMatches.map(\.item.path), ["prod/stripe"])
        XCTAssertEqual(keyMatches.first?.matchedKeys, ["ANTHROPIC_API_KEY"])
    }

    @MainActor
    func testAutomaticFaceIDTriggersOnForegroundResume() async throws {
        MockVaultURLProtocol.reset()
        MockVaultURLProtocol.setApproved(true)
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [MockVaultURLProtocol.self]

        let testKeychain = KeychainStore(service: "com.viktorvsk.scrt.tests.\(UUID().uuidString)")
        defer { try? testKeychain.deleteSession() }
        try testKeychain.saveSession(StoredSession(
            serverURL: "https://vault.test.local",
            token: "hvs.kvadmin.e2e",
            kvMount: "secret",
            savedAt: Date()
        ))

        let promptCount = OSAllocatedUnfairLock(initialState: 0)
        let store = VaultStore(
            keychain: testKeychain,
            clientFactory: { url in try OpenBaoClient(baseURLString: url, sessionConfiguration: cfg) },
            biometricAuth: {
                let n = promptCount.withLock { count -> Int in
                    count += 1
                    return count
                }
                // Simulate first resume failing with retryable transition error, second succeeding.
                return n == 2 ? .retryableFailure : .authenticated
            }
        )
        store.requireBiometrics = true
        store.lockOnBackground = true
        store.serverURL = "https://vault.test.local"

        await store.bootstrap()
        XCTAssertEqual(store.screenState, .ready)
        XCTAssertEqual(promptCount.withLock { $0 }, 1)

        // Backgrounding locks the vault; a retryable transition failure must NOT permanently dismiss Face ID.
        store.handleScenePhaseChange(.background)
        XCTAssertEqual(store.screenState, .biometricLock)

        await store.unlockWithBiometrics(automatic: true)
        XCTAssertEqual(store.screenState, .biometricLock)
        XCTAssertEqual(promptCount.withLock { $0 }, 2)

        store.handleAppBecameActive()
        let deadline = Date().addingTimeInterval(3)
        while store.screenState != .ready && Date() < deadline {
            try await Task.sleep(for: .milliseconds(30))
        }
        XCTAssertEqual(store.screenState, .ready)
        XCTAssertEqual(promptCount.withLock { $0 }, 3)
    }
}

private final class MockVaultURLProtocol: URLProtocol, @unchecked Sendable {
    private static let state = OSAllocatedUnfairLock(initialState: false)

    static func reset() {
        state.withLock { $0 = false }
    }

    static func setApproved(_ value: Bool) {
        state.withLock { $0 = value }
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url else { return }
        let path = url.path
        let isApproved = Self.state.withLock { $0 }

        let body: String
        switch path {
        case "/v1/sys/seal-status":
            body = #"{"type":"shamir","initialized":true,"sealed":false,"t":2,"n":3,"progress":0,"version":"2.7.4","storage_type":"raft"}"#
        case "/auth/telegram/start":
            body = #"{"challenge_id":"chal-e2e","poll_secret":"sec-e2e","verify_code":"E2E-777","expires_in":120,"token_ttl":"720h"}"#
        case "/auth/telegram/poll":
            if isApproved {
                body = #"{"status":"approved","wrap_token":"hvs.wrap.e2e","wrap_ttl":120,"token_ttl":"720h"}"#
            } else {
                body = #"{"status":"pending","expires_in":115}"#
            }
        case "/v1/sys/wrapping/unwrap":
            body = #"{"auth":{"client_token":"hvs.kvadmin.e2e","policies":["scrt-kv-admin"],"lease_duration":2592000,"renewable":false}}"#
        case "/v1/auth/token/lookup-self":
            body = #"{"data":{"display_name":"token-scrt-mobile","policies":["scrt-kv-admin"],"ttl":2592000,"renewable":false}}"#
        case "/v1/secret/metadata":
            body = #"{"data":{"keys":["personal/","prod/"]}}"#
        case "/v1/secret/metadata/personal":
            body = #"{"data":{"keys":["github"]}}"#
        case "/v1/secret/metadata/prod":
            body = #"{"data":{"keys":["stripe"]}}"#
        case "/v1/secret/data/personal/github":
            body = #"{"data":{"data":{"username":"alice","password":"pw"},"metadata":{"version":1}}}"#
        case "/v1/secret/data/prod/stripe":
            body = #"{"data":{"data":{"ANTHROPIC_API_KEY":"sk-ant-test","STRIPE_KEY":"sk_live"},"metadata":{"version":2}}}"#
        default:
            body = #"{"errors":["unexpected path \#(path)"]}"#
        }

        let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
