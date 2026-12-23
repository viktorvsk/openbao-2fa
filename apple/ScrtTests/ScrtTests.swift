import Foundation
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
        let nested = SecretPathItem(path: "fibe/app-fibe-gg/admin")
        XCTAssertEqual(nested.topFolder, "fibe")
        XCTAssertEqual(nested.parentPath, "fibe/app-fibe-gg")
        XCTAssertEqual(nested.displayName, "admin")

        let root = SecretPathItem(path: "root-secret")
        XCTAssertEqual(root.topFolder, "General")
        XCTAssertEqual(root.parentPath, "")
        XCTAssertEqual(root.displayName, "root-secret")
    }
}
