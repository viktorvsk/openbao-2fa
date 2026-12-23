import CryptoKit
import Foundation

// Manages TestFlight internal "Friends" beta group assignment & verification for com.viktorvsk.scrt.
//
// Usage:
//   swift apple/scripts/asc-friends.swift status  [--bundle-id com.viktorvsk.scrt] [--build 1]
//   swift apple/scripts/asc-friends.swift publish [--bundle-id com.viktorvsk.scrt] [--build 1] [--tester me@viktorvsk.com] [--notes "..."] [--wait-minutes 15]
//
// Required env: ASC_KEY_ID, ASC_ISSUER_ID, ASC_KEY_PATH

let env = ProcessInfo.processInfo.environment
func requireEnv(_ key: String) -> String {
    guard let value = env[key], !value.isEmpty else {
        fputs("missing required env var \(key)\n", stderr)
        exit(2)
    }
    return value
}

let args = Array(CommandLine.arguments.dropFirst())
let command = args.first ?? "status"
func option(_ name: String) -> String? {
    guard let idx = args.firstIndex(of: name), args.indices.contains(idx + 1) else { return nil }
    return args[idx + 1]
}

let bundleID = option("--bundle-id") ?? "com.viktorvsk.scrt"
let buildNumber = option("--build") ?? "1"
let testerEmail = option("--tester") ?? "me@viktorvsk.com"
let groupName = option("--group") ?? "Friends"
let notesText = option("--notes") ?? "Initial TestFlight build: Face ID Keychain lock, OpenBao Unseal screen, owner-only Telegram login (30d KV-admin), Passwords.app-style vault viewer/editor, and password generator."
let waitMinutes = Int(option("--wait-minutes") ?? "15") ?? 15

let keyID = requireEnv("ASC_KEY_ID")
let issuerID = requireEnv("ASC_ISSUER_ID")
let keyPath = NSString(string: requireEnv("ASC_KEY_PATH")).expandingTildeInPath

func b64url(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func makeJWT() throws -> String {
    let pem = try String(contentsOfFile: keyPath, encoding: .utf8)
    let key = try P256.Signing.PrivateKey(pemRepresentation: pem)
    let header = b64url(try JSONSerialization.data(withJSONObject: ["alg": "ES256", "kid": keyID, "typ": "JWT"]))
    let now = Int(Date().timeIntervalSince1970)
    let payload = b64url(try JSONSerialization.data(withJSONObject: [
        "iss": issuerID,
        "iat": now,
        "exp": now + 900,
        "aud": "appstoreconnect-v1"
    ]))
    let sig = try key.signature(for: Data("\(header).\(payload)".utf8)).rawRepresentation
    return "\(header).\(payload).\(b64url(sig))"
}

typealias JSON = [String: Any]

struct ASCResponse {
    let status: Int
    let json: JSON
}

func ascCall(_ method: String, _ path: String, body: JSON? = nil, quietError: Bool = false) -> ASCResponse {
    let jwt = try! makeJWT()
    var req = URLRequest(url: URL(string: "https://api.appstoreconnect.apple.com" + path)!)
    req.httpMethod = method
    req.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    req.setValue("Bearer \(jwt)", forHTTPHeaderField: "Authorization")
    if let body {
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try! JSONSerialization.data(withJSONObject: body)
    }

    var out = ASCResponse(status: 0, json: [:])
    let sem = DispatchSemaphore(value: 0)
    URLSession.shared.dataTask(with: req) { data, resp, err in
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        let parsed = data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? JSON } ?? [:]
        if !quietError && (code >= 300 || err != nil) {
            let details = (parsed["errors"] as? [JSON])?
                .map { "\($0["title"] ?? ""): \($0["detail"] ?? "")" }
                .joined(separator: "; ") ?? err?.localizedDescription ?? ""
            fputs("  ! \(method) \(path) -> HTTP \(code) \(details)\n", stderr)
        }
        out = ASCResponse(status: code, json: parsed)
        sem.signal()
    }.resume()
    sem.wait()
    return out
}

func items(_ resp: ASCResponse) -> [JSON] { resp.json["data"] as? [JSON] ?? [] }
func attrs(_ obj: JSON) -> JSON { obj["attributes"] as? JSON ?? [:] }
func objID(_ obj: JSON) -> String { obj["id"] as? String ?? "" }

// 1. Find App record by Bundle ID.
let apps = items(ascCall("GET", "/v1/apps?filter[bundleId]=\(bundleID)&limit=5"))
guard let app = apps.first else {
    fputs("""
    ❌ No App Store Connect App record found for bundle ID "\(bundleID)".
       Apple's public App Store Connect API does not support creating brand-new App records.
       Create it once in App Store Connect (15 seconds):
         1. Open https://appstoreconnect.apple.com/apps
         2. Click "+" → "New App"
         3. Platform: iOS | Name: Scrt | Bundle ID: \(bundleID) | SKU: scrt-ios
       Then re-run this script!
    \n
    """, stderr)
    exit(10)
}

let appID = objID(app)
let appName = attrs(app)["name"] as? String ?? bundleID
print("📱 App Store Connect App: \(appName) (id=\(appID), bundleId=\(bundleID))")

// 2. Locate (or wait for) build.
func fetchBuild() -> JSON? {
    let list = items(ascCall("GET", "/v1/builds?filter[app]=\(appID)&filter[version]=\(buildNumber)&filter[preReleaseVersion.platform]=IOS&limit=5"))
    return list.first
}

var selectedBuild = fetchBuild()
if command == "publish" {
    let deadline = Date().addingTimeInterval(TimeInterval(max(1, waitMinutes) * 60))
    while true {
        if let b = selectedBuild {
            let state = attrs(b)["processingState"] as? String ?? "UNKNOWN"
            print("  build \(buildNumber): id=\(objID(b)) processingState=\(state)")
            if state == "VALID" { break }
            if state == "FAILED" || state == "INVALID" {
                fputs("❌ Build \(buildNumber) failed Apple processing (\(state))\n", stderr)
                exit(11)
            }
        } else {
            print("  waiting for build \(buildNumber) to appear in App Store Connect...")
        }
        if Date() >= deadline {
            fputs("❌ Timed out waiting for build \(buildNumber) to finish processing\n", stderr)
            exit(12)
        }
        Thread.sleep(forTimeInterval: 15)
        selectedBuild = fetchBuild()
    }
}

// 3. Find or create internal "Friends" beta group.
let existingGroups = items(ascCall("GET", "/v1/apps/\(appID)/betaGroups?limit=100"))
var friendsGroup = existingGroups.first {
    (attrs($0)["name"] as? String) == groupName && (attrs($0)["isInternalGroup"] as? Bool) == true
}

if friendsGroup == nil && command == "publish" {
    print("  creating internal TestFlight group \"\(groupName)\"...")
    let created = ascCall("POST", "/v1/betaGroups", body: [
        "data": [
            "type": "betaGroups",
            "attributes": [
                "name": groupName,
                "isInternalGroup": true,
                "hasAccessToAllBuilds": true
            ],
            "relationships": [
                "app": [
                    "data": ["type": "apps", "id": appID]
                ]
            ]
        ]
    ])
    guard (200..<300).contains(created.status), let g = created.json["data"] as? JSON else {
        fputs("❌ Failed to create internal Friends group\n", stderr)
        exit(13)
    }
    friendsGroup = g
    print("  ✅ Created internal TestFlight group \"\(groupName)\" (id=\(objID(g)))")
}

guard let friends = friendsGroup else {
    print("ℹ️  No internal \"\(groupName)\" group exists yet on \(appName). Run with 'publish' to create it.")
    exit(0)
}
let friendsID = objID(friends)
print("👥 Internal TestFlight Group: \"\(groupName)\" (id=\(friendsID), hasAccessToAllBuilds=\(attrs(friends)["hasAccessToAllBuilds"] ?? "?"))")

// 4. Ensure owner tester is in the Friends group.
let groupTesters = items(ascCall("GET", "/v1/betaGroups/\(friendsID)/betaTesters?limit=100"))
let hasTester = groupTesters.contains { (attrs($0)["email"] as? String)?.lowercased() == testerEmail.lowercased() }
if !hasTester && command == "publish" {
    print("  adding \(testerEmail) to \"\(groupName)\"...")
    // First look up existing betaTester record by email across the team.
    let foundTesters = items(ascCall("GET", "/v1/betaTesters?filter[email]=\(testerEmail)&limit=5"))
    if let existingTester = foundTesters.first {
        let tid = objID(existingTester)
        let addResp = ascCall("POST", "/v1/betaGroups/\(friendsID)/relationships/betaTesters", body: [
            "data": [["type": "betaTesters", "id": tid]]
        ])
        if (200..<300).contains(addResp.status) {
            print("  ✅ Added existing tester \(testerEmail) (id=\(tid)) to \"\(groupName)\"")
        }
    } else {
        let createResp = ascCall("POST", "/v1/betaTesters", body: [
            "data": [
                "type": "betaTesters",
                "attributes": ["email": testerEmail],
                "relationships": [
                    "betaGroups": [
                        "data": [["type": "betaGroups", "id": friendsID]]
                    ]
                ]
            ]
        ])
        if (200..<300).contains(createResp.status) {
            print("  ✅ Invited & added \(testerEmail) to \"\(groupName)\"")
        }
    }
} else if hasTester {
    print("  ✅ Tester \(testerEmail) is already in \"\(groupName)\"")
}

// 5. Assign build to Friends & publish What to Test notes.
if let build = selectedBuild {
    let buildID = objID(build)
    let state = attrs(build)["processingState"] as? String ?? "UNKNOWN"
    print("📦 Build \(buildNumber): id=\(buildID) state=\(state) expired=\(attrs(build)["expired"] ?? "?")")

    if command == "publish" && state == "VALID" {
        let groupBuilds = items(ascCall("GET", "/v1/betaGroups/\(friendsID)/builds?limit=200"))
        if !groupBuilds.contains(where: { objID($0) == buildID }) {
            let link = ascCall("POST", "/v1/betaGroups/\(friendsID)/relationships/builds", body: [
                "data": [["type": "builds", "id": buildID]]
            ], quietError: true)
            if (200..<300).contains(link.status) {
                print("  ✅ Explicitly linked build \(buildNumber) to \"\(groupName)\"")
            }
        }

        // Upsert en-US "What to Test" notes
        let locs = items(ascCall("GET", "/v1/builds/\(buildID)/betaBuildLocalizations"))
        if let existingLoc = locs.first(where: { (attrs($0)["locale"] as? String) == "en-US" }) {
            _ = ascCall("PATCH", "/v1/betaBuildLocalizations/\(objID(existingLoc))", body: [
                "data": [
                    "type": "betaBuildLocalizations",
                    "id": objID(existingLoc),
                    "attributes": ["whatsNew": notesText]
                ]
            ])
        } else {
            _ = ascCall("POST", "/v1/betaBuildLocalizations", body: [
                "data": [
                    "type": "betaBuildLocalizations",
                    "attributes": ["locale": "en-US", "whatsNew": notesText],
                    "relationships": ["build": ["data": ["type": "builds", "id": buildID]]]
                ]
            ])
        }
    }

    let detail = ascCall("GET", "/v1/builds/\(buildID)/buildBetaDetail").json["data"] as? JSON ?? [:]
    let internalState = attrs(detail)["internalBuildState"] as? String ?? "UNKNOWN"
    let verifiedBuilds = items(ascCall("GET", "/v1/betaGroups/\(friendsID)/builds?limit=200"))
    let inFriends = verifiedBuilds.contains { objID($0) == buildID }
    let verifiedTesters = items(ascCall("GET", "/v1/betaGroups/\(friendsID)/betaTesters?limit=100"))
    let testerAssigned = verifiedTesters.contains { (attrs($0)["email"] as? String)?.lowercased() == testerEmail.lowercased() }

    print("✅ Verification: inFriends=\(inFriends) testerAssigned=\(testerAssigned) internalBuildState=\(internalState)")
    if command == "publish" && (!inFriends || !testerAssigned) {
        exit(14)
    }
} else {
    print("ℹ️  No iOS build \(buildNumber) uploaded yet for \(appName).")
}
