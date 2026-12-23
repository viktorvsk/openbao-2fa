import Foundation

actor OpenBaoClient {
    let baseURL: URL
    private let session: URLSession

    init(baseURLString: String, sessionConfiguration: URLSessionConfiguration? = nil) throws {
        var normalized = baseURLString.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if !normalized.isEmpty && !normalized.contains("://") {
            normalized = "https://" + normalized
        }
        guard let url = URL(string: normalized),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              let host = url.host, !host.isEmpty else {
            throw VaultError.invalidURL
        }
        self.baseURL = url

        // Use an ephemeral session with zero disk caching or cookie storage for vault traffic.
        let config = sessionConfiguration ?? URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.httpCookieAcceptPolicy = .never
        config.httpShouldSetCookies = false
        config.timeoutIntervalForRequest = 35
        config.timeoutIntervalForResource = 60
        self.session = URLSession(configuration: config)
    }

    // MARK: - Seal / Unseal (Unauthenticated)

    func sealStatus() async throws -> SealStatus {
        let (data, _) = try await send(method: "GET", path: "/v1/sys/seal-status")
        do {
            return try JSONDecoder().decode(SealStatus.self, from: data)
        } catch {
            throw VaultError.decodingError(error.localizedDescription)
        }
    }

    func submitUnsealKey(_ key: String) async throws -> SealStatus {
        let body = try JSONSerialization.data(withJSONObject: ["key": key.trimmingCharacters(in: .whitespacesAndNewlines)])
        let (data, _) = try await send(method: "POST", path: "/v1/sys/unseal", body: body)
        do {
            return try JSONDecoder().decode(SealStatus.self, from: data)
        } catch {
            throw VaultError.decodingError(error.localizedDescription)
        }
    }

    func resetUnsealProgress() async throws -> SealStatus {
        let body = try JSONSerialization.data(withJSONObject: ["reset": true])
        let (data, _) = try await send(method: "POST", path: "/v1/sys/unseal", body: body)
        do {
            return try JSONDecoder().decode(SealStatus.self, from: data)
        } catch {
            throw VaultError.decodingError(error.localizedDescription)
        }
    }

    // MARK: - Owner-Only Telegram Login & Wrapping Unwrap

    func startTelegramLogin(deviceName: String) async throws -> TelegramLoginStart {
        let body = try JSONSerialization.data(withJSONObject: ["device_name": deviceName])
        let (data, _) = try await send(method: "POST", path: "/auth/telegram/start", body: body)
        do {
            return try JSONDecoder().decode(TelegramLoginStart.self, from: data)
        } catch {
            throw VaultError.decodingError(error.localizedDescription)
        }
    }

    func pollTelegramLogin(challengeID: String, pollSecret: String) async throws -> TelegramLoginPoll {
        let body = try JSONSerialization.data(withJSONObject: [
            "challenge_id": challengeID,
            "poll_secret": pollSecret
        ])
        let (data, _) = try await send(method: "POST", path: "/auth/telegram/poll", body: body)
        do {
            return try JSONDecoder().decode(TelegramLoginPoll.self, from: data)
        } catch {
            throw VaultError.decodingError(error.localizedDescription)
        }
    }

    /// Unwraps an OpenBao single-use response-wrapped token and returns the inner client token.
    func unwrapClientToken(wrapToken: String) async throws -> String {
        let (data, _) = try await send(
            method: "POST",
            path: "/v1/sys/wrapping/unwrap",
            token: wrapToken.trimmingCharacters(in: .whitespacesAndNewlines)
        )
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let auth = root["auth"] as? [String: Any],
              let clientToken = auth["client_token"] as? String,
              !clientToken.isEmpty else {
            throw VaultError.decodingError("Unwrap response did not contain auth.client_token")
        }
        return clientToken
    }

    // MARK: - Token Lifecycle

    func lookupSelf(token: String) async throws -> TokenInfo {
        let (data, _) = try await send(method: "GET", path: "/v1/auth/token/lookup-self", token: token)
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let inner = root["data"] as? [String: Any] else {
            throw VaultError.decodingError("Invalid lookup-self payload")
        }

        let displayName = (inner["display_name"] as? String) ?? "token"
        let policies = (inner["policies"] as? [String]) ?? []
        let ttl = (inner["ttl"] as? Int) ?? 0
        let renewable = (inner["renewable"] as? Bool) ?? false
        let entityID = inner["entity_id"] as? String
        let meta = (inner["meta"] as? [String: String]) ?? [:]
        var expireDate: Date?
        if let rawExpire = inner["expire_time"] as? String {
            expireDate = parseISO8601(rawExpire)
        }

        return TokenInfo(
            displayName: displayName,
            policies: policies,
            ttlSeconds: ttl,
            expireTime: expireDate,
            renewable: renewable,
            entityID: entityID,
            meta: meta
        )
    }

    func revokeSelf(token: String) async {
        _ = try? await send(method: "POST", path: "/v1/auth/token/revoke-self", token: token)
    }

    // MARK: - KV v2 Secrets CRUD

    func listAllSecretPaths(token: String, kvMount: String = "secret") async throws -> [SecretPathItem] {
        let cleanMount = kvMount.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let paths = try await walkFolder(token: token, kvMount: cleanMount, prefix: "")
        return paths.sorted { $0.localizedStandardCompare($1) == .orderedAscending }
            .map { SecretPathItem(path: $0) }
    }

    private func walkFolder(token: String, kvMount: String, prefix: String) async throws -> [String] {
        let encodedPrefix = encodePathSegments(prefix)
        let listPath: String
        if encodedPrefix.isEmpty {
            listPath = "/v1/\(kvMount)/metadata?list=true"
        } else {
            listPath = "/v1/\(kvMount)/metadata/\(encodedPrefix)?list=true"
        }

        let data: Data
        do {
            (data, _) = try await send(method: "GET", path: listPath, token: token)
        } catch VaultError.notFound {
            return []
        }

        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let inner = root["data"] as? [String: Any],
              let keys = inner["keys"] as? [String] else {
            return []
        }

        var directPaths: [String] = []
        var subFolders: [String] = []
        for key in keys {
            if key.hasSuffix("/") {
                let subName = String(key.dropLast())
                let next = prefix.isEmpty ? subName : "\(prefix)/\(subName)"
                subFolders.append(next)
            } else {
                let full = prefix.isEmpty ? key : "\(prefix)/\(key)"
                directPaths.append(full)
            }
        }

        if subFolders.isEmpty {
            return directPaths
        }

        return try await withThrowingTaskGroup(of: [String].self) { group in
            for folder in subFolders {
                group.addTask {
                    try await self.walkFolder(token: token, kvMount: kvMount, prefix: folder)
                }
            }
            var combined = directPaths
            for try await childPaths in group {
                combined.append(contentsOf: childPaths)
            }
            return combined
        }
    }

    func readSecret(token: String, path: String, kvMount: String = "secret") async throws -> SecretDetail {
        let cleanMount = kvMount.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let cleanPath = path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let (data, _) = try await send(
            method: "GET",
            path: "/v1/\(cleanMount)/data/\(encodePathSegments(cleanPath))",
            token: token
        )

        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let envelope = root["data"] as? [String: Any] else {
            throw VaultError.decodingError("Invalid KV v2 response")
        }

        let rawFields = (envelope["data"] as? [String: Any]) ?? [:]
        let metadata = (envelope["metadata"] as? [String: Any]) ?? [:]
        let version = (metadata["version"] as? Int) ?? 1
        let createdTime = (metadata["created_time"] as? String).flatMap(parseISO8601)
        let customMetadata = (metadata["custom_metadata"] as? [String: String]) ?? [:]

        let fields = rawFields.keys.sorted { lhs, rhs in
            fieldSortRank(lhs) != fieldSortRank(rhs)
                ? fieldSortRank(lhs) < fieldSortRank(rhs)
                : lhs.localizedStandardCompare(rhs) == .orderedAscending
        }.map { key -> SecretField in
            let rendered = stringifyJSONValue(rawFields[key])
            return SecretField(key: key, value: rendered)
        }

        return SecretDetail(
            path: cleanPath,
            fields: fields,
            version: version,
            createdTime: createdTime,
            customMetadata: customMetadata
        )
    }

    func writeSecret(token: String, path: String, fields: [SecretField], kvMount: String = "secret") async throws {
        let cleanMount = kvMount.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let cleanPath = path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !cleanPath.isEmpty else {
            throw VaultError.serverError(400, "Secret path cannot be empty.")
        }

        var map: [String: Any] = [:]
        for field in fields {
            let key = field.key.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !key.isEmpty else { continue }
            map[key] = field.value
        }
        guard !map.isEmpty else {
            throw VaultError.serverError(400, "Add at least one key/value field.")
        }

        let payload = try JSONSerialization.data(withJSONObject: ["data": map])
        _ = try await send(
            method: "POST",
            path: "/v1/\(cleanMount)/data/\(encodePathSegments(cleanPath))",
            token: token,
            body: payload
        )
    }

    func deleteSecret(token: String, path: String, kvMount: String = "secret") async throws {
        let cleanMount = kvMount.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let cleanPath = path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        _ = try await send(
            method: "DELETE",
            path: "/v1/\(cleanMount)/metadata/\(encodePathSegments(cleanPath))",
            token: token
        )
    }

    // MARK: - Low-Level HTTP Transport

    private func send(
        method: String,
        path: String,
        token: String? = nil,
        body: Data? = nil
    ) async throws -> (Data, HTTPURLResponse) {
        let fullString = baseURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + path
        guard let url = URL(string: fullString) else {
            throw VaultError.invalidURL
        }

        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("scrt-ios/1.0", forHTTPHeaderField: "User-Agent")
        if let token, !token.isEmpty {
            request.setValue(token, forHTTPHeaderField: "X-Bao-Token")
        }
        if let body {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch let urlError as URLError {
            switch urlError.code {
            case .networkConnectionLost, .timedOut, .notConnectedToInternet, .cannotConnectToHost, .cancelled, .backgroundSessionWasDisconnected:
                throw VaultError.transientNetwork(urlError.localizedDescription)
            default:
                throw VaultError.network(urlError.localizedDescription)
            }
        } catch {
            throw VaultError.network(error.localizedDescription)
        }

        guard let http = response as? HTTPURLResponse else {
            throw VaultError.network("Invalid HTTP response")
        }

        switch http.statusCode {
        case 200...299:
            return (data, http)
        case 403:
            throw VaultError.unauthorized(extractErrorMessage(from: data))
        case 404:
            throw VaultError.notFound(extractErrorMessage(from: data))
        case 429:
            throw VaultError.rateLimited(extractErrorMessage(from: data))
        case 503:
            let msg = extractErrorMessage(from: data)
            if msg.lowercased().contains("sealed") || path.hasPrefix("/v1/") {
                throw VaultError.sealed(nil)
            }
            throw VaultError.serverError(503, msg)
        default:
            throw VaultError.serverError(http.statusCode, extractErrorMessage(from: data))
        }
    }

    private func extractErrorMessage(from data: Data) -> String {
        guard !data.isEmpty else { return "" }
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let errors = obj["errors"] as? [String], !errors.isEmpty {
            return errors.joined(separator: "; ")
        }
        return String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }

    private func encodePathSegments(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !trimmed.isEmpty else { return "" }
        return trimmed
            .split(separator: "/")
            .map { segment in
                String(segment).addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? String(segment)
            }
            .joined(separator: "/")
    }

    private func stringifyJSONValue(_ value: Any?) -> String {
        guard let value else { return "" }
        if let s = value as? String { return s }
        if let b = value as? Bool { return b ? "true" : "false" }
        if let n = value as? NSNumber { return n.stringValue }
        if JSONSerialization.isValidJSONObject(value),
           let jsonData = try? JSONSerialization.data(withJSONObject: value, options: [.prettyPrinted, .sortedKeys]),
           let str = String(data: jsonData, encoding: .utf8) {
            return str
        }
        return String(describing: value)
    }

    private func fieldSortRank(_ key: String) -> Int {
        switch key.lowercased() {
        case "username", "user", "email", "login": return 0
        case "password", "pass", "pwd": return 1
        case "api_key", "token", "secret", "private_key": return 2
        case "url", "website", "endpoint", "host": return 3
        case "notes", "note", "description": return 9
        default: return 5
        }
    }

    private func parseISO8601(_ raw: String) -> Date? {
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = fractional.date(from: raw) { return d }
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        return plain.date(from: raw)
    }
}
