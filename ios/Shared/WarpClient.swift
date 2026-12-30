import Foundation
import Security

enum WarpClient {
    private static let regUrl = URL(string: "https://api.cloudflareclient.com/v0a2158/reg")!
    private static let traceUrl = URL(string: "https://1.1.1.1/cdn-cgi/trace")!
    private static let defaultPeerPub = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

    static func generateKeypair() -> (priv: Data, pub: Data)? {
        var seed = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, 32, &seed) == errSecSuccess else { return nil }
        var priv = [UInt8](repeating: 0, count: 32)
        var pub = [UInt8](repeating: 0, count: 32)
        veildns_warp_generate_keypair(seed, &priv, &pub)
        return (Data(priv), Data(pub))
    }

    static func registerNewAccount() async throws -> WarpCredentials {
        guard let kp = generateKeypair() else {
            throw NSError(domain: "VeilDNS.WARP", code: 1, userInfo: [NSLocalizedDescriptionKey: "Curve25519 keygen failed"])
        }
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]

        let payload: [String: Any] = [
            "key": kp.pub.base64EncodedString(),
            "install_id": "",
            "fcm_token": "",
            "tos": iso.string(from: Date()),
            "model": "iOS",
            "serial_number": "",
            "locale": "en_US"
        ]
        var req = URLRequest(url: regUrl)
        req.httpMethod = "POST"
        req.timeoutInterval = 8
        req.setValue("application/json; charset=UTF-8", forHTTPHeaderField: "Content-Type")
        req.setValue("okhttp/3.12.1", forHTTPHeaderField: "User-Agent")
        req.httpBody = try JSONSerialization.data(withJSONObject: payload)

        let (data, resp) = try await URLSession.shared.data(for: req)
        if let http = resp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw NSError(domain: "VeilDNS.WARP", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "WARP API HTTP \(http.statusCode)"])
        }
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let cfg = root["config"] as? [String: Any] else {
            throw NSError(domain: "VeilDNS.WARP", code: 2, userInfo: [NSLocalizedDescriptionKey: "Invalid WARP response"])
        }

        let clientId = (root["id"] as? String) ?? ""
        let token = (root["token"] as? String) ?? ""
        var reserved = Data([0, 0, 0])
        if let arr = cfg["client_id"] as? [Int], arr.count >= 3 {
            reserved = Data([UInt8(arr[0] & 0xFF), UInt8(arr[1] & 0xFF), UInt8(arr[2] & 0xFF)])
        }

        let peers = cfg["peers"] as? [[String: Any]]
        let peer = peers?.first
        let peerPub = (peer?["public_key"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? defaultPeerPub
        let rawHost = ((peer?["endpoint"] as? [String: Any])?["host"] as? String) ?? ""
        let host: String
        let port: Int
        if rawHost.hasPrefix("["), let closeIdx = rawHost.firstIndex(of: "]") {
            host = String(rawHost[rawHost.index(after: rawHost.startIndex)..<closeIdx])
            let after = rawHost[rawHost.index(after: closeIdx)...]
            if after.hasPrefix(":"), let p = Int(after.dropFirst()) {
                port = p
            } else {
                port = VeilDefaults.warpDefaultPort
            }
        } else if let colonIdx = rawHost.lastIndex(of: ":") {
            host = String(rawHost[..<colonIdx])
            port = Int(rawHost[rawHost.index(after: colonIdx)...]) ?? VeilDefaults.warpDefaultPort
        } else {
            host = rawHost.isEmpty ? VeilDefaults.warpDefaultEndpoint : rawHost
            port = VeilDefaults.warpDefaultPort
        }

        let addrs = (cfg["interface"] as? [String: Any])?["addresses"] as? [String: Any]
        let rawV4 = (addrs?["v4"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "172.16.0.2"
        let v4 = rawV4.split(separator: "/").first.map(String.init) ?? "172.16.0.2"
        let v6 = (addrs?["v6"] as? String) ?? ""

        return WarpCredentials(
            privateKeyB64: kp.priv.base64EncodedString(),
            publicKeyB64: kp.pub.base64EncodedString(),
            clientId: clientId,
            token: token,
            reservedB64: reserved.base64EncodedString(),
            peerPublicKeyB64: peerPub,
            endpointHost: host,
            endpointPort: port,
            assignedIpv4: v4,
            assignedIpv6: v6
        )
    }

    static func fetchNearestColo() async -> String {
        var req = URLRequest(url: traceUrl)
        req.timeoutInterval = 4
        guard let (data, resp) = try? await URLSession.shared.data(for: req),
              let http = resp as? HTTPURLResponse, (200...299).contains(http.statusCode),
              let text = String(data: data, encoding: .utf8) else {
            return ""
        }
        return text.split(separator: "\n")
            .first { $0.hasPrefix("colo=") }
            .map { String($0.dropFirst(5)).trimmingCharacters(in: .whitespacesAndNewlines) } ?? ""
    }
}
