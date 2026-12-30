import Foundation
import Security

struct WarpCredentials: Codable, Equatable {
    var privateKeyB64: String
    var publicKeyB64: String
    var clientId: String
    var token: String
    var reservedB64: String
    var peerPublicKeyB64: String
    var endpointHost: String
    var endpointPort: Int
    var assignedIpv4: String
    var assignedIpv6: String

    var privateKeyData: Data? { Data(base64Encoded: privateKeyB64) }
    var peerPublicKeyData: Data? { Data(base64Encoded: peerPublicKeyB64) }
    var reservedData: Data {
        guard let d = Data(base64Encoded: reservedB64), d.count >= 3 else {
            return Data([0, 0, 0])
        }
        return d.prefix(3)
    }
}

final class WarpKeychainStore {
    static let shared = WarpKeychainStore()
    private let service = "dev.shelt33r.veildns.warp"
    private let account = "credentials"

    // Shared App Group fallback so VeilDNS and VeilDNSTunnel share WARP keys
    // without requiring Team ID / keychain-access-groups entitlements.
    private var sharedFileUrl: URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: VeilDefaults.appGroupId)?
            .appendingPathComponent("warp_creds.json")
    }

    func load() -> WarpCredentials? {
        // 1. Prefer local Keychain entry (encrypted, this device only)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data,
           let creds = try? JSONDecoder().decode(WarpCredentials.self, from: data) {
            return creds
        }

        // 2. Fallback to App Group container (hardware Data Protection encrypted)
        if let url = sharedFileUrl,
           let data = try? Data(contentsOf: url),
           let creds = try? JSONDecoder().decode(WarpCredentials.self, from: data) {
            return creds
        }
        return nil
    }

    @discardableResult
    func save(_ creds: WarpCredentials) -> Bool {
        guard let data = try? JSONEncoder().encode(creds) else { return false }
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(baseQuery as CFDictionary)
        var addQuery = baseQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let kcOk = SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess

        var groupOk = false
        if let url = sharedFileUrl {
            do {
                try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                var rv = URLResourceValues()
                rv.isExcludedFromBackup = true
                var mutableUrl = url
                try? mutableUrl.setResourceValues(rv)
                groupOk = true
            } catch {
                groupOk = false
            }
        }
        return kcOk || groupOk
    }

    func clear() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
        if let url = sharedFileUrl {
            try? FileManager.default.removeItem(at: url)
        }
    }
}
