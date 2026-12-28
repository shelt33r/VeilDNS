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

    func load() -> WarpCredentials? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else { return nil }
        return try? JSONDecoder().decode(WarpCredentials.self, from: data)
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
        return SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
    }

    func clear() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
    }
}
