// keychain.swift: forgets the API keys an earlier Tangent kept.
//
//   tangent-sensor key clear-all          # deletes every entry Tangent stored
//
// Tangent once kept hosted models' API keys in the macOS Login Keychain. Its
// models now run on this Mac and it keeps no key, so all that is left is
// removing what was stored, which `tangent uninstall` does. It is done from
// inside the Developer-ID-signed `Tangent.app` so macOS does not ask.

import Foundation
import Security

enum KeychainStore {
    static var service: String {
        if let override = ProcessInfo.processInfo.environment["TANGENT_KEYCHAIN_SERVICE"],
           !override.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return override
        }
        return "com.ethanblackburn.tangent"
    }

    /// Deletes every Tangent entry from the Login Keychain.
    static func clearAll() throws {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecSuccess || status == errSecItemNotFound {
            return
        }
        if let msg = SecCopyErrorMessageString(status, nil) as String? {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status), userInfo: [
                NSLocalizedDescriptionKey: "Keychain clear failed (\(status)): \(msg)",
            ])
        }
        throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
}

/// Entrypoint for `tangent-sensor key clear-all`.
func runKeyCommand() -> Never {
    let args = Array(CommandLine.arguments.dropFirst(2))
    guard args == ["clear-all"] else {
        fail("usage: tangent-sensor key clear-all")
    }
    do {
        try KeychainStore.clearAll()
        exit(0)
    } catch {
        fail(error.localizedDescription)
    }
}
