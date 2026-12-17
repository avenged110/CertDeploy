// MARK: - Keychain.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import Security
import Synchronization
import System

nonisolated extension Data {
    /// Writes the file readable by this user only (0600). Profiles and backups hold secrets.
    /// The file is created with those permissions next to the target, then renamed over it,
    /// so it's never readable by others, even briefly, and a failed write leaves the old file.
    func writePrivately(to url: URL) throws {
        let temp = url.deletingLastPathComponent()
            .appendingPathComponent(".certdeploy-\(UUID().uuidString).tmp")
        let fd: FileDescriptor
        do {
            fd = try FileDescriptor.open(FilePath(temp.path), .writeOnly,
                                         options: [.create, .exclusiveCreate], permissions: [.ownerReadWrite])
        } catch {
            throw CocoaError(.fileWriteNoPermission, userInfo: [NSFilePathErrorKey: url.path])
        }
        do {
            try fd.closeAfter { _ = try fd.writeAll(self) }
            // rename(2) replaces the target in one step; Foundation's replaceItemAt would carry
            // the old file's permissions over to the new one. Both paths are Swift strings that
            // live for the whole call, so the C string pointers made from them stay valid.
            guard unsafe rename(temp.path, url.path) == 0 else {
                throw CocoaError(.fileWriteUnknown, userInfo: [NSFilePathErrorKey: url.path])
            }
        } catch {
            try? FileManager.default.removeItem(at: temp)
            throw error
        }
    }
}

nonisolated extension URL {
    /// Reads the file, refusing one larger than `limit` bytes instead of loading it whole.
    /// Everything the application opens (keys, certificates, profiles, backups) is far smaller,
    /// so a huge file is a wrong pick, and loading it would stall or exhaust memory.
    func readSmallFile(limit: Int = 10_000_000) throws -> Data {
        let handle = try FileHandle(forReadingFrom: self)
        defer { try? handle.close() }
        // At most one byte past the limit is read, whatever size the file claims to be.
        let data = try handle.read(upToCount: limit + 1) ?? Data()
        guard data.count <= limit else {
            throw AppError.rejected("\"\(lastPathComponent)\" is larger than \(limit / 1_000_000) MB, far larger than any certificate, key, profile, or backup. Choose the right file.")
        }
        return data
    }
}

/// Every secret lives in one generic-password item in the login keychain: a property list of
/// account name -> bytes. One item means one keychain authorization (one "Always Allow") per
/// build, instead of one per secret, and changing several secrets is a single write, so they
/// change together or not at all.
/// (The data-protection keychain needs a paid developer team, so it's not used.)
nonisolated enum Keychain {
    /// Behind a lock: the tests switch it while keychain calls can run on other threads.
    private static let serviceName = Mutex("app.CertDeploy")
    static var service: String {
        get { serviceName.withLock { $0 } }
        set { serviceName.withLock { $0 = newValue } }
    }
    /// The one item's account name.
    static let vaultAccount = "secrets"
    /// Held through each read-change-write, so two changes can't overwrite each other.
    private static let writeLock = Mutex(())

    /// The names secrets are kept under inside the item.
    enum Account {
        static let caPrivateKey = "ca-private-key"
        static let signingP12 = "signing-identity-p12"
        static let signingP12Password = "signing-identity-p12-password"
        static func deviceP12Password(_ id: UUID) -> String { "device-p12-password.\(id.uuidString)" }
        static func deviceP12(_ id: UUID) -> String { "device-p12.\(id.uuidString)" }
        static func peapPassword(_ id: UUID) -> String { "device-peap-password.\(id.uuidString)" }
    }

    // MARK: Reading

    /// Every secret, from one keychain read. Empty when there are none yet.
    static func all() throws -> [String: Data] {
        let query: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service,
                                      kSecAttrAccount: vaultAccount, kSecReturnData: true, kSecMatchLimit: kSecMatchLimitOne]
        var out: CFTypeRef?
        // The result comes back through a pointer to `out`, a local that outlives the call.
        let status = unsafe SecItemCopyMatching(query as CFDictionary, &out)
        if status == errSecItemNotFound { return [:] }
        guard status == errSecSuccess, let data = out as? Data else { throw AppError.keychain(status) }
        // The decoder reads the same binary property list without PropertyListSerialization's
        // format out-pointer, and fails just the same on anything that isn't name -> bytes.
        guard let vault = try? PropertyListDecoder().decode([String: Data].self, from: data) else {
            throw AppError.rejected("The application's keychain item (\"CertDeploy: \(vaultAccount)\") is damaged. Delete it in Keychain Access, then restore your latest backup (Settings > Backup and Restore).")
        }
        return vault
    }

    static func data(_ account: String) throws -> Data? { try all()[account] }

    static func string(_ account: String) throws -> String? {
        try data(account).map { String(decoding: $0, as: UTF8.self) }
    }

    // MARK: Changing

    /// Changes any number of secrets with one read and one write. Nothing is written if `change`
    /// throws or changes nothing.
    static func update<T>(_ change: (inout [String: Data]) throws -> T) throws -> T {
        try writeLock.withLock { _ in
            let current = try all()
            var vault = current
            let result = try change(&vault)
            if vault != current { try write(vault) }
            return result
        }
    }

    static func set(_ data: Data, account: String) throws { try update { $0[account] = data } }
    static func set(_ string: String, account: String) throws { try set(Data(string.utf8), account: account) }
    static func delete(_ accounts: String...) throws { try update { v in accounts.forEach { v[$0] = nil } } }

    private static func write(_ vault: [String: Data]) throws {
        let query: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: vaultAccount]
        if vault.isEmpty {
            let status = SecItemDelete(query as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw AppError.keychain(status) }
            return
        }
        let data = try PropertyListSerialization.data(fromPropertyList: vault, format: .binary, options: 0)
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData: data] as CFDictionary)
        if status == errSecItemNotFound {
            var add = query
            add[kSecValueData] = data
            add[kSecAttrLabel] = "CertDeploy: \(vaultAccount)"
            let s = SecItemAdd(add as CFDictionary, nil)
            guard s == errSecSuccess else { throw AppError.keychain(s) }
        } else if status != errSecSuccess {
            throw AppError.keychain(status)
        }
    }
}
