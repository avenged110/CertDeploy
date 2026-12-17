// MARK: - Backup.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import CommonCrypto
import CryptoKit
import Foundation

/// One passphrase-encrypted file holding settings, inventory and every keychain secret.
/// Format: "CDBACKUP1" | salt (16) | rounds (UInt32 BE) | AES-256-GCM sealed box (nonce|ciphertext|tag).
/// The key comes from PBKDF2-HMAC-SHA256 over the passphrase.
nonisolated enum Backup {
    static let magic = Array("CDBACKUP1".utf8)
    static let rounds: UInt32 = 600_000
    /// A file can ask for more rounds (future-proofing), but never an absurd number that would hang the app.
    static let acceptedRounds: ClosedRange<UInt32> = 100_000...20_000_000
    static let minimumPassphraseLength = 12

    struct Payload: Codable, Sendable {
        var version = 1
        var createdAt = Date()
        var state: AppState
        /// Keychain account name -> secret bytes.
        var secrets: [String: Data]
    }

    static func deriveKey(_ passphrase: String, salt: [UInt8], rounds: UInt32) throws -> SymmetricKey {
        var key = [UInt8](repeating: 0, count: 32)
        // CommonCrypto takes C pointers. Swift passes each argument as a pointer that's valid for
        // the whole call: the passphrase as its UTF-8 bytes, the salt and key as their storage.
        let status = unsafe CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), passphrase, passphrase.utf8.count,
                                                 salt, salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                                                 rounds, &key, key.count)
        // Unchecked, a failure would leave the key all zeros and encrypt the backup with it.
        guard status == kCCSuccess else { throw AppError.rejected("The backup key couldn't be made from the passphrase (code \(status)).") }
        return SymmetricKey(data: key)
    }

    static func encrypt(_ payload: Payload, passphrase: String) throws -> Data {
        guard passphrase.count >= minimumPassphraseLength else {
            throw AppError.rejected("Use a passphrase of at least \(minimumPassphraseLength) characters. The backup holds your CA's private key.")
        }
        let salt = SecureRandom.bytes(16)
        let plain = try JSONEncoder().encode(payload)
        let header = Data(magic + salt + bigEndianBytes(rounds))
        // The header is authenticated too, so no part of the file can be changed undetected.
        let box = try AES.GCM.seal(plain, using: try deriveKey(passphrase, salt: salt, rounds: rounds), authenticating: header)
        guard let sealed = box.combined else { throw AppError.rejected("The backup couldn't be encrypted.") }
        return header + sealed
    }

    static func decrypt(_ data: Data, passphrase: String) throws -> Payload {
        let b = [UInt8](data)
        guard b.count > magic.count + 20, Array(b.prefix(magic.count)) == magic else {
            throw AppError.rejected("That file isn't a CertDeploy backup.")
        }
        let salt = Array(b[magic.count..<(magic.count + 16)])
        let rb = b[(magic.count + 16)..<(magic.count + 20)]
        let r = rb.reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        guard acceptedRounds.contains(r) else { throw AppError.rejected("That backup file is damaged.") }
        let plain: Data
        do {
            let header = Data(b[0..<(magic.count + 20)])
            let box = try AES.GCM.SealedBox(combined: Data(b[(magic.count + 20)...]))
            plain = try AES.GCM.open(box, using: try deriveKey(passphrase, salt: salt, rounds: r), authenticating: header)
        } catch {
            throw AppError.rejected("Wrong passphrase, or the backup file is damaged.")
        }
        // It opened, so the passphrase is right and the file is intact: only its contents can be unfamiliar.
        do { return try JSONDecoder().decode(Payload.self, from: plain) } catch {
            throw AppError.rejected("The passphrase is right, but this version of the application can't read the backup. Restore it with the version that made it, or a newer one.")
        }
    }

    /// The four bytes of `value`, most significant first.
    static func bigEndianBytes(_ value: UInt32) -> [UInt8] {
        [UInt8(truncatingIfNeeded: value >> 24), UInt8(truncatingIfNeeded: value >> 16),
         UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)]
    }

    /// Every keychain account this state refers to.
    static func accounts(for state: AppState) -> [String] {
        var a = [Keychain.Account.caPrivateKey, Keychain.Account.signingP12, Keychain.Account.signingP12Password]
        for d in state.devices {
            a += [Keychain.Account.deviceP12(d.id), Keychain.Account.deviceP12Password(d.id), Keychain.Account.peapPassword(d.id)]
        }
        return a
    }

    /// What this payload's state needs but its secrets lack, in words: a backup without them
    /// couldn't issue certificates or rebuild profiles once restored.
    static func missingSecrets(in payload: Payload) -> [String] {
        func lacks(_ accounts: String...) -> Bool { accounts.contains { payload.secrets[$0] == nil } }
        var out: [String] = []
        if payload.state.caCertificateDER != nil, lacks(Keychain.Account.caPrivateKey) { out.append("the CA's private key") }
        if payload.state.signingCertificateDER != nil, lacks(Keychain.Account.signingP12, Keychain.Account.signingP12Password) {
            out.append("the profile-signing certificate")
        }
        for d in payload.state.devices {
            if d.mode == .peap ? lacks(Keychain.Account.peapPassword(d.id))
                : lacks(Keychain.Account.deviceP12(d.id), Keychain.Account.deviceP12Password(d.id)) {
                out.append(d.mode == .peap ? "the PEAP password of \"\(d.name)\"" : "the certificate of \"\(d.name)\"")
            }
        }
        return out
    }
}
