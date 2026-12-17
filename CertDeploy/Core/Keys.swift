// MARK: - Keys.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import Security

nonisolated enum PEM {
    static func encode(_ der: Data, label: String) -> String {
        let b64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN \(label)-----\n\(b64)\n-----END \(label)-----\n"
    }

    /// Every PEM block in `text`, in order.
    static func blocks(in text: String) -> [(label: String, der: Data)] {
        var out: [(String, Data)] = []
        let lines = text.components(separatedBy: .newlines)
        var label: String?
        var body = ""
        for raw in lines {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("-----BEGIN "), line.hasSuffix("-----") {
                label = String(line.dropFirst(11).dropLast(5)); body = ""
            } else if line.hasPrefix("-----END "), let l = label {
                if let d = Data(base64Encoded: body) { out.append((l, d)) }
                label = nil
            } else if label != nil, !line.contains(":") {
                body += line
            }
        }
        return out
    }

    static func certificates(in text: String) -> [Data] {
        blocks(in: text).filter { $0.label == "CERTIFICATE" || $0.label == "X509 CERTIFICATE" }.map(\.der)
    }
}

/// Random bytes for passwords, salts and serial numbers.
///
/// The system generator is the operating system's cryptographically secure source (on Apple
/// platforms, `arc4random_buf`, seeded by the kernel). Unlike `SecRandomCopyBytes` it needs no
/// pointers and can't fail: there's no error path that could leave the bytes zero.
nonisolated enum SecureRandom {
    static func bytes(_ count: Int) -> [UInt8] {
        var generator = SystemRandomNumberGenerator()
        return (0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
    }
}

nonisolated enum KeyType: String, Codable, CaseIterable, Identifiable, Sendable {
    case rsa2048, rsa3072, rsa4096, ecP256
    var id: String { rawValue }
    var label: String {
        switch self {
        case .rsa2048: "RSA 2048 (most compatible)"
        case .rsa3072: "RSA 3072"
        case .rsa4096: "RSA 4096"
        case .ecP256: "ECDSA P-256"
        }
    }
}

nonisolated enum SignatureHash: String, Codable, CaseIterable, Identifiable, Sendable {
    case sha256, sha384, sha512
    var id: String { rawValue }
    var label: String {
        switch self {
        case .sha256: "SHA-256"
        case .sha384: "SHA-384"
        case .sha512: "SHA-512"
        }
    }
}

nonisolated enum KeyTools {
    /// A fresh private key that lives only in memory (never in the keychain).
    static func generate(_ type: KeyType) throws -> SecKey {
        let attrs: [CFString: Any]
        switch type {
        case .rsa2048, .rsa3072, .rsa4096:
            let bits = type == .rsa2048 ? 2048 : type == .rsa3072 ? 3072 : 4096
            attrs = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: bits, kSecAttrIsPermanent: false]
        case .ecP256:
            attrs = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256, kSecAttrIsPermanent: false]
        }
        var error: Unmanaged<CFError>?
        // On failure the Security framework hands back a retained error (its "Create" rule),
        // which takeRetainedValue() takes ownership of, so it's released exactly once.
        guard let key = unsafe SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            throw AppError.keyGenerationFailed(unsafe error?.takeRetainedValue().localizedDescription ?? "unknown")
        }
        return key
    }

    /// PEM text openssl understands: PKCS#1 for RSA, SEC1 for EC.
    static func privateKeyPEM(_ key: SecKey) throws -> String {
        // No error object is asked for: its details wouldn't be shown, and one left unreleased would leak.
        guard let raw = SecKeyCopyExternalRepresentation(key, nil) as Data? else { throw AppError.keyExportFailed }
        if X509Builder.keyIsEC(key) {
            // X9.63: 04 || X || Y || D
            let bytes = [UInt8](raw)
            guard bytes.count >= 4, bytes[0] == 0x04, (bytes.count - 1) % 3 == 0 else { throw AppError.keyExportFailed }
            let n = (bytes.count - 1) / 3
            let pub = Array(bytes[0..<(1 + 2 * n)])
            let d = Array(bytes[(1 + 2 * n)...])
            let curve = n == 66 ? OID.secp521r1 : n == 48 ? OID.secp384r1 : OID.prime256v1
            let sec1 = DER.sequence([DER.integer(1), DER.octetString(d),
                                     DER.explicit(0, DER.oid(curve)), DER.explicit(1, DER.bitString(pub))])
            return PEM.encode(Data(sec1), label: "EC PRIVATE KEY")
        }
        return PEM.encode(raw, label: "RSA PRIVATE KEY")
    }

    static func publicKey(of key: SecKey) throws -> SecKey {
        guard let pub = SecKeyCopyPublicKey(key) else { throw AppError.keyExportFailed }
        return pub
    }

    /// Reads a PEM private key into memory. Unencrypted PKCS#1 ("RSA PRIVATE KEY"), PKCS#8 ("PRIVATE KEY")
    /// and SEC1 ("EC PRIVATE KEY") are parsed directly; encrypted keys go through the Security framework.
    static func importPrivateKey(pem: String, passphrase: String? = nil) throws -> SecKey {
        guard let block = PEM.blocks(in: pem).first(where: { $0.label.hasSuffix("PRIVATE KEY") }) else { throw AppError.badKey }
        if pem.contains("ENCRYPTED") { return try importEncrypted(pem: pem, passphrase: passphrase) }
        let der = [UInt8](block.der)
        switch block.label {
        case "RSA PRIVATE KEY": return try makeKey(rsaPKCS1: der)
        case "EC PRIVATE KEY": return try makeKey(sec1: der, curveOID: nil)
        case "PRIVATE KEY":
            let parts = try DER.parse(der).0.children()
            guard parts.count >= 3, let alg = try parts[1].children().first?.oidString, parts[2].tag == 0x04 else { throw AppError.badKey }
            if alg == OID.rsaEncryption { return try makeKey(rsaPKCS1: parts[2].content) }
            if alg == OID.ecPublicKey { return try makeKey(sec1: parts[2].content, curveOID: try parts[1].children().dropFirst().first?.oidString) }
            throw AppError.badKey
        default: throw AppError.badKey
        }
    }

    private static func makeKey(rsaPKCS1 der: [UInt8]) throws -> SecKey {
        let attrs: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate]
        guard let key = SecKeyCreateWithData(Data(der) as CFData, attrs as CFDictionary, nil) else { throw AppError.badKey }
        return key
    }

    private static func makeKey(sec1 der: [UInt8], curveOID: String?) throws -> SecKey {
        let parts = try DER.parse(der).0.children()
        guard parts.count >= 2, parts[1].tag == 0x04 else { throw AppError.badKey }
        guard let pubWrapper = parts.first(where: { $0.tag == 0xA1 }), let bits = try pubWrapper.children().first else {
            throw AppError.badKey // the public key is needed and pfSense/openssl always include it
        }
        let pub = Array(bits.content.dropFirst())
        // A named curve must be one Apple devices support. A key that spells its curve out
        // instead of naming it (some openssl builds) is sized by its public point, 04 || X || Y.
        let named = try curveOID ?? parts.first { $0.tag == 0xA0 }?.children().first?.oidString
        let sizes = [OID.prime256v1: 32, OID.secp384r1: 48, OID.secp521r1: 66]
        let size: Int
        if let named {
            guard let s = sizes[named] else {
                throw AppError.rejected("This key uses an elliptic curve Apple devices don't support. In pfSense, use a CA with an RSA key or an ECDSA key on prime256v1, secp384r1, or secp521r1.")
            }
            size = s
        } else {
            size = (pub.count - 1) / 2
            guard sizes.values.contains(size) else { throw AppError.badKey }
        }
        let d = [UInt8](repeating: 0, count: max(0, size - parts[1].content.count)) + parts[1].content
        let attrs: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass: kSecAttrKeyClassPrivate]
        guard let key = SecKeyCreateWithData(Data(pub + d) as CFData, attrs as CFDictionary, nil) else { throw AppError.badKey }
        return key
    }

    /// Encrypted PEM: decrypt with the Security framework, then copy into an extractable in-memory key.
    private static func importEncrypted(pem: String, passphrase: String?) throws -> SecKey {
        guard let passphrase, !passphrase.isEmpty else { throw AppError.keyNeedsPassphrase }
        let unreadable = AppError.rejected("This encrypted key can't be read here: The passphrase is wrong, or macOS doesn't support the key's encryption. If the passphrase is right, remove it in Terminal with: openssl pkey -in ca.key -out ca-plain.key — then import ca-plain.key and delete both files afterward.")
        var format = SecExternalFormat.formatUnknown
        var type = SecExternalItemType.itemTypePrivateKey
        // The only API that decrypts a PEM key takes its passphrase as an unretained reference in
        // a C struct. withExtendedLifetime keeps the string alive until SecItemImport returns, and
        // nothing keeps `params` past that.
        let cfPassphrase = passphrase as CFString
        var params = unsafe SecItemImportExportKeyParameters()
        unsafe params.version = UInt32(SEC_KEY_IMPORT_EXPORT_PARAMS_VERSION)
        unsafe params.passphrase = Unmanaged.passUnretained(cfPassphrase as AnyObject)
        var items: CFArray?
        let status = withExtendedLifetime(cfPassphrase) {
            unsafe SecItemImport(Data(pem.utf8) as CFData, nil, &format, &type, [], &params, nil, &items)
        }
        guard status == errSecSuccess, let first = (items as? [AnyObject])?.first, CFGetTypeID(first) == SecKeyGetTypeID() else {
            // macOS gives the same error for a wrong passphrase as for encryption it can't read,
            // which includes what OpenSSL uses by default.
            throw status == errSecPassphraseRequired || status == errSecAuthFailed ? AppError.keyNeedsPassphrase : unreadable
        }
        let key = first as! SecKey
        guard SecKeyCopyExternalRepresentation(key, nil) != nil else {
            throw unreadable
        }
        return key
    }

    /// True when `privateKey` belongs to the certificate's public key.
    ///
    /// Comparing public keys alone isn't enough: an EC key file carries its public point next to
    /// the private scalar, and the Security framework takes that point as given. So the key also
    /// has to sign a test message that the certificate's own public key verifies.
    static func key(_ privateKey: SecKey, matches cert: CertificateInfo) -> Bool {
        let isEC = X509Builder.keyIsEC(privateKey)
        // The certificate's key is made from its raw bits rather than with SecCertificateCopyKey,
        // which can't read a certificate whose curve is spelled out instead of named.
        let certKeyAttributes: [CFString: Any] = [kSecAttrKeyType: isEC ? kSecAttrKeyTypeECSECPrimeRandom : kSecAttrKeyTypeRSA,
                                                  kSecAttrKeyClass: kSecAttrKeyClassPublic]
        guard let pub = SecKeyCopyPublicKey(privateKey),
              let raw = SecKeyCopyExternalRepresentation(pub, nil) as Data?,
              [UInt8](raw) == cert.publicKeyBits,
              let certKey = SecKeyCreateWithData(Data(cert.publicKeyBits) as CFData, certKeyAttributes as CFDictionary, nil) else { return false }
        let algorithm: SecKeyAlgorithm = isEC ? .ecdsaSignatureMessageX962SHA256 : .rsaSignatureMessagePKCS1v15SHA256
        let message = Data(SecureRandom.bytes(32)) as CFData
        // No error objects are asked for: the answer is only yes or no, and one left unreleased would leak.
        guard let signature = SecKeyCreateSignature(privateKey, algorithm, message, nil) else { return false }
        return SecKeyVerifySignature(certKey, algorithm, message, signature, nil)
    }

    /// Random password made of letters and digits only (nothing that needs escaping anywhere).
    /// Each character is drawn uniformly from the system's secure generator (see `SecureRandom`).
    static func randomPassword(length: Int = 24) -> String {
        let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789")
        var generator = SystemRandomNumberGenerator()
        return String((0..<length).map { _ in alphabet[Int.random(in: alphabet.indices, using: &generator)] })
    }
}
