// MARK: - X509.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import CryptoKit
import Foundation
import Security

/// The parts of an X.509 certificate this app reads.
nonisolated struct CertificateInfo: Sendable {
    let der: Data
    let serialHex: String
    let signatureAlgorithmOID: String
    let issuerRaw: [UInt8]
    let subjectRaw: [UInt8]
    let issuerCommonName: String?
    let subjectCommonName: String?
    let notBefore: Date
    let notAfter: Date
    let publicKeyBits: [UInt8]
    let isCA: Bool
    let keyUsageBits: UInt16?
    let extendedKeyUsages: [String]
    let dnsNames: [String]
    /// The names an Apple device matches against a profile's trusted server names: the DNS
    /// Subject Alternative Names, or the Common Name when there are none.
    var serverNames: [String] {
        if !dnsNames.isEmpty { return dnsNames }
        return subjectCommonName.map { [$0] } ?? []
    }
    let subjectKeyId: [UInt8]?
    let authorityKeyId: [UInt8]?

    /// A hexadecimal serial number (as in `serialHex`) in decimal, the form pfSense's
    /// "Revoke by Serial" field takes.
    static func decimal(fromHex hex: String) -> String {
        var digits: [UInt8] = [0] // little-endian base-10 digits
        for c in hex {
            guard let v = c.hexDigitValue else { continue }
            var carry = v
            for k in digits.indices {
                let x = Int(digits[k]) * 16 + carry
                digits[k] = UInt8(x % 10); carry = x / 10
            }
            while carry > 0 { digits.append(UInt8(carry % 10)); carry /= 10 }
        }
        while digits.count > 1, digits.last == 0 { digits.removeLast() }
        return digits.reversed().map(String.init).joined()
    }

    init(der: Data) throws {
        self.der = der
        let cert = try DER.parse(der)
        let parts = try cert.children()
        guard parts.count == 3 else { throw AppError.badCertificate }
        var tbs = try parts[0].children()
        if let first = tbs.first, first.tag == 0xA0 { tbs.removeFirst() }
        guard tbs.count >= 6 else { throw AppError.badCertificate }
        serialHex = Hex.string(tbs[0].content)
        signatureAlgorithmOID = (try parts[1].children().first?.oidString) ?? "?"
        issuerRaw = tbs[2].raw
        subjectRaw = tbs[4].raw
        let validity = try tbs[3].children()
        guard validity.count == 2, let nb = DER.parseTime(validity[0]), let na = DER.parseTime(validity[1]) else { throw AppError.badCertificate }
        notBefore = nb; notAfter = na
        let spkiParts = try tbs[5].children()
        publicKeyBits = spkiParts.count == 2 ? Array(spkiParts[1].content.dropFirst()) : []
        subjectCommonName = try CertificateInfo.nameFields(tbs[4]).first { $0.oid == OID.commonName }?.value
        issuerCommonName = try CertificateInfo.nameFields(tbs[2]).first { $0.oid == OID.commonName }?.value

        var isCA = false, ku: UInt16?, eku: [String] = [], dns: [String] = [], ski: [UInt8]?, aki: [UInt8]?
        if let extWrapper = tbs.first(where: { $0.tag == 0xA3 }), let extSeq = try extWrapper.children().first {
            for ext in try extSeq.children() {
                let f = try ext.children()
                guard let oid = f.first?.oidString, let value = f.last, value.tag == 0x04 else { continue }
                let inner = try DER.parse(value.content).0
                switch oid {
                case OID.basicConstraints:
                    isCA = try inner.children().first.map { $0.tag == 0x01 && $0.content.first == 0xFF } ?? false
                case OID.keyUsage:
                    let c = inner.content
                    if c.count >= 2 { ku = UInt16(c[1]) << 8 | (c.count > 2 ? UInt16(c[2]) : 0) }
                case OID.extKeyUsage:
                    eku = try inner.children().compactMap(\.oidString)
                case OID.subjectAltName:
                    dns = try inner.children().filter { $0.tag == 0x82 }.map { String(decoding: $0.content, as: UTF8.self) }
                case OID.subjectKeyId:
                    ski = inner.content
                case OID.authorityKeyId:
                    aki = try inner.children().first { $0.tag == 0x80 }?.content
                default: break
                }
            }
        }
        self.isCA = isCA; keyUsageBits = ku; extendedKeyUsages = eku; dnsNames = dns; subjectKeyId = ski; authorityKeyId = aki
    }

    private static func nameFields(_ name: DER.Node) throws -> [(oid: String, value: String)] {
        var out: [(String, String)] = []
        for rdn in try name.children() {
            for atv in try rdn.children() {
                let p = try atv.children()
                if p.count == 2, let o = p[0].oidString, let v = p[1].stringValue { out.append((o, v)) }
            }
        }
        return out
    }

    /// True when `date` (now, by default) is within the certificate's validity period.
    func isCurrent(_ date: Date = Date()) -> Bool { notBefore <= date && date < notAfter }

    var sha256Fingerprint: String {
        Hex.string(SHA256.hash(data: der), separator: ":")
    }

    var sha1OfPublicKey: [UInt8] { Array(Insecure.SHA1.hash(data: publicKeyBits)) }

    var signatureHashName: String {
        switch signatureAlgorithmOID {
        case OID.sha256WithRSA, OID.ecdsaSHA256: return "SHA-256"
        case OID.sha384WithRSA, OID.ecdsaSHA384: return "SHA-384"
        case OID.sha512WithRSA, OID.ecdsaSHA512: return "SHA-512"
        case OID.sha1WithRSA: return "SHA-1"
        default: return "Unknown (\(signatureAlgorithmOID))"
        }
    }

    var secCertificate: SecCertificate? { SecCertificateCreateWithData(nil, der as CFData) }

    var pem: String { PEM.encode(der, label: "CERTIFICATE") }
}

/// What kind of certificate to issue.
nonisolated enum CertificatePurpose: Sendable {
    case certificateAuthority
    case wifiClient
    case profileSigning
    case server(dnsNames: [String])
}

nonisolated enum X509Builder {
    struct Subject: Sendable {
        var commonName: String
        var organization: String? = nil
        var organizationalUnit: String? = nil
        var email: String? = nil

        func encoded() -> [UInt8] {
            var rdns: [[UInt8]] = []
            func add(_ oid: String, _ value: String?, ia5: Bool = false) {
                guard let value, !value.isEmpty else { return }
                // IA5 is ASCII only; an address with other letters goes in as UTF-8.
                let ia5 = ia5 && value.utf8.allSatisfy { $0 < 0x80 }
                rdns.append(DER.set([DER.sequence([DER.oid(oid), ia5 ? DER.ia5String(value) : DER.utf8String(value)])]))
            }
            add(OID.organization, organization)
            add(OID.organizationalUnit, organizationalUnit)
            add(OID.email, email, ia5: true)
            add(OID.commonName, commonName)
            return DER.sequence(rdns)
        }
    }

    /// Issues a certificate for `publicKey`, signed by `issuerKey`.
    /// For a self-signed certificate pass `issuer: nil`.
    static func issue(subject: Subject,
                      publicKey: SecKey,
                      purpose: CertificatePurpose,
                      validFrom: Date = Date().addingTimeInterval(-300),
                      validDays: Int,
                      hash: SignatureHash,
                      issuer: CertificateInfo?,
                      issuerKey: SecKey) throws -> CertificateInfo {
        let spki = try subjectPublicKeyInfo(publicKey)
        let pubBits = Array(try DER.parse(spki).0.children()[1].content.dropFirst())
        let ski = Array(Insecure.SHA1.hash(data: pubBits))
        let subjectName = subject.encoded()
        let issuerName = issuer?.subjectRaw ?? subjectName
        let aki = issuer.map { $0.subjectKeyId ?? $0.sha1OfPublicKey } ?? ski
        let (sigAlgID, secAlg) = try signatureAlgorithm(for: issuerKey, hash: hash)

        // 63 random bits: positive, and small enough for pfSense's "Revoke by Serial" field,
        // which refuses serials larger than a signed 64-bit integer.
        var serial = SecureRandom.bytes(8)
        serial[0] &= 0x7F
        if serial[0] == 0 { serial[0] = 0x01 }

        let isEC = keyIsEC(publicKey)
        var exts: [[UInt8]] = []
        func ext(_ oid: String, critical: Bool, _ value: [UInt8]) {
            exts.append(DER.sequence([DER.oid(oid)] + (critical ? [DER.boolean(true)] : []) + [DER.octetString(value)]))
        }
        switch purpose {
        case .certificateAuthority:
            ext(OID.basicConstraints, critical: true, DER.sequence([DER.boolean(true)]))
            // keyCertSign (bit 5) + cRLSign (bit 6) + digitalSignature (bit 0)
            ext(OID.keyUsage, critical: true, DER.bitString([0x86], unusedBits: 1))
        case .wifiClient:
            ext(OID.basicConstraints, critical: true, DER.sequence([]))
            // digitalSignature, plus keyEncipherment for RSA keys.
            ext(OID.keyUsage, critical: true, isEC ? DER.bitString([0x80], unusedBits: 7) : DER.bitString([0xA0], unusedBits: 5))
            ext(OID.extKeyUsage, critical: false, DER.sequence([DER.oid(OID.clientAuth)]))
        case .profileSigning:
            ext(OID.basicConstraints, critical: true, DER.sequence([]))
            ext(OID.keyUsage, critical: true, DER.bitString([0x80], unusedBits: 7))
            ext(OID.extKeyUsage, critical: false, DER.sequence([DER.oid(OID.codeSigning)]))
        case .server(let names):
            ext(OID.basicConstraints, critical: true, DER.sequence([]))
            ext(OID.keyUsage, critical: true, isEC ? DER.bitString([0x80], unusedBits: 7) : DER.bitString([0xA0], unusedBits: 5))
            ext(OID.extKeyUsage, critical: false, DER.sequence([DER.oid(OID.serverAuth)]))
            if !names.isEmpty {
                ext(OID.subjectAltName, critical: false, DER.sequence(names.map { DER.implicitPrimitive(2, Array($0.utf8)) }))
            }
        }
        ext(OID.subjectKeyId, critical: false, DER.octetString(ski))
        ext(OID.authorityKeyId, critical: false, DER.sequence([DER.implicitPrimitive(0, aki)]))

        guard (1...36_500).contains(validDays),
              var notAfter = Calendar(identifier: .gregorian).date(byAdding: .day, value: validDays, to: validFrom) else {
            throw AppError.rejected("A certificate lifetime of \(validDays) days isn't possible. Set the lifetime in Settings.")
        }
        // A certificate can't outlive the CA that signed it (the chain would fail from that date on).
        if let issuer, issuer.notAfter < notAfter { notAfter = issuer.notAfter }
        let tbs = DER.sequence([
            DER.explicit(0, DER.integer(2)),
            DER.integer(serial),
            sigAlgID,
            issuerName,
            DER.sequence([DER.time(validFrom), DER.time(notAfter)]),
            subjectName,
            spki,
            DER.explicit(3, DER.sequence(exts)),
        ])
        var error: Unmanaged<CFError>?
        // A failure hands back a retained error (the "Create" rule); takeRetainedValue() releases it once.
        guard let sig = unsafe SecKeyCreateSignature(issuerKey, secAlg, Data(tbs) as CFData, &error) as Data? else {
            throw AppError.signingFailed(unsafe error?.takeRetainedValue().localizedDescription ?? "unknown")
        }
        let cert = DER.sequence([tbs, sigAlgID, DER.bitString([UInt8](sig))])
        return try CertificateInfo(der: Data(cert))
    }

    static func keyIsEC(_ key: SecKey) -> Bool {
        let attrs = SecKeyCopyAttributes(key) as? [CFString: Any]
        return (attrs?[kSecAttrKeyType] as? String) == (kSecAttrKeyTypeECSECPrimeRandom as String)
    }

    static func keySizeInBits(_ key: SecKey) -> Int {
        let attrs = SecKeyCopyAttributes(key) as? [CFString: Any]
        return (attrs?[kSecAttrKeySizeInBits] as? Int) ?? 0
    }

    static func signatureAlgorithm(for key: SecKey, hash: SignatureHash) throws -> ([UInt8], SecKeyAlgorithm) {
        if keyIsEC(key) {
            switch hash {
            case .sha256: return (DER.sequence([DER.oid(OID.ecdsaSHA256)]), .ecdsaSignatureMessageX962SHA256)
            case .sha384: return (DER.sequence([DER.oid(OID.ecdsaSHA384)]), .ecdsaSignatureMessageX962SHA384)
            case .sha512: return (DER.sequence([DER.oid(OID.ecdsaSHA512)]), .ecdsaSignatureMessageX962SHA512)
            }
        } else {
            switch hash {
            case .sha256: return (DER.sequence([DER.oid(OID.sha256WithRSA), DER.null()]), .rsaSignatureMessagePKCS1v15SHA256)
            case .sha384: return (DER.sequence([DER.oid(OID.sha384WithRSA), DER.null()]), .rsaSignatureMessagePKCS1v15SHA384)
            case .sha512: return (DER.sequence([DER.oid(OID.sha512WithRSA), DER.null()]), .rsaSignatureMessagePKCS1v15SHA512)
            }
        }
    }

    static func subjectPublicKeyInfo(_ publicKey: SecKey) throws -> [UInt8] {
        // No error object is asked for: its details wouldn't be shown, and one left unreleased would leak.
        guard let raw = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            throw AppError.keyExportFailed
        }
        if keyIsEC(publicKey) {
            let bits = keySizeInBits(publicKey)
            let curve = bits == 521 ? OID.secp521r1 : bits == 384 ? OID.secp384r1 : OID.prime256v1
            return DER.sequence([DER.sequence([DER.oid(OID.ecPublicKey), DER.oid(curve)]), DER.bitString([UInt8](raw))])
        }
        return DER.sequence([DER.sequence([DER.oid(OID.rsaEncryption), DER.null()]), DER.bitString([UInt8](raw))])
    }
}
