// MARK: - PKI.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import Security

/// Certificate-authority operations. Everything here is synchronous and runs off the main thread.
nonisolated enum PKI {
    struct CA: @unchecked Sendable {
        let certificate: CertificateInfo
        let key: SecKey
    }

    struct IssuedIdentity: Sendable {
        let certificate: CertificateInfo
        let p12: Data
        let password: String
    }

    static func validateCA(certPEM: String, keyPEM: String, passphrase: String?) throws -> CA {
        guard let der = PEM.certificates(in: certPEM).first else { throw AppError.badCertificate }
        let info = try CertificateInfo(der: der)
        guard info.isCA else { throw AppError.notACA }
        if info.notAfter < Date() { throw expired(info) }
        let key = try KeyTools.importPrivateKey(pem: keyPEM, passphrase: passphrase)
        guard KeyTools.key(key, matches: info) else { throw AppError.keyDoesNotMatch }
        return CA(certificate: info, key: key)
    }

    static func loadCA(certificateDER: Data?) throws -> CA {
        guard let der = certificateDER else { throw AppError.missingSetup("The CA certificate") }
        guard let pem = try Keychain.string(Keychain.Account.caPrivateKey) else { throw AppError.missingSetup("The CA private key") }
        let info = try CertificateInfo(der: der)
        if info.notAfter < Date() { throw expired(info) }
        let key = try KeyTools.importPrivateKey(pem: pem)
        // Certificates signed with any other key would carry your CA's name but fail every check.
        guard KeyTools.key(key, matches: info) else {
            throw AppError.rejected("The CA private key in your keychain doesn't belong to the CA certificate this application has. Import the CA again on the \"Certificates\" tab (certificate and key from the same row in pfSense).")
        }
        return CA(certificate: info, key: key)
    }

    private static func expired(_ ca: CertificateInfo) -> AppError {
        .rejected("This CA expired on \(ca.notAfter.formatted(date: .long, time: .omitted)). Nothing it signs will be trusted. Create a new CA in pfSense and import it.")
    }

    static func issue(commonName: String, purpose: CertificatePurpose, ca: CA, settings: AppSettings,
                      validDays: Int, keyType: KeyType? = nil) throws -> IssuedIdentity {
        let key = try KeyTools.generate(keyType ?? settings.keyType)
        let subject = X509Builder.Subject(commonName: commonName,
                                          organization: settings.subjectOrganization,
                                          organizationalUnit: settings.subjectOrganizationalUnit,
                                          email: settings.subjectEmail)
        let cert = try X509Builder.issue(subject: subject, publicKey: try KeyTools.publicKey(of: key), purpose: purpose,
                                         validDays: validDays, hash: settings.signatureHash,
                                         issuer: ca.certificate, issuerKey: ca.key)
        let password = KeyTools.randomPassword()
        let p12 = try PKCS12.build(privateKey: key, certificate: cert, friendlyName: commonName, password: password)
        return IssuedIdentity(certificate: cert, p12: p12, password: password)
    }

    /// True when `cert` chains to `ca` according to the Security framework: whether `ca` issued it,
    /// whatever today's date. The trust is evaluated at a moment both certificates are valid
    /// (today, when it is), so an expired or not-yet-valid certificate isn't reported as one from
    /// another CA. Callers check the dates themselves, with a message that says so.
    static func verifyChain(_ cert: CertificateInfo, ca: CertificateInfo, policy: SecPolicy = SecPolicyCreateBasicX509()) -> (Bool, String?) {
        guard let leaf = cert.secCertificate, let anchor = ca.secCertificate else { return (false, "Unreadable certificate") }
        var trust: SecTrust?
        // Out-parameters here point at locals that outlive each call.
        guard unsafe SecTrustCreateWithCertificates([leaf] as CFArray, policy, &trust) == errSecSuccess,
              let trust else { return (false, "Could not evaluate") }
        SecTrustSetAnchorCertificates(trust, [anchor] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        let earliest = max(cert.notBefore, ca.notBefore), latest = min(cert.notAfter, ca.notAfter)
        let now = Date()
        if earliest <= latest, !(earliest...latest).contains(now) {
            // The middle of the shared period: its ends are boundaries the Security framework
            // may count as outside it.
            SecTrustSetVerifyDate(trust, earliest.addingTimeInterval(latest.timeIntervalSince(earliest) / 2) as CFDate)
        }
        // Never go online (missing-issuer downloads): it can stall, and it would tell a server what we're checking.
        SecTrustSetNetworkFetchAllowed(trust, false)
        var error: CFError?
        let ok = unsafe SecTrustEvaluateWithError(trust, &error)
        return (ok, error.map { ($0 as any Error).localizedDescription })
    }
}

/// Plain-English checks of a certificate. Each check is pass, warning, or fail.
nonisolated struct CertificateCheck: Identifiable, Sendable {
    enum Level: Sendable { case pass, warn, fail }
    let id = UUID()
    let level: Level
    let title: String
    let detail: String
}

nonisolated enum CertificateChecker {
    static func checkServer(_ cert: CertificateInfo, ca: CertificateInfo?, trustedNames: [String]) -> [CertificateCheck] {
        var out: [CertificateCheck] = []
        if let ca {
            let (ok, why) = PKI.verifyChain(cert, ca: ca)
            out.append(.init(level: ok ? .pass : .fail, title: ok ? "Signed by your CA" : "Not signed by your CA",
                             detail: ok ? "Devices that trust \(ca.subjectCommonName ?? "your CA") will trust this server."
                                        : "Devices will reject this server. Pick the server certificate that your pfSense CA issued. \(why ?? "")"))
        } else {
            out.append(.init(level: .warn, title: "CA not imported yet", detail: "Import your CA first so the application can check who signed this certificate."))
        }
        let hasServerAuth = cert.extendedKeyUsages.contains(OID.serverAuth)
        out.append(.init(level: hasServerAuth ? .pass : .fail, title: hasServerAuth ? "Marked for server use" : "Not marked for server use",
                         detail: hasServerAuth ? "It has the \"TLS Web Server Authentication\" extended key usage that Apple devices require."
                                               : "Apple devices require the server-authentication usage. In pfSense, recreate it with Certificate Type \"Server Certificate\"."))
        out.append(digitalSignatureCheck(cert, role: "server"))
        let names = cert.serverNames
        if cert.dnsNames.isEmpty, !names.isEmpty {
            out.append(.init(level: .warn, title: "No Subject Alternative Names", detail: "Without a DNS name in the Subject Alternative Names, Apple devices match the trusted server names against the Common Name (\(names[0])) instead. That works, but it's the older way; add a DNS name the next time you create the certificate in pfSense."))
        }
        if names.isEmpty {
            out.append(.init(level: .fail, title: "No server name", detail: "The certificate has neither a DNS name nor a Common Name, so no trusted server name can match it. Recreate it in pfSense with a Common Name such as radius.lan.home.arpa."))
        } else {
            let wanted = trustedNames.filter { !$0.isEmpty }
            let matched = wanted.isEmpty ? true : wanted.contains { w in names.contains { matches(name: $0, pattern: w) } }
            out.append(.init(level: matched ? .pass : .fail, title: matched ? "Server name matches" : "Server name doesn't match the preset",
                             detail: "Names the device checks: \(names.joined(separator: ", ")). " + (wanted.isEmpty
                                ? "Add one of these as a trusted server name in your network preset."
                                : matched ? "It matches a trusted server name in your network presets." : "None of them match \(wanted.joined(separator: ", ")). The device will refuse to connect.")))
        }
        let hash = cert.signatureHashName
        let strong = hash == "SHA-256" || hash == "SHA-384" || hash == "SHA-512"
        out.append(.init(level: strong ? .pass : .fail, title: "Signature uses \(hash)", detail: strong ? "Strong enough for every Apple device." : "SHA-1 and older are rejected. Reissue with SHA-256."))
        out.append(validityCheck(cert,
                                 expired: "Every device will fail to connect until you renew it in pfSense.",
                                 notYet: "Check the clock on pfSense."))
        // No lifetime check: Apple's 825-day limit is for websites. A CA-anchored EAP-TLS profile joined
        // a FreeRADIUS server whose certificate lasts 10 years, so Wi-Fi sign-in doesn't enforce it.
        return out
    }

    static func checkClient(_ cert: CertificateInfo, ca: CertificateInfo?, expectedName: String) -> [CertificateCheck] {
        var out: [CertificateCheck] = []
        let client = cert.extendedKeyUsages.contains(OID.clientAuth)
        out.append(.init(level: client ? .pass : .fail, title: client ? "Marked for client use" : "Not marked for client use",
                         detail: client ? "It has the client-authentication usage FreeRADIUS expects." : "FreeRADIUS may reject it. Create it in pfSense as a \"User Certificate\"."))
        out.append(digitalSignatureCheck(cert, role: "device"))
        let nameOK = cert.subjectCommonName == expectedName
        out.append(.init(level: nameOK ? .pass : .warn, title: "Name: \(cert.subjectCommonName ?? "none")",
                         detail: nameOK ? "Matches the device name." : "The device name is \(expectedName). That's fine unless FreeRADIUS checks the name."))
        out.append(validityCheck(cert,
                                 expired: "The device can't connect until you renew it and install the new profile.",
                                 notYet: "Check this Mac's clock, which set its start date."))
        if let ca {
            let (ok, why) = PKI.verifyChain(cert, ca: ca)
            out.append(.init(level: ok ? .pass : .fail, title: ok ? "Chains to your CA" : "Doesn't chain to your CA", detail: ok ? "Issued by the CA FreeRADIUS trusts." : "FreeRADIUS will reject it. \(why ?? "")"))
        }
        return out
    }

    /// Whether today falls inside the certificate's validity period (its "not before" and
    /// "not after" dates). Devices refuse a certificate outside it.
    static func validityCheck(_ cert: CertificateInfo, expired: String, notYet: String) -> CertificateCheck {
        func day(_ date: Date) -> String { date.formatted(date: .long, time: .omitted) }
        let span = "It's valid from \(day(cert.notBefore)) until \(day(cert.notAfter))."
        let now = Date()
        if now >= cert.notAfter {
            return .init(level: .fail, title: "Expired", detail: "It expired on \(day(cert.notAfter)). \(expired)")
        } else if now < cert.notBefore {
            return .init(level: .fail, title: "Not valid yet", detail: "\(span) \(notYet)")
        }
        return .init(level: .pass, title: "Currently valid", detail: span)
    }

    /// TLS 1.3 authenticates with a signature, so a certificate that restricts its key usage must allow
    /// digitalSignature. (Old RSA-only "keyEncipherment" certificates worked with TLS 1.2 but not 1.3.)
    static func digitalSignatureCheck(_ cert: CertificateInfo, role: String) -> CertificateCheck {
        guard let ku = cert.keyUsageBits, ku & 0x8000 == 0 else {
            return .init(level: .pass, title: "Allows digital signatures", detail: "Required for TLS 1.3, which devices use whenever the RADIUS server allows it.")
        }
        return .init(level: .fail, title: "Doesn't allow digital signatures",
                     detail: "Its key usage lacks Digital Signature, which TLS 1.3 needs, so every device will fail to connect. Reissue the \(role) certificate in pfSense (the standard \(role == "server" ? "Server" : "User") Certificate type includes it).")
    }

    static func matches(name: String, pattern: String) -> Bool {
        let n = name.lowercased(), p = pattern.lowercased()
        if n == p { return true }
        func wild(_ w: String, _ host: String) -> Bool {
            guard w.hasPrefix("*.") else { return false }
            let suffix = w.dropFirst(1)
            return host.hasSuffix(suffix) && !host.dropLast(suffix.count).contains(".")
        }
        return wild(n, p) || wild(p, n)
    }
}
