// MARK: - ProfileSigner.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import Security

nonisolated enum ProfileSigner {
    /// Wraps the profile in a CMS signed message (SHA-256), attaching the CA as a supporting certificate.
    static func sign(_ profile: Data, identity: SecIdentity, supportingCertificates: [SecCertificate]) throws -> Data {
        // The CMS functions are C APIs: each out-parameter points at a local that outlives the call.
        var encoderRef: CMSEncoder?
        guard unsafe CMSEncoderCreate(&encoderRef) == errSecSuccess, let encoder = encoderRef else { throw AppError.signingFailed("Could not create the signer.") }
        var status = CMSEncoderAddSigners(encoder, identity)
        guard status == errSecSuccess else { throw AppError.signingFailed("The signing certificate could not be used (code \(status)).") }
        // Each setting is checked: one ignored failure would quietly sign another way (the
        // digest would fall back to SHA-1, or the CA wouldn't travel with the profile).
        for step in [CMSEncoderSetSignerAlgorithm(encoder, kCMSEncoderDigestAlgorithmSHA256),
                     supportingCertificates.isEmpty ? errSecSuccess : CMSEncoderAddSupportingCerts(encoder, supportingCertificates as CFArray),
                     CMSEncoderSetCertificateChainMode(encoder, .signerOnly),
                     CMSEncoderAddSignedAttributes(encoder, .attrSigningTime)] where step != errSecSuccess {
            throw AppError.signingFailed("The signer couldn't be set up (code \(step)).")
        }
        // An array passed to a pointer parameter stays valid for the whole call, and even an empty
        // one gets a valid pointer (an empty Data's baseAddress can be nil).
        let bytes = [UInt8](profile)
        status = unsafe CMSEncoderUpdateContent(encoder, bytes, bytes.count)
        guard status == errSecSuccess else { throw AppError.signingFailed("code \(status)") }
        var out: CFData?
        status = unsafe CMSEncoderCopyEncodedContent(encoder, &out)
        guard status == errSecSuccess, let out else { throw AppError.signingFailed("code \(status)") }
        return out as Data
    }
}

/// Everything learned from reading a `.mobileconfig`.
nonisolated struct ProfileInspection: @unchecked Sendable {
    enum SignatureState: Sendable, Equatable {
        case unsigned
        case validTrusted          // signature good, chains to the given CA
        case validUntrusted(String) // signature math good, chain not trusted
        case invalid(String)
    }

    var signature: SignatureState
    /// Whether the signer was checked against your CA (true) or against the certificates this
    /// Mac trusts (false, when no CA is imported).
    var checkedAgainstCA = false
    var signerCommonName: String?
    var xml: String
    var plist: [String: Any]?
    var problems: [String]
    var notes: [String]
}

nonisolated enum ProfileInspector {
    /// Decodes a signed or unsigned profile, checks the signature (against `anchor` when given),
    /// and looks for common mistakes.
    static func inspect(_ data: Data, anchor: SecCertificate? = nil) -> ProfileInspection {
        var result = ProfileInspection(signature: .unsigned, checkedAgainstCA: anchor != nil, xml: "", plist: nil, problems: [], notes: [])
        var content = data

        if let first = data.first, first == 0x30 { // DER: a CMS message
            // The CMS functions are C APIs: each out-parameter points at a local that outlives the call,
            // and the message bytes are an array, valid for the whole call it's passed to.
            var decoderRef: CMSDecoder?
            guard unsafe CMSDecoderCreate(&decoderRef) == errSecSuccess, let decoder = decoderRef else {
                result.problems.append("Could not read the signature."); return result
            }
            let bytes = [UInt8](data)
            let status = unsafe CMSDecoderUpdateMessage(decoder, bytes, bytes.count)
            guard status == errSecSuccess, CMSDecoderFinalizeMessage(decoder) == errSecSuccess else {
                result.signature = .invalid("The file looks signed but the signature block is damaged.")
                result.problems.append("The signature block could not be read. The file may be truncated or edited.")
                return result
            }
            var contentRef: CFData?
            _ = unsafe CMSDecoderCopyContent(decoder, &contentRef)
            content = (contentRef as Data?) ?? Data()

            var signers = 0
            guard unsafe CMSDecoderGetNumSigners(decoder, &signers) == errSecSuccess else {
                // Not "unsigned": the signature block exists but couldn't be read.
                result.signature = .invalid("The signature block could not be read.")
                result.problems.append("The signature block could not be read. The file may be truncated or edited.")
                return result
            }
            if signers == 0 {
                result.signature = .unsigned
            } else {
                var signerStatus = CMSSignerStatus.unsigned
                var trustRef: SecTrust?
                var verifyResult: OSStatus = 0
                let policy = SecPolicyCreateBasicX509()
                // If the status can't be read, nothing about the signature is known: never "valid".
                // (A nil trust takes the "could not be checked" branch below.)
                if unsafe CMSDecoderCopySignerStatus(decoder, 0, policy, false, &signerStatus, &trustRef, &verifyResult) != errSecSuccess {
                    signerStatus = .unsigned; trustRef = nil
                }
                var signer: CertificateInfo?
                var signerCertRef: SecCertificate?
                _ = unsafe CMSDecoderCopySignerCert(decoder, 0, &signerCertRef)
                if let c = signerCertRef, let info = try? CertificateInfo(der: SecCertificateCopyData(c) as Data) {
                    signer = info
                    result.signerCommonName = info.subjectCommonName
                    if info.notAfter < Date() { result.notes.append("The signing certificate has expired. Devices show expired-signature profiles as \"Not Verified\".") }
                }
                switch signerStatus {
                case .valid, .unsigned:
                    // Signature math is fine (or chain not evaluated yet): check the chain ourselves.
                    if let trust = trustRef {
                        if let anchor {
                            SecTrustSetAnchorCertificates(trust, [anchor] as CFArray)
                            SecTrustSetAnchorCertificatesOnly(trust, true)
                        }
                        SecTrustSetNetworkFetchAllowed(trust, false)
                        // The reason isn't shown, so no error object is asked for.
                        if SecTrustEvaluateWithError(trust, nil) {
                            result.signature = .validTrusted
                        } else {
                            // Your CA's certificates fail too when one of them is outside its dates.
                            // verifyChain checks them within the dates they share, so it says
                            // whether your CA issued the signer at all.
                            let ca = anchor.flatMap { try? CertificateInfo(der: SecCertificateCopyData($0) as Data) }
                            let fromCA = if let signer, let ca { PKI.verifyChain(signer, ca: ca).0 } else { false }
                            let signerDated = signer?.isCurrent() ?? true
                            result.signature = .validUntrusted(anchor == nil
                                ? "The signature is intact, but this Mac doesn't trust the certificate that made it."
                                : fromCA ? (signerDated
                                    ? "The signature is intact and was made by a certificate from your CA, but your CA's own certificate is outside its valid dates."
                                    : "The signature is intact and was made by a certificate from your CA, but one that's outside its valid dates.")
                                : "The signature is intact, but it wasn't made by a certificate from your CA.")
                        }
                    } else {
                        result.signature = .invalid("The signature could not be checked.")
                    }
                case .invalidSignature:
                    result.signature = .invalid("The contents were changed after signing. Rebuild the profile instead of editing it.")
                case .invalidCert, .invalidIndex, .needsDetachedContent:
                    result.signature = .invalid("The signing certificate is not valid.")
                @unknown default:
                    result.signature = .invalid("Unknown signature status.")
                }
            }
        }

        result.xml = String(decoding: content, as: UTF8.self)
        // nil: the format (XML or binary) isn't needed, so no pointer is written to.
        guard let plist = try? unsafe PropertyListSerialization.propertyList(from: content, format: nil) as? [String: Any] else {
            result.problems.append("The contents are not a valid property list, so no device will accept it.")
            return result
        }
        result.plist = plist
        // Re-serialized so a binary property list is shown as XML too.
        if let pretty = try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0) {
            result.xml = String(decoding: pretty, as: UTF8.self)
        }
        lint(plist, into: &result)
        return result
    }

    private static func lint(_ top: [String: Any], into r: inout ProfileInspection) {
        if top["PayloadType"] as? String != "Configuration" { r.problems.append("The top-level PayloadType is not \"Configuration\".") }
        for key in ["PayloadIdentifier", "PayloadUUID", "PayloadVersion"] where top[key] == nil {
            r.problems.append("The profile is missing \(key).")
        }
        let payloads = top["PayloadContent"] as? [[String: Any]] ?? []
        let uuids = Set(payloads.compactMap { $0["PayloadUUID"] as? String })
        if uuids.count != payloads.count { r.problems.append("Two payloads share a PayloadUUID, or one is missing.") }
        for p in payloads {
            let type = p["PayloadType"] as? String ?? "?"
            switch type {
            case "com.apple.security.pkcs12":
                if (p["Password"] as? String ?? "").isEmpty { r.notes.append("The certificate payload has no password, so the device will ask for one during install.") }
                if p["PayloadContent"] as? Data == nil { r.problems.append("The certificate payload is empty.") }
            case "com.apple.security.root", "com.apple.security.pem", "com.apple.security.pkcs1":
                if let der = p["PayloadContent"] as? Data, let info = try? CertificateInfo(der: der) {
                    r.notes.append("Trusted CA: \(info.subjectCommonName ?? "?"), valid until \(info.notAfter.formatted(date: .abbreviated, time: .omitted)).")
                }
            case "com.apple.wifi.managed":
                let ssid = p["SSID_STR"] as? String ?? ""
                if ssid.isEmpty { r.problems.append("The Wi-Fi payload has no network name (SSID_STR).") }
                guard let eap = p["EAPClientConfiguration"] as? [String: Any] else { break }
                let types = eap["AcceptEAPTypes"] as? [Int] ?? []
                if types.contains(13) {
                    guard let ref = p["PayloadCertificateUUID"] as? String else {
                        r.problems.append("EAP-TLS is selected but no device certificate is referenced (PayloadCertificateUUID)."); break
                    }
                    if !uuids.contains(ref) { r.problems.append("The Wi-Fi payload points to a certificate payload that isn't in the profile.") }
                }
                if types.contains(25) || types.contains(21) {
                    if (eap["UserPassword"] as? String ?? "").isEmpty { r.notes.append("No PEAP password is stored, so the device will ask for one when joining.") }
                    if let pw = eap["UserPassword"] as? String { r.notes += ProfileBuilder.passwordWarnings(pw) }
                }
                for a in eap["PayloadCertificateAnchorUUID"] as? [String] ?? [] where !uuids.contains(a) {
                    r.problems.append("A trust anchor UUID doesn't match any certificate in the profile.")
                }
                let tlsMin = eap["TLSMinimumVersion"] as? String, tlsMax = eap["TLSMaximumVersion"] as? String
                if tlsMin.flatMap(TLSVersion.init(rawValue:)) == nil || tlsMax != TLSVersion.maximum.rawValue {
                    r.notes.append("The TLS versions aren't ones this application uses (minimum \(tlsMin ?? "not set"), maximum \(tlsMax ?? "not set")). Its profiles use a minimum of 1.2 or 1.3 and a maximum of 1.3.")
                } else if tlsMin == TLSVersion.v1_2.rawValue {
                    r.notes.append("TLS 1.2 is allowed. Devices still use TLS 1.3 whenever the RADIUS server supports it.")
                }
                if (eap["TLSTrustedServerNames"] as? [String] ?? []).isEmpty {
                    r.notes.append("No trusted server names are set. Devices may ask the user to trust the server, which a HomePod can't do.")
                }
            default: break
            }
        }
    }
}
