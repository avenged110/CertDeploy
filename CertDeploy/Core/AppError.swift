// MARK: - AppError.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import Security

/// Every error carries a plain-English explanation and a suggested fix.
nonisolated enum AppError: LocalizedError, Sendable {
    case badCertificate, badKey, keyNeedsPassphrase, keyDoesNotMatch, notACA
    case keyGenerationFailed(String), keyExportFailed
    case signingFailed(String), opensslFailed(String)
    case wrongP12Password, badP12(OSStatus)
    case keychain(OSStatus)
    case profileInvalid(String)
    /// A request the app turned down; the message itself says what to do instead.
    case rejected(String)
    case missingSetup(String)
    case file(String)

    var errorDescription: String? {
        switch self {
        case .badCertificate: "That doesn't look like a certificate."
        case .badKey: "That doesn't look like a private key."
        case .keyNeedsPassphrase: "This private key is protected by a passphrase."
        case .keyDoesNotMatch: "The private key doesn't belong to this certificate."
        case .notACA: "This certificate is not a certificate authority (CA)."
        case .keyGenerationFailed: "A new key couldn't be created."
        case .keyExportFailed: "The key couldn't be prepared for the certificate file."
        case .signingFailed: "Signing failed."
        case .opensslFailed: "The device certificate file (.p12) couldn't be created."
        case .wrongP12Password: "The .p12 password is wrong."
        case .badP12: "That .p12 file couldn't be opened."
        case .keychain(let s): "The keychain refused the request (\(SecCopyErrorMessageString(s, nil) as String? ?? "code \(s)"))."
        case .profileInvalid(let why): "The profile can't be built: \(why)"
        case .missingSetup(let what): "\(what) isn't set up yet."
        case .rejected(let why), .file(let why): why
        }
    }

    var recoverySuggestion: String? {
        switch self {
        case .badCertificate: "Paste or choose a PEM file that starts with \"-----BEGIN CERTIFICATE-----\". In pfSense, open System > Certificates and click the certificate's export icon (on the Authorities tab for your CA)."
        case .badKey: "Paste or choose a PEM file that starts with \"-----BEGIN PRIVATE KEY-----\" or \"-----BEGIN RSA PRIVATE KEY-----\". In pfSense, use the key icon on your CA's row (System > Certificates > Authorities)."
        case .keyNeedsPassphrase: "Type the key's passphrase in the passphrase field and try again."
        case .keyDoesNotMatch: "Make sure you exported the certificate and the key from the same row in pfSense (System > Certificates > Authorities)."
        case .notACA: "Export the CA from System > Certificates > Authorities, not a server or user certificate."
        case .keyGenerationFailed(let why), .signingFailed(let why): "Try again. If it keeps failing, restart the application. Details: \(why)"
        case .keyExportFailed: "Try again, or choose RSA 2048 as the key type in Settings."
        case .opensslFailed(let why): "macOS's built-in /usr/bin/openssl is needed for this step. Details: \(why.isEmpty ? "none" : why)"
        case .wrongP12Password: "Check the password you set when you exported it from pfSense."
        case .badP12(let s): "Export it from pfSense again (System > Certificates, the certificate's PKCS#12 export icon). Code \(s)."
        case .keychain: "If macOS asked for permission, click \"Always Allow\". After an application rebuild macOS may ask again — that's normal for applications signed to run locally."
        case .profileInvalid: "Fix the setting mentioned above and try again."
        case .missingSetup: "Finish the Getting Started checklist on the \"Home\" tab first."
        case .file: "Check that the folder exists and that you can write to it, or choose another save folder in Settings."
        case .rejected: nil
        }
    }
}

extension Error {
    nonisolated var friendlyMessage: String {
        let le = self as? any LocalizedError
        return [le?.errorDescription ?? localizedDescription, le?.recoverySuggestion].compactMap { $0 }.joined(separator: "\n\n")
    }
}
