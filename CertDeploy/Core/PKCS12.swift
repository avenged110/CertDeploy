// MARK: - PKCS12.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import Foundation
import Security

nonisolated enum PKCS12 {
    struct Contents: @unchecked Sendable {
        let identity: SecIdentity
        let certificate: CertificateInfo
    }

    /// Builds a `.p12` with `/usr/bin/openssl` (LibreSSL on macOS).
    ///
    /// The private key goes to openssl over a pipe, never to disk. Only the public
    /// certificate is written to a private temporary file. The password is passed
    /// through the environment so it does not show up in the process list.
    /// Encryption is PBE-SHA1-3DES with a SHA-1 MAC — the classic format every Apple OS imports.
    static func build(privateKey: SecKey, certificate: CertificateInfo, friendlyName: String, password: String) throws -> Data {
        let keyPEM = try KeyTools.privateKeyPEM(privateKey)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("CertDeploy-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: dir) }
        let certURL = dir.appendingPathComponent("cert.pem")
        try certificate.pem.write(to: certURL, atomically: true, encoding: .utf8)

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        p.arguments = ["pkcs12", "-export",
                       "-in", certURL.path, "-inkey", "/dev/stdin",
                       "-name", friendlyName,
                       "-certpbe", "PBE-SHA1-3DES", "-keypbe", "PBE-SHA1-3DES",
                       "-passout", "env:CERTDEPLOY_P12_PASS"]
        p.environment = ["CERTDEPLOY_P12_PASS": password, "PATH": "/usr/bin:/bin"]
        let inPipe = Pipe(), outPipe = Pipe(), errPipe = Pipe()
        p.standardInput = inPipe; p.standardOutput = outPipe; p.standardError = errPipe
        do { try p.run() } catch { throw AppError.opensslFailed("Could not start /usr/bin/openssl.") }
        // If openssl exits early, the write fails with EPIPE instead of killing the app (SIGPIPE is ignored at launch).
        try? inPipe.fileHandleForWriting.write(contentsOf: Data(keyPEM.utf8))
        try? inPipe.fileHandleForWriting.close()
        // Read both pipes before waiting so a full pipe can never block openssl.
        let out = outPipe.fileHandleForReading.readDataToEndOfFile()
        let err = errPipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0, !out.isEmpty else {
            throw AppError.opensslFailed(String(decoding: err, as: UTF8.self))
        }
        // Prove the result opens with Apple's own importer before handing it out.
        _ = try open(out, password: password)
        return out
    }

    /// Opens a `.p12` in memory only (nothing is added to the keychain).
    static func open(_ data: Data, password: String) throws -> Contents {
        let options: [CFString: Any] = [kSecImportExportPassphrase: password, kSecImportToMemoryOnly: true]
        var items: CFArray?
        // The items come back through a pointer to `items`, a local that outlives the call.
        let status = unsafe SecPKCS12Import(data as CFData, options as CFDictionary, &items)
        switch status {
        case errSecSuccess: break
        case errSecAuthFailed, errSecPkcs12VerifyFailure: throw AppError.wrongP12Password
        default: throw AppError.badP12(status)
        }
        // The type is checked first, so the cast below can't fail.
        guard let dict = (items as? [[CFString: Any]])?.first,
              let identityRef = dict[kSecImportItemIdentity] as CFTypeRef?,
              CFGetTypeID(identityRef) == SecIdentityGetTypeID() else { throw AppError.badP12(status) }
        let identity = identityRef as! SecIdentity
        var certRef: SecCertificate?
        let copied = unsafe SecIdentityCopyCertificate(identity, &certRef)
        guard copied == errSecSuccess, let certRef else { throw AppError.badP12(copied) }
        let cert = try CertificateInfo(der: SecCertificateCopyData(certRef) as Data)
        return Contents(identity: identity, certificate: cert)
    }
}
