// MARK: - AppStore.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import AppKit
import Foundation
import CryptoKit
import Observation
import Security

/// What a result sheet is about. Its name is the sheet's title, a label like a window's: the
/// outcome itself is the headline inside the sheet.
enum ResultSubject: String {
    case certificates = "Certificates"
    case device = "Device"
    case networkPreset = "Network Preset"
    case backup = "Backup"
    case verification = "Profile Verification"
    case savedData = "Saved Data"
}

/// A short "what just happened, what's next" message shown after every action.
struct ActionResult: Identifiable {
    let id = UUID()
    var subject: ResultSubject
    /// The sheet's name, in the title strip.
    var title: String { subject.rawValue }
    /// One sentence beside the status badge, at the top of the sheet: the outcome.
    var headline: String
    /// "What Just Happened" (or "What Went Wrong"); empty leaves the section out.
    var happened: String
    /// A note under "What Just Happened", such as where the full details stay on screen.
    var happenedFooter: String?
    var next: [String]
    var isError = false
    /// Done, but with problems to look at (a yellow badge instead of a green one).
    var hasWarnings = false
    var fileURL: URL?
}

@MainActor @Observable
final class AppStore {
    var state = AppState() {
        // Whatever changed, a profile's inputs may have.
        didSet { outOfDateCache.removeAll(keepingCapacity: true) }
    }
    var lastResult: ActionResult?
    var busy = false

    private let stateURL: URL

    init(stateURL: URL? = nil) {
        let dir = URL.applicationSupportDirectory.appendingPathComponent("CertDeploy", isDirectory: true)
        self.stateURL = stateURL ?? dir.appendingPathComponent("state.json")
        load()
    }

    // MARK: Persistence

    func load() {
        // Only a missing file is a first launch. One that exists but can't be read (its
        // permissions, say) is set aside below like one that can't be decoded.
        guard FileManager.default.fileExists(atPath: stateURL.path) else { return }
        do {
            state = try JSONDecoder().decode(AppState.self, from: Data(contentsOf: stateURL))
        } catch {
            // Never let a later save overwrite data we couldn't read: set the file aside first.
            let aside = stateURL.deletingPathExtension()
                .appendingPathExtension("unreadable-\(Int(Date().timeIntervalSince1970)).json")
            try? FileManager.default.moveItem(at: stateURL, to: aside)
            lastResult = ActionResult(subject: .savedData,
                headline: "The application's data file couldn't be read.",
                happened: "The application's data file couldn't be read, so it was kept as \"\(aside.lastPathComponent)\" and the application started empty. Your keychain item was not touched.",
                next: ["Restore your latest backup (Settings > Backup and Restore).", "Or keep the set-aside file for troubleshooting."], isError: true)
        }
    }

    /// Writes the state to disk. False when that failed, which has then been reported: an action
    /// must stop there, so its own success message doesn't replace the report.
    @discardableResult
    func save() -> Bool {
        do {
            try FileManager.default.createDirectory(at: stateURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            // The same owner-only, replace-in-one-step write as profiles and backups.
            try enc.encode(state).writePrivately(to: stateURL)
            return true
        } catch {
            report(error, subject: .savedData, outcome: "Your changes couldn't be saved.")
            return false
        }
    }

    // MARK: Derived

    // Views read these on every render, so parsing and the trust evaluation are cached by input.
    @ObservationIgnored private var parsedCertificates: [Data: CertificateInfo] = [:]
    @ObservationIgnored private var cachedServerChecks: (key: [AnyHashable], checks: [CertificateCheck])?
    @ObservationIgnored private var cachedClientChecks: (key: [AnyHashable], checks: [CertificateCheck])?
    /// profileOutOfDate's answers since the state last changed. Home and Devices ask for every
    /// device on every render, and each answer encodes and hashes the profile's inputs.
    @ObservationIgnored private var outOfDateCache: [DeviceRecord.ID: (record: DeviceRecord, outOfDate: Bool)] = [:]

    private func parsed(_ der: Data?) -> CertificateInfo? {
        guard let der else { return nil }
        if let hit = parsedCertificates[der] { return hit }
        guard let info = try? CertificateInfo(der: der) else { return nil }
        if parsedCertificates.count > 16 { parsedCertificates.removeAll() }
        parsedCertificates[der] = info
        return info
    }

    var caCertificate: CertificateInfo? { parsed(state.caCertificateDER) }
    var serverCertificate: CertificateInfo? { parsed(state.serverCertificateDER) }
    var signingCertificate: CertificateInfo? { parsed(state.signingCertificateDER) }

    var serverChecks: [CertificateCheck] {
        guard let s = serverCertificate else { return [] }
        let names = state.presets.flatMap(\.trustedServerNames)
        // The hour is part of the key so "expired" / "not valid yet" can't stay stale for long.
        let key: [AnyHashable] = [s.der, state.caCertificateDER, names, Int(Date().timeIntervalSince1970 / 3600)]
        if let cached = cachedServerChecks, cached.key == key { return cached.checks }
        let checks = CertificateChecker.checkServer(s, ca: caCertificate, trustedNames: names)
        cachedServerChecks = (key, checks)
        return checks
    }

    /// The checks of the device's certificate, or nil when it has none that can be read. Only the
    /// last device's are kept: the "Devices" tab shows one at a time.
    func clientChecks(for device: DeviceRecord) -> [CertificateCheck]? {
        guard let der = device.certificateDER else { return nil }
        let key: [AnyHashable] = [der, state.caCertificateDER, device.name, Int(Date().timeIntervalSince1970 / 3600)]
        if let cached = cachedClientChecks, cached.key == key { return cached.checks }
        guard let cert = try? CertificateInfo(der: der) else { return nil }
        let checks = CertificateChecker.checkClient(cert, ca: caCertificate, expectedName: device.name)
        cachedClientChecks = (key, checks)
        return checks
    }

    var serverCheckPassed: Bool { !serverChecks.isEmpty && !serverChecks.contains { $0.level == .fail } }

    func preset(_ id: UUID) -> NetworkPreset? { state.presets.first { $0.id == id } }

    /// What still has to be set up before a device can be added, or nil when nothing does.
    /// Every profile carries the CA, is made for a network preset, and is signed when signing
    /// is on. These are the Home checklist's required steps. Every Add Device button, the menu
    /// item, the sheet's Create button, and addDevice itself follow this one rule.
    var addDeviceBlocker: String? {
        if caCertificate == nil { return "Import your CA on the \"Certificates\" tab first." }
        if state.settings.signProfiles && signingCertificate == nil {
            return "Create a profile-signing certificate on the \"Certificates\" tab first, or turn off profile signing in Settings."
        }
        if state.presets.isEmpty { return "Create a network preset on the \"Networks\" tab first." }
        return nil
    }

    var canAddDevice: Bool { addDeviceBlocker == nil }

    // MARK: Results

    /// "1 device", "3 devices".
    nonisolated static func count(_ n: Int, _ noun: String) -> String { n == 1 ? "1 \(noun)" : "\(n) \(noun)s" }

    /// Shows a failed action: `outcome` (such as "The CA wasn't imported.") beside the badge, the
    /// error's own description under "What Went Wrong", and its suggested fix, when it has one,
    /// as what to do next.
    func report(_ error: any Error, subject: ResultSubject, outcome: String) {
        let le = error as? any LocalizedError
        lastResult = ActionResult(subject: subject, headline: outcome, happened: le?.errorDescription ?? error.localizedDescription,
                                  next: le?.recoverySuggestion.map { [$0] } ?? [], isError: true)
    }

    // MARK: CA

    func importCA(certPEM: String, keyPEM: String, passphrase: String) async {
        guard !busy else { return }
        busy = true; defer { busy = false }
        do {
            let ca = try await Task.detached { try PKI.validateCA(certPEM: certPEM, keyPEM: keyPEM, passphrase: passphrase) }.value
            let old = caCertificate
            let changed = state.caCertificateDER != nil && state.caCertificateDER != ca.certificate.der
            // A CA renewed with the same key and name still vouches for everything it signed.
            let renewed = changed && old?.publicKeyBits == ca.certificate.publicKeyBits && old?.subjectRaw == ca.certificate.subjectRaw
            let replacingDifferentCA = changed && !renewed
            let keyPEM = try KeyTools.privateKeyPEM(ca.key)
            try Keychain.update { secrets in
                secrets[Keychain.Account.caPrivateKey] = Data(keyPEM.utf8)
                if replacingDifferentCA {
                    // The old signing certificate came from the old CA; devices trusting the new CA won't verify it.
                    secrets[Keychain.Account.signingP12] = nil
                    secrets[Keychain.Account.signingP12Password] = nil
                }
            }
            state.caCertificateDER = ca.certificate.der
            if replacingDifferentCA { state.signingCertificateDER = nil }
            guard save() else { return }
            if replacingDifferentCA {
                lastResult = ActionResult(subject: .certificates,
                    headline: "\"\(ca.certificate.subjectCommonName ?? "The new CA")\" is now your CA.",
                    happened: "\"\(ca.certificate.subjectCommonName ?? "The new CA")\" replaced your previous CA. The old profile-signing certificate was removed because it belonged to the old CA.",
                    next: ["Create a new signing certificate (\"Certificates\" tab).",
                           "Import the FreeRADIUS server certificate again once it's issued by the new CA. Profiles can't be built until it is, because devices would refuse a server their new CA didn't sign.",
                           "Then click Renew Certificate on every device — their certificates were issued by the old CA and FreeRADIUS will reject them once it trusts only the new one. Devices added with a pfSense .p12 need a new .p12 from the new CA: Delete and add them again.",
                           "Delete the exported key file and empty the Trash."])
                return
            }
            lastResult = ActionResult(
                subject: .certificates,
                headline: "\"\(ca.certificate.subjectCommonName ?? "Your CA")\" is now your CA.",
                happened: "\"\(ca.certificate.subjectCommonName ?? "Your CA")\" is saved. Its private key is in your login keychain (item \"CertDeploy: secrets\", with the application's other secrets) — it was never written to disk as a file. The certificate is valid until \(ca.certificate.notAfter.formatted(date: .long, time: .omitted)).",
                next: ["Delete the exported key file (and empty the Trash) — the application doesn't need it anymore.",
                       !renewed ? "Next: Import the FreeRADIUS server certificate so the application can check it."
                                : "This is your previous CA, renewed, so the certificates it issued still work. Rebuild each device's profile (\"Devices\" tab) and install it again, so the device trusts the CA's new certificate."])
        } catch {
            report(error, subject: .certificates, outcome: "The CA wasn't imported.")
        }
    }

    // MARK: Server certificate

    func importServerCertificate(pem: String) {
        guard let der = PEM.certificates(in: pem).first, let info = try? CertificateInfo(der: der) else {
            report(AppError.badCertificate, subject: .certificates, outcome: "The server certificate wasn't imported."); return
        }
        state.serverCertificateDER = der
        guard save() else { return }
        let fails = serverChecks.filter { $0.level == .fail }
        let warns = serverChecks.filter { $0.level == .warn }
        let flagged = (fails + warns).map { "\"\($0.title)\"" }
        lastResult = ActionResult(
            subject: .certificates,
            headline: !fails.isEmpty ? "\"\(info.subjectCommonName ?? "The server certificate")\" has \(Self.count(fails.count, "problem")) to fix."
                                     : "\"\(info.subjectCommonName ?? "The server certificate")\" passed the checks.",
            happened: "\"\(info.subjectCommonName ?? "?")\" — \(Self.count(fails.count, "problem")), \(Self.count(warns.count, "warning"))\(flagged.isEmpty ? "" : ": " + flagged.joined(separator: ", ")). Names the device checks: \(info.serverNames.isEmpty ? "none" : info.serverNames.joined(separator: ", ")).",
            happenedFooter: "Every check, with what it means, is listed under the server certificate on the \"Certificates\" tab when you close this sheet.",
            next: !fails.isEmpty ? ["Read each red item on the \"Certificates\" tab and fix it in pfSense before adding devices."]
                                 : ["Use one of the names above as a trusted server name in your network preset."],
            hasWarnings: !fails.isEmpty || !warns.isEmpty)
    }

    // MARK: Signing identity

    func createSigningIdentity() async {
        guard !busy else { return }
        busy = true; defer { busy = false }
        do {
            let caDER = state.caCertificateDER
            let settings = state.settings.effective
            let issued = try await Task.detached {
                let ca = try PKI.loadCA(certificateDER: caDER)
                // Named for the application, so wherever it shows (a device's profile details,
                // Keychain Access) it's clear where it came from.
                return try PKI.issue(commonName: "CertDeploy Profile Signing", purpose: .profileSigning, ca: ca,
                                     settings: settings, validDays: settings.signingValidityDays, keyType: .rsa2048)
            }.value
            try Self.storeSigningIdentity(p12: issued.p12, password: issued.password)
            state.signingCertificateDER = issued.certificate.der
            guard save() else { return }
            lastResult = ActionResult(
                subject: .certificates,
                headline: "\"\(issued.certificate.subjectCommonName ?? "")\" will sign your profiles.",
                happened: "Your CA issued \"\(issued.certificate.subjectCommonName ?? "")\" (code-signing usage, valid until \(issued.certificate.notAfter.formatted(date: .long, time: .omitted))). It's stored in your login keychain. Devices that already trust your CA show signed profiles as \"Verified\".",
                next: endsWithCANote(issued.certificate.notAfter) + [
                    state.presets.isEmpty ? "Next: Create a network preset on the \"Networks\" tab."
                        : state.devices.isEmpty ? "Next: Add your first device (⌘N)."
                        : "Profiles you've already installed keep working. Rebuild them on the \"Devices\" tab to sign them with this certificate."])
        } catch {
            report(error, subject: .certificates, outcome: "The signing certificate wasn't created.")
        }
    }

    func importSigningIdentity(p12: Data, password: String) {
        do {
            let contents = try PKCS12.open(p12, password: password)
            let cert = contents.certificate
            guard let ca = caCertificate else { throw AppError.missingSetup("The CA certificate") }
            guard PKI.verifyChain(cert, ca: ca).0 else {
                throw AppError.rejected("That signing certificate wasn't issued by your imported CA, so devices would show profiles as \"Not Verified\".")
            }
            guard cert.isCurrent() else {
                throw AppError.rejected("That signing certificate is outside its valid dates.")
            }
            if !cert.extendedKeyUsages.isEmpty, !cert.extendedKeyUsages.contains(OID.codeSigning) {
                throw AppError.rejected("That certificate isn't marked for code signing. Click Create Signing Certificate instead: The application makes one with the right usage.")
            }
            try Self.storeSigningIdentity(p12: p12, password: password)
            state.signingCertificateDER = contents.certificate.der
            guard save() else { return }
            lastResult = ActionResult(subject: .certificates,
                                      headline: "\"\(contents.certificate.subjectCommonName ?? "")\" will sign your profiles.",
                                      happened: "The certificate and its password are stored in your login keychain.", next: [])
        } catch {
            report(error, subject: .certificates, outcome: "The signing certificate wasn't imported.")
        }
    }

    /// The signing certificate and its password, stored together in one write.
    private static func storeSigningIdentity(p12: Data, password: String) throws {
        try Keychain.update { secrets in
            secrets[Keychain.Account.signingP12] = p12
            secrets[Keychain.Account.signingP12Password] = Data(password.utf8)
        }
    }

    nonisolated static func loadSigningIdentity() throws -> PKCS12.Contents {
        let secrets = try Keychain.all()
        guard let p12 = secrets[Keychain.Account.signingP12],
              let pw = secrets[Keychain.Account.signingP12Password].map({ String(decoding: $0, as: UTF8.self) }) else {
            throw AppError.missingSetup("The profile-signing certificate")
        }
        return try PKCS12.open(p12, password: pw)
    }

    // MARK: Devices

    struct NewDevice {
        var name = ""
        var type: DeviceType = .homePod
        var presetID: UUID?
        var importP12: Data?
        var importP12Password = ""
        var peapUserName = ""
        var peapPassword = ""
    }

    /// Issues (or imports) the certificate, builds and signs the profile, writes it, and records the device.
    func addDevice(_ new: NewDevice) async {
        let name = new.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !busy else {
            report(AppError.rejected("Another action was still running. Add the device again once it has finished."), subject: .device, outcome: "No device was added."); return
        }
        if let blocker = addDeviceBlocker {
            report(AppError.rejected(blocker), subject: .device, outcome: "No device was added."); return
        }
        guard !name.isEmpty else { report(AppError.rejected("Type a device name."), subject: .device, outcome: "No device was added."); return }
        guard name.count <= 64 else {
            report(AppError.rejected("Device names can be at most 64 characters (the limit for a certificate's name)."), subject: .device, outcome: "No device was added."); return
        }
        if name.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) {
            report(AppError.rejected("A device name can't contain line breaks or tabs."), subject: .device, outcome: "No device was added."); return
        }
        if name.hasPrefix(".") {
            report(AppError.rejected("A device name can't start with a period (the profile file would be hidden in Finder)."), subject: .device, outcome: "No device was added."); return
        }
        guard let presetID = new.presetID, let preset = preset(presetID) else {
            report(AppError.missingSetup("A network preset"), subject: .device, outcome: "No device was added."); return
        }
        // Names are compared ignoring capitals: two devices "HomePod" and "homepod" would share a
        // certificate name in the FreeRADIUS log and, in most patterns, a profile file.
        if state.devices.contains(where: { $0.name.caseInsensitiveCompare(name) == .orderedSame }) {
            report(AppError.rejected("A device named \"\(name)\" already exists. To give it a new certificate, use Renew Certificate on the \"Devices\" tab; otherwise pick another name."), subject: .device, outcome: "No device was added.")
            return
        }
        busy = true; defer { busy = false }
        let mode: IssuingMode = preset.mode == .peap ? .peap : (new.importP12 != nil ? .importedP12 : .appIssued)
        var record = DeviceRecord(name: name, type: new.type, presetID: presetID, mode: mode,
                                  identifier: ProfileBuilder.identifier(prefix: state.settings.effective.identifierPrefix, deviceName: name))
        if let other = state.devices.first(where: { $0.identifier == record.identifier }) {
            report(AppError.rejected("\"\(name)\" would get the same profile ID as \"\(other.name)\" (\(record.identifier)), so installing one would replace the other. Pick a name that differs by more than spaces, punctuation, or capitals."), subject: .device, outcome: "No device was added.")
            return
        }
        do {
            let url: URL
            switch mode {
            case .appIssued:
                let issued = try await issueDeviceCertificate(commonName: name)
                record.apply(issued.certificate)
                url = try await buildProfile(for: &record, identity: (issued.p12, issued.password))
            case .importedP12:
                guard let p12 = new.importP12 else { return }
                if new.importP12Password.isEmpty {
                    throw AppError.rejected("The .p12 has no password, and a profile can only carry a password-protected .p12 (without one, the device asks for a password it doesn't have). Export it from pfSense again with a password.")
                }
                let contents = try PKCS12.open(p12, password: new.importP12Password)
                guard let ca = caCertificate else { throw AppError.missingSetup("The CA certificate") }
                guard PKI.verifyChain(contents.certificate, ca: ca).0 else {
                    throw AppError.rejected("That .p12 wasn't issued by your imported CA (\(ca.subjectCommonName ?? "?")), so FreeRADIUS would reject it. Export it from the CA you imported.")
                }
                guard contents.certificate.isCurrent() else {
                    throw AppError.rejected("The certificate in that .p12 is outside its valid dates (\(contents.certificate.notBefore.formatted(date: .abbreviated, time: .omitted)) – \(contents.certificate.notAfter.formatted(date: .abbreviated, time: .omitted))), so it can't connect. Make a new one in pfSense, or check this Mac's clock.")
                }
                // Two devices sharing a certificate look like one in the FreeRADIUS log, and
                // revoking it would lock out both.
                if let other = state.devices.first(where: { $0.certificateFingerprint == contents.certificate.sha256Fingerprint }) {
                    throw AppError.rejected("\"\(other.name)\" already uses the certificate in that .p12. Make a separate certificate for each device in pfSense.")
                }
                record.apply(contents.certificate)
                url = try await buildProfile(for: &record, identity: (p12, new.importP12Password))
            case .peap:
                if new.peapPassword.isEmpty { throw AppError.rejected("PEAP needs a password. An empty password always fails on the server.") }
                let userName = new.peapUserName.trimmingCharacters(in: .whitespacesAndNewlines)
                record.peapUserName = userName.isEmpty ? name : userName
                try Keychain.set(new.peapPassword, account: Keychain.Account.peapPassword(record.id))
                url = try await buildProfile(for: &record)
            }
            state.devices.append(record)
            guard save() else { return }
            lastResult = ActionResult(
                subject: .device,
                headline: "The profile \"\(url.deletingPathExtension().lastPathComponent)\" is ready to deploy.",
                happened: happenedText(record, url: url),
                next: (mode == .appIssued ? endsWithCANote(record.certificateNotAfter) : []) + InstallGuide.steps(for: record.type),
                fileURL: url)
        } catch {
            try? removeSecrets(record.id)
            report(error, subject: .device, outcome: "\"\(name)\" wasn't added.")
        }
    }

    /// Rebuilds the device's profile with the current settings, and with `newCertificate`
    /// (app-issued devices only) a fresh certificate first. UUIDs and identifier stay the same,
    /// so installing the new profile replaces the old one.
    func renew(_ deviceID: UUID, newCertificate: Bool = true) async {
        guard !busy, var record = state.devices.first(where: { $0.id == deviceID }) else { return }
        busy = true; defer { busy = false }
        let reissue = newCertificate && record.mode == .appIssued
        let action = reissue ? "renewed" : "rebuilt"
        do {
            let url: URL
            if reissue {
                let issued = try await issueDeviceCertificate(commonName: record.name)
                record.apply(issued.certificate)
                // buildProfile stores the new certificate only once its profile is written, so a
                // failed build keeps the device's record, keychain items and profile file in step.
                url = try await buildProfile(for: &record, identity: (issued.p12, issued.password))
            } else {
                url = try await buildProfile(for: &record)
            }
            // Written back by id, never by a position taken before an await.
            if let i = state.devices.firstIndex(where: { $0.id == record.id }) { state.devices[i] = record }
            guard save() else { return }
            lastResult = ActionResult(subject: .device,
                                      headline: "The profile \"\(url.deletingPathExtension().lastPathComponent)\" is ready to deploy.",
                                      happened: happenedText(record, url: url),
                                      next: ["Install the new profile on the device. It replaces the old one automatically (same identifier)."]
                                        + (reissue ? endsWithCANote(record.certificateNotAfter) + ["The previous certificate stays valid until it expires. Revoke it in pfSense if the old profile might be misused (Guide > Revoking)."] : [])
                                        + InstallGuide.steps(for: record.type),
                                      fileURL: url)
        } catch {
            report(error, subject: .device, outcome: "\"\(record.name)\" wasn't \(action).")
        }
    }

    /// A new Wi-Fi client certificate from your CA, made off the main thread with today's settings.
    private func issueDeviceCertificate(commonName: String) async throws -> PKI.IssuedIdentity {
        let caDER = state.caCertificateDER, settings = state.settings
        return try await Task.detached {
            try PKI.issue(commonName: commonName, purpose: .wifiClient, ca: try PKI.loadCA(certificateDER: caDER),
                          settings: settings, validDays: settings.clientValidityDays)
        }.value
    }

    func deleteDevice(_ id: UUID) {
        guard !busy, let device = state.devices.first(where: { $0.id == id }) else { return }
        // A keychain that can't be changed (locked, or its item damaged) doesn't stop the
        // deletion: what's left there is reported below.
        let secretsLeft = (try? removeSecrets(id)) == nil
        // The profile holds the device's private key and its password: don't leave it behind.
        var left: [URL] = []
        if let path = device.profilePath {
            let profile = URL(fileURLWithPath: path)
            left = trash([profile, Self.p12Copy(of: profile)])
        }
        state.devices.removeAll { $0.id == id }
        guard save() else { return }
        guard left.isEmpty, !secretsLeft else {
            var happened: [String] = [], next: [String] = []
            if !left.isEmpty {
                happened.append("These couldn't be moved to the Trash: \(left.map { "\"\($0.path)\"" }.joined(separator: ", ")). Anyone with them can join your network as that device.")
                next.append("Delete \(left.count == 1 ? "the file" : "the files") in Finder.")
            }
            if secretsLeft {
                happened.append("Its \(device.mode == .peap ? "PEAP password" : "certificate and password") couldn't be removed from your login keychain, where they stay in the item \"CertDeploy: \(Keychain.vaultAccount)\".")
                next.append("Nothing else needs them. They're removed the next time you restore a backup.")
            }
            lastResult = ActionResult(subject: .device, headline: "\"\(device.name)\" was deleted, but not everything it left behind.",
                                      happened: happened.joined(separator: " "), next: next, hasWarnings: true)
            return
        }
    }

    func p12Password(for id: UUID) -> String? { try? Keychain.string(Keychain.Account.deviceP12Password(id)) }

    /// Stores a device's certificate and its password (one write, so never one without the other),
    /// and returns what puts back the pair that was there before (none, for a new device).
    private func replaceIdentity(with identity: (p12: Data, password: String), for id: UUID) throws -> () -> Void {
        let p12Account = Keychain.Account.deviceP12(id), passwordAccount = Keychain.Account.deviceP12Password(id)
        let old = try Keychain.update { secrets in
            let old = (p12: secrets[p12Account], password: secrets[passwordAccount])
            secrets[p12Account] = identity.p12
            secrets[passwordAccount] = Data(identity.password.utf8)
            return old
        }
        return { _ = try? Keychain.update { secrets in secrets[p12Account] = old.p12; secrets[passwordAccount] = old.password } }
    }

    /// Compared ignoring case: macOS volumes usually are, so "Home" and "HOME" name one file.
    nonisolated static func samePath(_ a: String, _ b: String) -> Bool {
        URL(fileURLWithPath: a).standardizedFileURL.path.lowercased() == URL(fileURLWithPath: b).standardizedFileURL.path.lowercased()
    }

    /// A note for a certificate that ends when the CA does, which happens when the CA expires
    /// before the lifetime set in Settings would run out.
    private func endsWithCANote(_ notAfter: Date?) -> [String] {
        guard let notAfter, let ca = caCertificate, abs(notAfter.timeIntervalSince(ca.notAfter)) < 1 else { return [] }
        return ["This certificate ends on \(notAfter.formatted(date: .long, time: .omitted)), when your CA expires, instead of after the lifetime set in Settings. Before then, create a new CA in pfSense and import it."]
    }

    /// Where "Also save the .p12" puts the certificate copy for this profile.
    nonisolated static func p12Copy(of profile: URL) -> URL { profile.deletingPathExtension().appendingPathExtension("p12") }

    /// Moves files to the Trash (recoverable). Profiles and .p12 copies hold a device's private
    /// key, so superseded or deleted devices' files shouldn't linger.
    /// Only profiles and .p12 copies: the paths come from the data file (or a restored backup),
    /// so a damaged or edited one can't send anything else to the Trash.
    /// Returns the files that are still there because the Trash wouldn't take them.
    @discardableResult
    private func trash(_ files: [URL]) -> [URL] {
        var left: [URL] = []
        for file in files where ["mobileconfig", "p12"].contains(file.pathExtension.lowercased())
                                && FileManager.default.fileExists(atPath: file.path) {
            // nil: the item's new place in the Trash isn't needed, so no pointer is written to.
            do { try unsafe FileManager.default.trashItem(at: file, resultingItemURL: nil) } catch { left.append(file) }
        }
        return left
    }

    // MARK: Profile freshness

    /// A digest of everything a device's profile is built from, apart from where it's saved.
    /// It's stored when the profile is built; a different value now means the installed profile
    /// is out of date and needs rebuilding.
    func profileFingerprint(for record: DeviceRecord) -> String? {
        guard var preset = preset(record.presetID) else { return nil }
        preset.name = "" // a label for the user only; not in the profile
        let s = state.settings.effective
        struct Inputs: Encodable {
            let preset: NetworkPreset
            let organization, description, consent: String
            let sign: Bool
            let ca, signing, certificate: Data?
            let name, identifier: String
            let peapUserName: String?
        }
        let inputs = Inputs(preset: preset, organization: s.organization, description: s.profileDescription,
                            consent: s.consentMessage, sign: s.signProfiles, ca: state.caCertificateDER,
                            signing: s.signProfiles ? state.signingCertificateDER : nil, certificate: record.certificateDER,
                            name: record.name, identifier: record.identifier, peapUserName: record.peapUserName)
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        guard let data = try? encoder.encode(inputs) else { return nil }
        return Hex.string(SHA256.hash(data: data), uppercase: false)
    }

    /// True when the device's profile was built from different settings than today's.
    func profileOutOfDate(_ record: DeviceRecord) -> Bool {
        guard let built = record.profileFingerprint else { return false } // built before this was tracked
        if let hit = outOfDateCache[record.id], hit.record == record { return hit.outOfDate }
        let outOfDate = built != profileFingerprint(for: record)
        outOfDateCache[record.id] = (record, outOfDate)
        return outOfDate
    }

    private func removeSecrets(_ id: UUID) throws {
        try Keychain.delete(Keychain.Account.deviceP12(id), Keychain.Account.deviceP12Password(id), Keychain.Account.peapPassword(id))
    }

    private func happenedText(_ r: DeviceRecord, url: URL) -> String {
        var s: String
        switch r.mode {
        case .appIssued: s = "Your CA issued a certificate for \"\(r.name)\" (valid until \(r.certificateNotAfter?.formatted(date: .long, time: .omitted) ?? "?")). "
        case .importedP12: s = "The pfSense certificate for \"\(r.name)\" was wrapped into a profile. "
        case .peap: s = "A PEAP profile for user \"\(r.peapUserName ?? "")\" was built. "
        }
        s += "The profile was saved as \"\(url.lastPathComponent)\"\(r.signed ? " and signed" : " (unsigned)")."
        return s
    }

    /// Builds, signs and writes the profile for `record`. `identity` is a device certificate not
    /// yet in the keychain (a new or renewed device); otherwise the keychain's is used.
    func buildProfile(for record: inout DeviceRecord, identity: (p12: Data, password: String)? = nil) async throws -> URL {
        guard let preset = preset(record.presetID) else { throw AppError.missingSetup("The device's network preset") }
        if (preset.mode == .peap) != (record.mode == .peap) {
            throw AppError.profileInvalid("The network preset \"\(preset.name)\" was switched to \(preset.mode == .peap ? "PEAP" : "EAP-TLS") after this device was added as \(record.mode == .peap ? "PEAP" : "EAP-TLS"). Switch the preset back, or delete the device and add it again.")
        }
        guard let caDER = state.caCertificateDER, let ca = caCertificate else { throw AppError.missingSetup("The CA certificate") }
        // Problems a device would only show as a failed connection, caught here instead.
        if preset.mode == .tls, let der = record.certificateDER, let cert = try? CertificateInfo(der: der), !PKI.verifyChain(cert, ca: ca).0 {
            throw AppError.rejected("This device's certificate was issued by a different CA than the one imported now (was the CA replaced?), so FreeRADIUS would reject it. \(record.mode == .appIssued ? "Click Renew Certificate to issue one from the current CA." : "Delete the device and add it again with a .p12 from the current CA.")")
        }
        if preset.mode == .tls, let expiry = record.certificateNotAfter, expiry <= Date() {
            throw AppError.rejected("This device's certificate expired on \(expiry.formatted(date: .long, time: .omitted)), so a profile built with it can't connect. \(record.mode == .appIssued ? "Click Renew Certificate instead." : "Make a new .p12 in pfSense, then delete the device and add it again.")")
        }
        if preset.mode == .tls, let start = record.certificateNotBefore, start > Date() {
            throw AppError.rejected("This device's certificate isn't valid until \(start.formatted(date: .long, time: .shortened)), so a profile built with it can't connect yet. Check this Mac's clock.")
        }
        if let server = serverCertificate {
            if !PKI.verifyChain(server, ca: ca).0 {
                throw AppError.rejected("The FreeRADIUS server certificate on the \"Certificates\" tab wasn't issued by your CA, and the profile trusts only your CA, so devices would refuse the server. Import the server certificate FreeRADIUS actually uses, or reissue it from your CA in pfSense.")
            }
            if server.notAfter <= Date() {
                throw AppError.rejected("The FreeRADIUS server certificate on the \"Certificates\" tab expired on \(server.notAfter.formatted(date: .long, time: .omitted)), so devices would refuse the server. Renew it in pfSense, then import the new one on the \"Certificates\" tab.")
            }
            let names = ProfileBuilder.cleanedServerNames(preset.trustedServerNames)
            let serverNames = server.serverNames
            if !names.isEmpty, !names.contains(where: { n in serverNames.contains { CertificateChecker.matches(name: $0, pattern: n) } }) {
                throw AppError.rejected("None of the network preset's trusted server names (\(names.joined(separator: ", "))) match the FreeRADIUS server certificate (\(serverNames.isEmpty ? "no names" : serverNames.joined(separator: ", "))), so devices would refuse the server. Fix the names in the preset on the \"Networks\" tab, or, if FreeRADIUS now uses another certificate, import it on the \"Certificates\" tab.")
            }
        }
        let s = state.settings.effective
        let folder = URL(fileURLWithPath: s.outputFolderPath, isDirectory: true)
        let url = folder.appendingPathComponent(fileName(for: record, preset: preset)).appendingPathExtension("mobileconfig")
        // Different names can still make one file name ("a - b" on network "c", "a" on "b - c").
        if let other = state.devices.first(where: { $0.id != record.id && $0.profilePath.map { Self.samePath($0, url.path) } == true }) {
            throw AppError.rejected("This profile would be saved as \"\(url.lastPathComponent)\", which is \"\(other.name)\"'s profile, and replace it. Change the file name pattern in Settings > Output, or use another device name.")
        }
        var input = ProfileInput(
            displayName: "\(preset.ssid) Wi-Fi (\(record.name))",
            identifier: record.identifier, uuids: record.uuids,
            organization: s.organization, description: s.profileDescription,
            consentText: s.consentMessage.isEmpty ? nil : s.consentMessage,
            caCertificateDER: caDER, caName: ca.subjectCommonName ?? "Home CA",
            mode: preset.mode,
            ssid: preset.ssid, hidden: preset.hidden, autoJoin: preset.autoJoin, security: preset.security,
            trustedServerNames: preset.trustedServerNames,
            eapIdentity: preset.eapIdentity.replacingOccurrences(of: "{device}", with: record.name),
            disableMACRandomization: preset.disableMACRandomization,
            tlsMinimum: preset.tlsMinimum)
        if preset.mode == .tls {
            // A new certificate isn't in the keychain yet; otherwise both come from one read.
            let stored = identity == nil ? try Keychain.all() : [:]
            guard let p12 = identity?.p12 ?? stored[Keychain.Account.deviceP12(record.id)],
                  let pw = identity?.password ?? stored[Keychain.Account.deviceP12Password(record.id)].map({ String(decoding: $0, as: UTF8.self) }) else {
                throw AppError.rejected("This device's certificate is missing from your keychain. \(record.mode == .appIssued ? "Click Renew Certificate to issue a new one." : "Delete the device and add it again with its .p12.")")
            }
            input.p12Data = p12; input.p12Password = pw; input.p12FileName = "\(record.name).p12"
        } else {
            input.peapUserName = record.peapUserName
            guard let password = try Keychain.string(Keychain.Account.peapPassword(record.id)) else {
                throw AppError.rejected("This device's PEAP password is missing from your keychain. Delete the device and add it again.")
            }
            input.peapPassword = password
            input.outerIdentity = preset.peapOuterIdentity
        }
        let sign = s.signProfiles
        let anchor = ca.secCertificate
        // Taken now, from the inputs above: a change made while the profile is signed then still
        // shows as one afterward.
        let fingerprint = profileFingerprint(for: record)
        let finished: Data = try await Task.detached { [input] in
            let xml = try ProfileBuilder.build(input)
            guard sign else { return xml }
            let identity = try AppStore.loadSigningIdentity()
            if !identity.certificate.isCurrent() {
                throw AppError.profileInvalid("The profile-signing certificate is outside its valid dates (\(identity.certificate.notBefore.formatted(date: .abbreviated, time: .omitted)) – \(identity.certificate.notAfter.formatted(date: .abbreviated, time: .omitted))). Renew it on the \"Certificates\" tab.")
            }
            return try ProfileSigner.sign(xml, identity: identity.identity, supportingCertificates: anchor.map { [$0] } ?? [])
        }.value

        // A new certificate goes into the keychain only now that its profile is ready, and comes
        // back out if the files can't be written, so the keychain, the record and the files on
        // disk always describe the same certificate.
        let undoIdentity = try identity.map { try replaceIdentity(with: $0, for: record.id) }
        let p12URL = Self.p12Copy(of: url)
        let writesP12 = s.saveP12Copy && input.p12Data != nil
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            // The .p12 copy first, so the profile's own (atomic) write is the last step.
            if writesP12, let p12 = input.p12Data { try p12.writePrivately(to: p12URL) }
            try finished.writePrivately(to: url)
        } catch {
            undoIdentity?()
            // A copy of a certificate that's being thrown away mustn't stay behind.
            if writesP12, identity != nil { trash([p12URL]) }
            throw AppError.file("The profile couldn't be saved in \(folder.path).")
        }
        // The previous build's files are superseded: a new name (the file name pattern, the
        // folder or the SSID changed) leaves the old ones behind, and a .p12 copy that's no
        // longer being saved would keep a stale certificate next to the new profile.
        if let old = record.profilePath {
            if !Self.samePath(old, url.path) {
                let oldURL = URL(fileURLWithPath: old)
                trash([oldURL, Self.p12Copy(of: oldURL)])
            } else if !writesP12 {
                trash([p12URL])
            }
        }
        record.signed = sign
        record.profilePath = url.path
        record.lastBuiltAt = Date()
        record.profileFingerprint = fingerprint
        return url
    }

    func fileName(for record: DeviceRecord, preset: NetworkPreset) -> String {
        let pattern = state.settings.effective.fileNamePattern
        let raw = pattern
            .replacingOccurrences(of: "{device}", with: record.name)
            .replacingOccurrences(of: "{ssid}", with: preset.ssid)
            .replacingOccurrences(of: "{type}", with: record.type.label)
            .replacingOccurrences(of: "{date}", with: Self.today())
        // Without the device name every device would overwrite the same file.
        let unique = pattern.contains("{device}") ? raw : "\(raw) - \(record.name)"
        let cleaned = unique.replacingOccurrences(of: "/", with: "-").replacingOccurrences(of: ":", with: "-")
            .drop(while: { $0 == "." || $0 == " " }) // a leading period would hide the file in Finder
        return cleaned.isEmpty ? record.name : String(cleaned)
    }

    /// Today as YYYY-MM-DD in this Mac's time zone. (The ISO 8601 style's default is UTC, which
    /// is already tomorrow on an American evening.)
    nonisolated static func today(_ date: Date = Date(), in timeZone: TimeZone = .current) -> String {
        date.formatted(Date.ISO8601FormatStyle(timeZone: timeZone).year().month().day())
    }

    func reveal(_ path: String?) {
        guard let path else { return }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
    }

    // MARK: Backup

    func exportBackup(to url: URL, passphrase: String) async {
        guard !busy else { return }
        busy = true; defer { busy = false }
        do {
            let accounts = Set(Backup.accounts(for: state))
            let secrets = try Keychain.all().filter { accounts.contains($0.key) }
            let payload = Backup.Payload(state: state, secrets: secrets)
            let data = try await Task.detached { try Backup.encrypt(payload, passphrase: passphrase) }.value
            try data.writePrivately(to: url)
            let missing = Backup.missingSecrets(in: payload)
            guard missing.isEmpty else {
                lastResult = ActionResult(subject: .backup,
                    headline: "Your backup \"\(url.lastPathComponent)\" is saved, but it's incomplete.",
                    happened: "These are missing from your keychain, so they aren't in the backup either: \(missing.joined(separator: ", ")). Everything else is, encrypted with your passphrase (AES-256).",
                    next: ["Put back what's missing: Import the CA again or renew the signing certificate on the \"Certificates\" tab, or renew the device (delete it and add it again if it uses PEAP or a pfSense .p12).",
                           "Then export a new backup. Keep your earlier backups until you have."],
                    hasWarnings: true, fileURL: url)
                return
            }
            lastResult = ActionResult(subject: .backup,
                headline: "Your backup \"\(url.lastPathComponent)\" is saved.",
                happened: "Everything — settings, network presets, \(Self.count(state.devices.count, "device")), your CA key, and every certificate — is in \"\(url.lastPathComponent)\", encrypted with your passphrase (AES-256).",
                next: ["Store the file somewhere safe off this Mac (a USB drive or cloud folder).",
                       "Store the passphrase in your password manager. Without it the backup can't be opened — there is no recovery.",
                       "Make a new backup after adding or renewing devices."], fileURL: url)
        } catch { report(error, subject: .backup, outcome: "The backup wasn't saved.") }
    }

    func importBackup(from url: URL, passphrase: String) async {
        guard !busy else { return }
        busy = true; defer { busy = false }
        do {
            let data = try url.readSmallFile(limit: 100_000_000)
            var payload = try await Task.detached { try Backup.decrypt(data, passphrase: passphrase) }.value
            // Only the items the restored setup refers to (all an exported backup holds), so a
            // backup can never put other secrets in this application's name.
            let wanted = Set(Backup.accounts(for: payload.state))
            payload.secrets = payload.secrets.filter { wanted.contains($0.key) }
            // The keychain item is replaced whole, in one write: a restore never leaves a mix of
            // two setups (an old CA key, say) behind, and if the write fails nothing has changed.
            try Keychain.update { $0 = payload.secrets }
            state = payload.state
            guard save() else { return }
            lastResult = ActionResult(subject: .backup,
                headline: "Your setup is restored from the backup.",
                happened: "Restored the backup from \(payload.createdAt.formatted(date: .long, time: .shortened)): \(Self.count(state.devices.count, "device")), \(Self.count(state.presets.count, "network preset")), and \(Self.count(payload.secrets.count, "secret")) (keys, certificates, and passwords).",
                next: ["Check the save folder in Settings — it may point to a folder that doesn't exist on this Mac.",
                       "Open the \"Home\" tab to confirm the checklist is all green."])
        } catch { report(error, subject: .backup, outcome: "The backup wasn't restored.") }
    }

    // MARK: Checklist

    struct ChecklistItem: Identifiable {
        let id: String
        let title: String
        let done: Bool
        let help: String
        let destination: SidebarItem
    }

    var checklist: [ChecklistItem] {
        [
            .init(id: "ca", title: "Import Your pfSense CA", done: caCertificate != nil,
                  help: "Your CA (certificate authority) is the \"master stamp\" that vouches for every device. The application needs its certificate and private key to issue device certificates.", destination: .certificates),
            .init(id: "server", title: "Check the FreeRADIUS Server Certificate", done: serverCheckPassed,
                  help: "Devices check the server's certificate before sending anything. The application makes sure it will pass Apple's checks.", destination: .certificates),
            .init(id: "signing", title: "Create a Profile-Signing Certificate", done: signingCertificate != nil || !state.settings.signProfiles,
                  help: "Signing proves the profile came from you and wasn't changed. Devices that already trust your CA show it as \"Verified\".", destination: .certificates),
            .init(id: "preset", title: "Create Your First Network Preset", done: !state.presets.isEmpty,
                  help: "A preset holds your Wi-Fi name and security options, so adding a device only takes a name.", destination: .networks),
            .init(id: "pfsense", title: "Confirm the pfSense Steps", done: state.pfSenseStepsConfirmed,
                  help: "FreeRADIUS must be set to accept EAP-TLS and to trust your CA. Follow the pfSense guide, then check the box at its end.", destination: .guide),
        ]
    }
}
