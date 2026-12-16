// MARK: - WorkflowTests.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import Security
import XCTest
@testable import CertDeploy

/// The whole everyday flow through AppStore, using a separate keychain service so real data is never touched.
@MainActor
final class WorkflowTests: XCTestCase {
    func testAddDeviceEndToEnd() async throws {
        Keychain.service = "app.CertDeploy.tests"
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let store = AppStore(stateURL: dir.appendingPathComponent("state.json"))
        defer {
            // The files go first, so deleting the devices has nothing to move to the Trash.
            try? FileManager.default.removeItem(at: dir)
            store.state.devices.forEach { store.deleteDevice($0.id) }
            _ = try? Keychain.update { $0 = [:] }
            Keychain.service = "app.CertDeploy"
        }
        store.state.settings.outputFolderPath = dir.appendingPathComponent("out").path

        // A pfSense-like CA, as PEM text.
        let key = try KeyTools.generate(.rsa2048)
        let caCert = try X509Builder.issue(subject: .init(commonName: "pfSense Home CA"), publicKey: try KeyTools.publicKey(of: key),
                                           purpose: .certificateAuthority, validDays: 12000, hash: .sha256, issuer: nil, issuerKey: key)
        await store.importCA(certPEM: caCert.pem, keyPEM: try KeyTools.privateKeyPEM(key), passphrase: "")
        XCTAssertEqual(store.lastResult?.isError, false, store.lastResult?.headline ?? "")
        XCTAssertNotNil(store.caCertificate)

        let serverKey = try KeyTools.generate(.rsa2048)
        let server = try X509Builder.issue(subject: .init(commonName: "radius"), publicKey: try KeyTools.publicKey(of: serverKey),
                                           purpose: .server(dnsNames: ["radius.home.arpa"]), validDays: 800, hash: .sha256,
                                           issuer: caCert, issuerKey: key)
        var preset = NetworkPreset(); preset.ssid = "HomeNet"; preset.trustedServerNames = ["radius.home.arpa"]
        store.state.presets = [preset]
        store.importServerCertificate(pem: server.pem)
        XCTAssertTrue(store.serverCheckPassed, store.serverChecks.map(\.title).description)

        await store.createSigningIdentity()
        XCTAssertEqual(store.lastResult?.isError, false, store.lastResult?.headline ?? "")
        XCTAssertNotNil(store.signingCertificate)

        var new = AppStore.NewDevice(); new.name = "homepod1"; new.type = .homePod; new.presetID = preset.id
        await store.addDevice(new)
        XCTAssertEqual(store.lastResult?.isError, false, store.lastResult?.headline ?? "")
        let device = try XCTUnwrap(store.state.devices.first)
        let path = try XCTUnwrap(device.profilePath)
        let r = ProfileInspector.inspect(try Data(contentsOf: URL(fileURLWithPath: path)), anchor: caCert.secCertificate)
        XCTAssertEqual(r.signature, .validTrusted)
        XCTAssertEqual(r.problems, [])
        XCTAssertEqual(r.plist?["PayloadIdentifier"] as? String, "home.wifi.homepod1")
        XCTAssertTrue(path.hasSuffix("homepod1 - HomeNet.mobileconfig"))

        // Duplicate names are refused; renew keeps identifiers and UUIDs but issues a new certificate.
        await store.addDevice(new)
        XCTAssertEqual(store.lastResult?.isError, true)
        await store.renew(device.id)
        let renewed = try XCTUnwrap(store.state.devices.first)
        XCTAssertEqual(renewed.uuids, device.uuids)
        XCTAssertNotEqual(renewed.certificateSerial, device.certificateSerial)

        // A name differing only in capitals is refused too.
        var shouty = new; shouty.name = "HOMEPOD1"
        await store.addDevice(shouty)
        XCTAssertEqual(store.lastResult?.isError, true)
        XCTAssertEqual(store.state.devices.count, 1)

        // Changing what goes into the profile marks it out of date; rebuilding clears it.
        XCTAssertFalse(store.profileOutOfDate(renewed))
        store.state.settings.organization = "Somewhere Else"
        XCTAssertTrue(store.profileOutOfDate(renewed))
        await store.renew(renewed.id, newCertificate: false)
        let rebuilt = try XCTUnwrap(store.state.devices.first)
        XCTAssertEqual(rebuilt.certificateSerial, renewed.certificateSerial, "a rebuild keeps the certificate")
        XCTAssertFalse(store.profileOutOfDate(rebuilt))

        // A renewal that can't build its profile changes nothing: same record, same keychain certificate.
        let p12Before = try Keychain.data(Keychain.Account.deviceP12(rebuilt.id))
        store.state.presets[0].trustedServerNames = ["other.home.arpa"] // no longer matches the server certificate
        await store.renew(rebuilt.id)
        XCTAssertEqual(store.lastResult?.isError, true)
        XCTAssertTrue(store.lastResult?.happened.contains("trusted server names") == true, store.lastResult?.happened ?? "")
        XCTAssertEqual(store.state.devices.first?.certificateSerial, rebuilt.certificateSerial)
        XCTAssertEqual(try Keychain.data(Keychain.Account.deviceP12(rebuilt.id)), p12Before)
        store.state.presets[0].trustedServerNames = ["radius.home.arpa"]

        // A renewal whose files can't be written puts the previous certificate back in the keychain.
        let out = URL(fileURLWithPath: store.state.settings.outputFolderPath)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: out.path)
        await store.renew(rebuilt.id)
        XCTAssertEqual(store.lastResult?.isError, true)
        XCTAssertEqual(try Keychain.data(Keychain.Account.deviceP12(rebuilt.id)), p12Before)
        XCTAssertEqual(store.state.devices.first?.certificateSerial, rebuilt.certificateSerial)
        // A new device whose profile can't be written leaves no keychain items behind.
        var blocked = AppStore.NewDevice(); blocked.name = "blocked"; blocked.presetID = preset.id
        await store.addDevice(blocked)
        XCTAssertEqual(store.lastResult?.isError, true)
        XCTAssertEqual(store.state.devices.count, 1)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: out.path)
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: out.path)
        XCTAssertFalse(leftovers.contains { $0.hasPrefix(".") || $0.contains("blocked") }, "\(leftovers)")
        // Profiles are created readable by this user only.
        let mode = try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)

        // Two device names that make the same file name: the second is refused, the first's file kept.
        var other = NetworkPreset(); other.ssid = "b - c"; other.trustedServerNames = ["radius.home.arpa"]
        store.state.presets[0].ssid = "c"
        store.state.presets.append(other)
        var first = AppStore.NewDevice(); first.name = "a - b"; first.presetID = preset.id
        await store.addDevice(first)
        XCTAssertEqual(store.lastResult?.isError, false, store.lastResult?.headline ?? "")
        var second = AppStore.NewDevice(); second.name = "a"; second.presetID = other.id
        await store.addDevice(second)
        XCTAssertEqual(store.lastResult?.isError, true)
        XCTAssertTrue(store.lastResult?.happened.contains("a - b") == true, store.lastResult?.happened ?? "")
        XCTAssertEqual(store.state.devices.count, 2)

        // One pfSense .p12 can't be used by two devices.
        let pf = try PKI.issue(commonName: "pf-device", purpose: .wifiClient, ca: PKI.CA(certificate: caCert, key: key),
                               settings: AppSettings(), validDays: 365)
        var imported = AppStore.NewDevice(); imported.name = "pf1"; imported.presetID = preset.id
        imported.importP12 = pf.p12; imported.importP12Password = pf.password
        await store.addDevice(imported)
        XCTAssertEqual(store.lastResult?.isError, false, store.lastResult?.headline ?? "")
        imported.name = "pf2"
        await store.addDevice(imported)
        XCTAssertEqual(store.lastResult?.isError, true)
        XCTAssertTrue(store.lastResult?.happened.contains("pf1") == true, store.lastResult?.happened ?? "")
        // A name with a line break is refused.
        var broken = AppStore.NewDevice(); broken.name = "a\tb"; broken.presetID = preset.id
        await store.addDevice(broken)
        XCTAssertEqual(store.lastResult?.isError, true)
        XCTAssertEqual(store.state.devices.count, 3)

        // State survives a reload.
        let reloaded = AppStore(stateURL: dir.appendingPathComponent("state.json"))
        XCTAssertEqual(reloaded.state.devices.first?.uuids, device.uuids)
    }
}

final class BackupTests: XCTestCase {
    func testEncryptDecryptRoundTrip() throws {
        var state = AppState(); state.presets = [NetworkPreset(ssid: "HomeNet")]
        let payload = Backup.Payload(state: state, secrets: ["ca-private-key": Data("secret".utf8)])
        let data = try Backup.encrypt(payload, passphrase: "correct horse")
        XCTAssertNil(String(data: data, encoding: .utf8)?.range(of: "HomeNet"))
        let back = try Backup.decrypt(data, passphrase: "correct horse")
        XCTAssertEqual(back.state.presets.first?.ssid, "HomeNet")
        XCTAssertEqual(back.secrets["ca-private-key"], Data("secret".utf8))
        XCTAssertThrowsError(try Backup.decrypt(data, passphrase: "wrong pass"))
        XCTAssertThrowsError(try Backup.encrypt(payload, passphrase: "only11chars"))
        // Changing any header byte (salt or rounds) is detected.
        var tampered = [UInt8](data); tampered[Backup.magic.count + 2] ^= 1
        XCTAssertThrowsError(try Backup.decrypt(Data(tampered), passphrase: "correct horse"))
        var hugeRounds = [UInt8](data); hugeRounds[Backup.magic.count + 16] = 0xFF
        XCTAssertThrowsError(try Backup.decrypt(Data(hugeRounds), passphrase: "correct horse"))
    }
}

@MainActor
final class AuditRegressionTests: XCTestCase {
    /// Works around a Swift runtime crash when a main-actor class is deallocated synchronously in a test
    /// (swift_task_deinitOnExecutorImpl). The app itself never deallocates its store.
    static var keepAlive: [AppStore] = []
    func testCertificateNeverOutlivesCA() throws {
        let key = try KeyTools.generate(.rsa2048)
        let ca = try X509Builder.issue(subject: .init(commonName: "Short CA"), publicKey: try KeyTools.publicKey(of: key),
                                       purpose: .certificateAuthority, validDays: 100, hash: .sha256, issuer: nil, issuerKey: key)
        let leaf = try PKI.issue(commonName: "x", purpose: .wifiClient, ca: PKI.CA(certificate: ca, key: key),
                                 settings: AppSettings(), validDays: 3650)
        XCTAssertLessThanOrEqual(leaf.certificate.notAfter, ca.notAfter)
        XCTAssertTrue(PKI.verifyChain(leaf.certificate, ca: ca).0)
    }

    func testUnreadableStateIsSetAsideNotOverwritten() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("state.json")
        try Data("{ not json".utf8).write(to: url)
        let store = AppStore(stateURL: url); Self.keepAlive.append(store)
        XCTAssertEqual(store.lastResult?.isError, true)
        store.save()
        let files = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        XCTAssertTrue(files.contains { $0.contains("unreadable") }, "\(files)")
    }

    /// A data file that exists but can't be read (permissions) is set aside like an undecodable
    /// one, never treated as a first launch and overwritten by the next save.
    func testStateThatCantBeReadIsNotOverwritten() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("state.json")
        let original = Data(#"{"settings":{},"presets":[],"devices":[],"pfSenseStepsConfirmed":true}"#.utf8)
        try original.write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: url.path)
        let store = AppStore(stateURL: url); Self.keepAlive.append(store)
        XCTAssertEqual(store.lastResult?.isError, true)
        store.save()
        let aside = try XCTUnwrap(try FileManager.default.contentsOfDirectory(atPath: dir.path).first { $0.contains("unreadable") })
        let asideURL = dir.appendingPathComponent(aside)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: asideURL.path)
        XCTAssertEqual(try Data(contentsOf: asideURL), original)
    }

    /// An EC key file whose embedded public point is the CA's but whose private scalar isn't
    /// must not pass as the CA's key: it would sign certificates that fail every check.
    func testECKeyWithForeignPublicPointDoesNotMatch() throws {
        let caKey = try KeyTools.generate(.ecP256)
        let ca = try X509Builder.issue(subject: .init(commonName: "EC CA"), publicKey: try KeyTools.publicKey(of: caKey),
                                       purpose: .certificateAuthority, validDays: 100, hash: .sha256, issuer: nil, issuerKey: caKey)
        let other = try KeyTools.generate(.ecP256)
        let otherD = Array([UInt8](SecKeyCopyExternalRepresentation(other, nil)! as Data)[65...])
        let sec1 = DER.sequence([DER.integer(1), DER.octetString(otherD),
                                 DER.explicit(0, DER.oid(OID.prime256v1)), DER.explicit(1, DER.bitString(ca.publicKeyBits))])
        let forged = try KeyTools.importPrivateKey(pem: PEM.encode(Data(sec1), label: "EC PRIVATE KEY"))
        XCTAssertFalse(KeyTools.key(forged, matches: ca))
        XCTAssertTrue(KeyTools.key(caKey, matches: ca))
        XCTAssertThrowsError(try PKI.validateCA(certPEM: ca.pem, keyPEM: PEM.encode(Data(sec1), label: "EC PRIVATE KEY"), passphrase: nil))
    }

    /// A restore writes only the keychain items its own setup refers to.
    func testRestoreIgnoresSecretsTheSetupDoesntUse() async throws {
        Keychain.service = "app.CertDeploy.tests"
        defer { _ = try? Keychain.update { $0 = [:] }; Keychain.service = "app.CertDeploy" }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let payload = Backup.Payload(state: AppState(), secrets: [Keychain.Account.caPrivateKey: Data("key".utf8), "stray-item": Data("x".utf8)])
        let file = dir.appendingPathComponent("b.cdbackup")
        try Backup.encrypt(payload, passphrase: "correct horse battery").write(to: file)
        let store = AppStore(stateURL: dir.appendingPathComponent("state.json")); Self.keepAlive.append(store)
        await store.importBackup(from: file, passphrase: "correct horse battery")
        XCTAssertEqual(store.lastResult?.isError, false, store.lastResult?.happened ?? "")
        XCTAssertEqual(try Keychain.data(Keychain.Account.caPrivateKey), Data("key".utf8))
        XCTAssertNil(try Keychain.data("stray-item"))
    }

    /// Every secret is in one keychain item, so a build needs one authorization, and a pair
    /// written together reads back together.
    func testSecretsShareOneKeychainItem() throws {
        Keychain.service = "app.CertDeploy.tests"
        defer { _ = try? Keychain.update { $0 = [:] }; Keychain.service = "app.CertDeploy" }
        try Keychain.update { $0 = [:] }
        try Keychain.set("a", account: Keychain.Account.caPrivateKey)
        try Keychain.update { $0[Keychain.Account.signingP12] = Data([1]); $0[Keychain.Account.signingP12Password] = Data("pw".utf8) }
        XCTAssertEqual(Set(try Keychain.all().keys), [Keychain.Account.caPrivateKey, Keychain.Account.signingP12, Keychain.Account.signingP12Password])
        // A change that fails writes nothing.
        struct Stop: Error {}
        XCTAssertThrowsError(try Keychain.update { $0 = [:]; throw Stop() })
        XCTAssertEqual(try Keychain.all().count, 3)
        let query: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: Keychain.service,
                                      kSecMatchLimit: kSecMatchLimitAll, kSecReturnAttributes: true]
        var out: CFTypeRef?
        XCTAssertEqual(SecItemCopyMatching(query as CFDictionary, &out), errSecSuccess)
        XCTAssertEqual((out as? [[String: Any]])?.count, 1)
        Keychain.delete(Keychain.Account.caPrivateKey, Keychain.Account.signingP12, Keychain.Account.signingP12Password)
        XCTAssertEqual(SecItemCopyMatching(query as CFDictionary, &out), errSecItemNotFound)
    }

    func testExpiredCAIsRefusedAtImport() throws {
        let key = try KeyTools.generate(.rsa2048)
        let ca = try X509Builder.issue(subject: .init(commonName: "Old CA"), publicKey: try KeyTools.publicKey(of: key),
                                       purpose: .certificateAuthority, validFrom: Date().addingTimeInterval(-3 * 86_400),
                                       validDays: 1, hash: .sha256, issuer: nil, issuerKey: key)
        XCTAssertThrowsError(try PKI.validateCA(certPEM: ca.pem, keyPEM: try KeyTools.privateKeyPEM(key), passphrase: nil)) {
            XCTAssertTrue($0.friendlyMessage.contains("expired"), $0.friendlyMessage)
        }
    }

    func testDamagedCertificateSaysSo() {
        XCTAssertThrowsError(try CertificateInfo(der: Data([0x30, 0x82, 0x05]))) {
            XCTAssertTrue($0.friendlyMessage.contains("damaged or incomplete"), $0.friendlyMessage)
        }
    }

    func testPrivateWriteReplacesTheFile() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("p.mobileconfig")
        try Data("one".utf8).writePrivately(to: url)
        try Data("two".utf8).writePrivately(to: url)
        XCTAssertEqual(try Data(contentsOf: url), Data("two".utf8))
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int, 0o600)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir.path), ["p.mobileconfig"])
    }

    func testFileNamesStayUniqueWithoutDevicePlaceholder() throws {
        let store = AppStore(stateURL: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)); Self.keepAlive.append(store)
        store.state.settings.fileNamePattern = "{ssid}"
        let preset = NetworkPreset(ssid: "HomeNet")
        let a = DeviceRecord(name: "a", type: .mac, presetID: preset.id, mode: .appIssued, identifier: "x.a")
        let b = DeviceRecord(name: "b", type: .mac, presetID: preset.id, mode: .appIssued, identifier: "x.b")
        XCTAssertNotEqual(store.fileName(for: a, preset: preset), store.fileName(for: b, preset: preset))
    }

    func testEncryptedKeyImport() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let plain = dir.appendingPathComponent("k.pem"), enc = dir.appendingPathComponent("e.pem")
        try KeyTools.privateKeyPEM(try KeyTools.generate(.rsa2048)).write(to: plain, atomically: true, encoding: .utf8)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        p.arguments = ["rsa", "-in", plain.path, "-aes256", "-passout", "pass:hunter22", "-out", enc.path]
        p.standardError = FileHandle.nullDevice
        try p.run(); p.waitUntilExit()
        let pem = try String(contentsOf: enc, encoding: .utf8)
        XCTAssertThrowsError(try KeyTools.importPrivateKey(pem: pem))
        do { _ = try KeyTools.importPrivateKey(pem: pem, passphrase: "hunter22") }
        catch { XCTAssertTrue(error.friendlyMessage.contains("openssl pkey") || error is AppError, "\(error)") }
    }
}
