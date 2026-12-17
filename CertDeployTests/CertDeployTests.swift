// MARK: - CertDeployTests.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import CryptoKit
import Security
import XCTest
@testable import CertDeploy

final class CertDeployTests: XCTestCase {
    // MARK: Fixtures

    func makeCA(_ keyType: KeyType = .rsa2048) throws -> PKI.CA {
        let key = try KeyTools.generate(keyType)
        let cert = try X509Builder.issue(subject: .init(commonName: "Test Home CA", organization: "Test"),
                                         publicKey: try KeyTools.publicKey(of: key), purpose: .certificateAuthority,
                                         validDays: 3650, hash: .sha256, issuer: nil, issuerKey: key)
        return PKI.CA(certificate: cert, key: key)
    }

    func run(_ args: [String], stdin: String? = nil) throws -> (Int32, String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        p.arguments = args
        let out = Pipe(), err = Pipe(), inp = Pipe()
        p.standardOutput = out; p.standardError = err; p.standardInput = inp
        try p.run()
        if let stdin { inp.fileHandleForWriting.write(Data(stdin.utf8)) }
        try inp.fileHandleForWriting.close()
        let o = out.fileHandleForReading.readDataToEndOfFile()
        let e = err.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: o + e, as: UTF8.self))
    }

    func tempDir() throws -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: d) }
        return d
    }

    // MARK: Certificates

    func testClientCertificateChainsAndHasRightUsages() throws {
        for type in [KeyType.rsa2048, .ecP256] {
            let ca = try makeCA(type)
            XCTAssertTrue(ca.certificate.isCA)
            XCTAssertEqual(ca.certificate.issuerRaw, ca.certificate.subjectRaw)
            let issued = try PKI.issue(commonName: "homepod1", purpose: .wifiClient, ca: ca, settings: AppSettings(), validDays: 365 * 5, keyType: type)
            let c = issued.certificate
            XCTAssertEqual(c.subjectCommonName, "homepod1")
            XCTAssertEqual(c.issuerCommonName, "Test Home CA")
            XCTAssertFalse(c.isCA)
            XCTAssertEqual(c.extendedKeyUsages, [OID.clientAuth])
            XCTAssertEqual(c.authorityKeyId, ca.certificate.subjectKeyId)
            XCTAssertEqual(c.signatureHashName, "SHA-256")
            XCTAssertEqual(Int(c.notAfter.timeIntervalSince(c.notBefore) / 86_400), 365 * 5)
            let (ok, why) = PKI.verifyChain(c, ca: ca.certificate)
            XCTAssertTrue(ok, why ?? "")
            // Apple's EAP policy, client side.
            let (eapOK, eapWhy) = PKI.verifyChain(c, ca: ca.certificate, policy: SecPolicyCreateSSL(false, nil))
            XCTAssertTrue(eapOK, eapWhy ?? "")
            XCTAssertTrue(CertificateChecker.checkClient(c, ca: ca.certificate, expectedName: "homepod1").allSatisfy { $0.level == .pass })
        }
    }

    func testOpenSSLAgreesWithChain() throws {
        let ca = try makeCA()
        let issued = try PKI.issue(commonName: "iphone", purpose: .wifiClient, ca: ca, settings: AppSettings(), validDays: 100)
        let dir = try tempDir()
        try ca.certificate.pem.write(to: dir.appendingPathComponent("ca.pem"), atomically: true, encoding: .utf8)
        try issued.certificate.pem.write(to: dir.appendingPathComponent("leaf.pem"), atomically: true, encoding: .utf8)
        let (status, out) = try run(["verify", "-purpose", "sslclient", "-CAfile", dir.appendingPathComponent("ca.pem").path, dir.appendingPathComponent("leaf.pem").path])
        XCTAssertEqual(status, 0, out)
        XCTAssertTrue(out.contains("OK"), out)
    }

    func testImportsPfSenseStylePEM() throws {
        // pfSense exports a PKCS#8 key ("BEGIN PRIVATE KEY") and a PEM certificate.
        let dir = try tempDir()
        let key = dir.appendingPathComponent("ca.key").path, crt = dir.appendingPathComponent("ca.crt").path
        XCTAssertEqual(try run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "12000",
                                "-subj", "/CN=pfSense CA", "-addext", "basicConstraints=critical,CA:TRUE",
                                "-addext", "keyUsage=critical,keyCertSign,cRLSign"]).0, 0)
        let keyPEM = try String(contentsOfFile: key, encoding: .utf8)
        let ca = try PKI.validateCA(certPEM: try String(contentsOfFile: crt, encoding: .utf8), keyPEM: keyPEM, passphrase: nil)
        XCTAssertEqual(ca.certificate.subjectCommonName, "pfSense CA")
        // Round-trip the key the way the app stores it.
        let stored = try KeyTools.privateKeyPEM(ca.key)
        XCTAssertTrue(KeyTools.key(try KeyTools.importPrivateKey(pem: stored), matches: ca.certificate))
        // A wrong key is rejected.
        let other = try KeyTools.privateKeyPEM(try KeyTools.generate(.rsa2048))
        XCTAssertThrowsError(try PKI.validateCA(certPEM: try String(contentsOfFile: crt, encoding: .utf8), keyPEM: other, passphrase: nil))
    }

    // MARK: PKCS#12

    func testP12RoundTrip() throws {
        let ca = try makeCA()
        for type in [KeyType.rsa2048, .ecP256] {
            let issued = try PKI.issue(commonName: "mac", purpose: .wifiClient, ca: ca, settings: AppSettings(), validDays: 30, keyType: type)
            let opened = try PKCS12.open(issued.p12, password: issued.password)
            XCTAssertEqual(opened.certificate.der, issued.certificate.der)
            XCTAssertThrowsError(try PKCS12.open(issued.p12, password: "wrong"))
            // openssl reads it too, and it uses the classic 3DES encryption.
            let dir = try tempDir()
            let path = dir.appendingPathComponent("x.p12")
            try issued.p12.write(to: path)
            let sh = Process()
            sh.executableURL = URL(fileURLWithPath: "/bin/sh")
            sh.arguments = ["-c", "/usr/bin/openssl pkcs12 -info -in \"$1\" -noout -nodes -passin env:PW 2>&1 </dev/null", "sh", path.path]
            sh.environment = ["PW": issued.password]
            let pipe = Pipe(); sh.standardOutput = pipe
            try sh.run()
            let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            sh.waitUntilExit()
            let status = sh.terminationStatus
            XCTAssertEqual(status, 0, out)
            XCTAssertTrue(out.contains("pbeWithSHA1And3-KeyTripleDES-CBC"), out)
        }
    }

    func testTimeEncodingRoundTrips() throws {
        for (y, tag) in [(1999, UInt8(0x17)), (2026, 0x17), (2049, 0x17), (2050, 0x18), (2060, 0x18)] {
            let date = DER.utc.date(from: DateComponents(year: y, month: 7, day: 4, hour: 12, minute: 30, second: 5))!
            let enc = DER.time(date)
            XCTAssertEqual(enc[0], tag)
            XCTAssertEqual(DER.parseTime(try DER.parse(enc).0), date, "\(y)")
        }
        XCTAssertNil(DER.parseTime(try DER.parse(DER.tlv(0x17, Array("26xx01000000Z".utf8))).0))
    }

    func testImportsPfSenseP521CA() throws {
        // pfSense offers ECDSA CAs on secp521r1 too, with the curve named (as pfSense writes it).
        let dir = try tempDir()
        let key = dir.appendingPathComponent("ca.key").path, crt = dir.appendingPathComponent("ca.crt").path
        XCTAssertEqual(try run(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp521r1", "-pkeyopt", "ec_param_enc:named_curve", "-nodes", "-keyout", key, "-out", crt,
                                "-days", "3650", "-subj", "/CN=pfSense EC CA", "-addext", "basicConstraints=critical,CA:TRUE",
                                "-addext", "keyUsage=critical,keyCertSign,cRLSign"]).0, 0)
        let ca = try PKI.validateCA(certPEM: try String(contentsOfFile: crt, encoding: .utf8), keyPEM: try String(contentsOfFile: key, encoding: .utf8), passphrase: nil)
        // Stored the way the application keeps it, it names the right curve and reads back.
        let stored = try KeyTools.privateKeyPEM(ca.key)
        let sec1 = try DER.parse(try XCTUnwrap(PEM.blocks(in: stored).first).der)
        XCTAssertEqual(try sec1.children().first { $0.tag == 0xA0 }?.children().first?.oidString, OID.secp521r1)
        XCTAssertTrue(KeyTools.key(try KeyTools.importPrivateKey(pem: stored), matches: ca.certificate))
        let leaf = try PKI.issue(commonName: "homepod1", purpose: .wifiClient, ca: ca, settings: AppSettings(), validDays: 365)
        XCTAssertTrue(PKI.verifyChain(leaf.certificate, ca: ca.certificate).0)
        try leaf.certificate.pem.write(to: dir.appendingPathComponent("leaf.pem"), atomically: true, encoding: .utf8)
        XCTAssertEqual(try run(["verify", "-CAfile", crt, dir.appendingPathComponent("leaf.pem").path]).0, 0)
        // A key that spells its curve out (LibreSSL's default) is read too.
        let key2 = dir.appendingPathComponent("ca2.key").path, crt2 = dir.appendingPathComponent("ca2.crt").path
        XCTAssertEqual(try run(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key2, "-out", crt2,
                                "-days", "3650", "-subj", "/CN=Explicit CA", "-addext", "basicConstraints=critical,CA:TRUE"]).0, 0)
        XCTAssertNoThrow(try PKI.validateCA(certPEM: try String(contentsOfFile: crt2, encoding: .utf8), keyPEM: try String(contentsOfFile: key2, encoding: .utf8), passphrase: nil))
    }

    /// An expired or not-yet-valid certificate still chains to the CA that issued it, so the
    /// date problem is reported as one, not as a certificate from another CA.
    func testChainIgnoresTodaysDate() throws {
        // A CA from a month ago, so it was valid while the expired certificate was.
        let caKey = try KeyTools.generate(.ecP256)
        let ca = PKI.CA(certificate: try X509Builder.issue(subject: .init(commonName: "Old CA"), publicKey: try KeyTools.publicKey(of: caKey),
                                                           purpose: .certificateAuthority, validFrom: Date().addingTimeInterval(-30 * 86_400),
                                                           validDays: 3650, hash: .sha256, issuer: nil, issuerKey: caKey), key: caKey)
        let other = try makeCA(.ecP256)
        func leaf(from start: Date, days: Int) throws -> CertificateInfo {
            let key = try KeyTools.generate(.ecP256)
            return try X509Builder.issue(subject: .init(commonName: "dev"), publicKey: try KeyTools.publicKey(of: key), purpose: .wifiClient,
                                         validFrom: start, validDays: days, hash: .sha256, issuer: ca.certificate, issuerKey: ca.key)
        }
        let expired = try leaf(from: Date().addingTimeInterval(-10 * 86_400), days: 2)
        let future = try leaf(from: Date().addingTimeInterval(10 * 86_400), days: 20)
        XCTAssertTrue(PKI.verifyChain(expired, ca: ca.certificate).0)
        XCTAssertTrue(PKI.verifyChain(future, ca: ca.certificate).0)
        XCTAssertFalse(PKI.verifyChain(expired, ca: other.certificate).0)
        let checks = CertificateChecker.checkClient(expired, ca: ca.certificate, expectedName: "dev")
        XCTAssertTrue(checks.contains { $0.title == "Chains to your CA" && $0.level == .pass })
        XCTAssertTrue(checks.contains { $0.title == "Expired" && $0.level == .fail })
    }

    func testFileDateIsLocal() {
        let evening = ISO8601DateFormatter().date(from: "2026-11-06T04:30:00Z")! // 8:30 PM Nov 5 in Los Angeles
        XCTAssertEqual(AppStore.today(evening, in: TimeZone(identifier: "America/Los_Angeles")!), "2026-11-05")
    }

    func testCAKeyMustMatchItsCertificate() throws {
        Keychain.service = "app.CertDeploy.tests"
        defer { try? Keychain.delete(Keychain.Account.caPrivateKey); Keychain.service = "app.CertDeploy" }
        let key = try KeyTools.generate(.rsa2048)
        let ca = try X509Builder.issue(subject: .init(commonName: "CA"), publicKey: try KeyTools.publicKey(of: key),
                                       purpose: .certificateAuthority, validDays: 100, hash: .sha256, issuer: nil, issuerKey: key)
        try Keychain.set(try KeyTools.privateKeyPEM(try KeyTools.generate(.rsa2048)), account: Keychain.Account.caPrivateKey)
        XCTAssertThrowsError(try PKI.loadCA(certificateDER: ca.der))
        try Keychain.set(try KeyTools.privateKeyPEM(key), account: Keychain.Account.caPrivateKey)
        XCTAssertNoThrow(try PKI.loadCA(certificateDER: ca.der))
    }

    func testRandomPassword() throws {
        let a = KeyTools.randomPassword(), b = KeyTools.randomPassword()
        XCTAssertEqual(a.count, 24)
        XCTAssertNotEqual(a, b)
        XCTAssertTrue(a.allSatisfy { $0.isLetter || $0.isNumber })
    }

    // MARK: Profiles

    func input(mode: EAPMode = .tls, ca: PKI.CA? = nil, p12: PKI.IssuedIdentity? = nil) -> ProfileInput {
        ProfileInput(displayName: "Home Wi-Fi (homepod1)", identifier: "home.wifi.homepod1", uuids: PayloadUUIDs(),
                     organization: "Home", description: "desc", consentText: nil,
                     caCertificateDER: ca?.certificate.der ?? Data([1, 2, 3]), caName: "CA", mode: mode,
                     p12Data: p12?.p12 ?? Data([9, 9]), p12Password: p12?.password ?? "pw", p12FileName: "homepod1.p12",
                     peapUserName: "homepod1", peapPassword: "secret", outerIdentity: "anonymous",
                     ssid: "HomeNet", hidden: false, autoJoin: true, security: .wpa2,
                     trustedServerNames: ["radius.home.arpa"],
                     eapIdentity: "homepod1", disableMACRandomization: true)
    }

    func testTLSMinimumCanBeLoweredTo12() throws {
        var inp = input()
        inp.tlsMinimum = .v1_2
        let data = try ProfileBuilder.build(inp)
        let top = try XCTUnwrap(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
        let wifi = try XCTUnwrap((top["PayloadContent"] as? [[String: Any]])?.first { $0["PayloadType"] as? String == "com.apple.wifi.managed" })
        let eap = try XCTUnwrap(wifi["EAPClientConfiguration"] as? [String: Any])
        XCTAssertEqual(eap["TLSMinimumVersion"] as? String, "1.2")
        XCTAssertEqual(eap["TLSMaximumVersion"] as? String, "1.3")
        let r = ProfileInspector.inspect(data)
        XCTAssertTrue(r.problems.isEmpty, "\(r.problems)")
        XCTAssertTrue(r.notes.contains { $0.hasPrefix("TLS 1.2 is allowed") })
    }

    func testPresetTLSMinimumKeepsOldDataAndFingerprints() throws {
        // A preset saved before the setting existed has no key for it, and loads with the default.
        // Sorted keys, as the profile fingerprint encodes; otherwise key order varies between runs.
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        var preset = NetworkPreset()
        preset.ssid = "HomeNet"
        let old = try encoder.encode(preset)
        XCTAssertFalse(String(decoding: old, as: UTF8.self).contains("TLSMinimum"))
        let decoded = try JSONDecoder().decode(NetworkPreset.self, from: old)
        XCTAssertEqual(decoded.tlsMinimum, .v1_3)
        // Choosing the default explicitly changes nothing that's saved, so profiles stay up to date.
        var explicit = decoded
        explicit.tlsMinimum = .v1_3
        XCTAssertEqual(try encoder.encode(explicit), old)
        explicit.tlsMinimum = .v1_2
        XCTAssertNotEqual(try encoder.encode(explicit), old)
        XCTAssertEqual(try JSONDecoder().decode(NetworkPreset.self, from: encoder.encode(explicit)).tlsMinimum, .v1_2)
    }

    func testEAPTLSProfileStructure() throws {
        let inp = input()
        let data = try ProfileBuilder.build(inp)
        let top = try XCTUnwrap(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
        XCTAssertEqual(top["PayloadType"] as? String, "Configuration")
        XCTAssertEqual(top["PayloadIdentifier"] as? String, "home.wifi.homepod1")
        XCTAssertEqual(top["PayloadUUID"] as? String, inp.uuids.profile.uuidString)
        let payloads = try XCTUnwrap(top["PayloadContent"] as? [[String: Any]])
        XCTAssertEqual(payloads.map { $0["PayloadType"] as? String }, ["com.apple.security.root", "com.apple.security.pkcs12", "com.apple.wifi.managed"])
        let wifi = payloads[2]
        XCTAssertEqual(wifi["SSID_STR"] as? String, "HomeNet")
        XCTAssertEqual(wifi["EncryptionType"] as? String, "WPA2")
        XCTAssertEqual(wifi["AutoJoin"] as? Bool, true)
        XCTAssertEqual(wifi["HIDDEN_NETWORK"] as? Bool, false)
        XCTAssertEqual(wifi["DisableAssociationMACRandomization"] as? Bool, true)
        XCTAssertEqual(wifi["PayloadCertificateUUID"] as? String, inp.uuids.identity.uuidString)
        let eap = try XCTUnwrap(wifi["EAPClientConfiguration"] as? [String: Any])
        XCTAssertEqual(eap["AcceptEAPTypes"] as? [Int], [13])
        XCTAssertEqual(eap["PayloadCertificateAnchorUUID"] as? [String], [inp.uuids.rootCA.uuidString])
        XCTAssertEqual(eap["TLSTrustedServerNames"] as? [String], ["radius.home.arpa"])
        XCTAssertEqual(eap["TLSAllowTrustExceptions"] as? Bool, false)
        XCTAssertEqual(eap["TLSMinimumVersion"] as? String, "1.3")
        XCTAssertEqual(eap["TLSMaximumVersion"] as? String, "1.3")
        XCTAssertEqual(eap["UserName"] as? String, "homepod1")
        XCTAssertNil(eap["UserPassword"])
        XCTAssertEqual(payloads[1]["Password"] as? String, "pw")
        // Every referenced UUID exists.
        let r = ProfileInspector.inspect(data)
        XCTAssertEqual(r.problems, [])
        XCTAssertEqual(r.signature, .unsigned)
    }

    func testIdentifiersAndUUIDsAreStable() throws {
        XCTAssertEqual(ProfileBuilder.identifier(prefix: "home.wifi", deviceName: "Living Room HomePod"), "home.wifi.living-room-homepod")
        XCTAssertEqual(ProfileBuilder.identifier(prefix: "home.wifi.", deviceName: "homepod1"), "home.wifi.homepod1")
        let inp = input()
        let a = try PropertyListSerialization.propertyList(from: try ProfileBuilder.build(inp), format: nil) as! [String: Any]
        let b = try PropertyListSerialization.propertyList(from: try ProfileBuilder.build(inp), format: nil) as! [String: Any]
        XCTAssertEqual(a["PayloadUUID"] as? String, b["PayloadUUID"] as? String)
        // UUIDs survive a save/load of the device record.
        let rec = DeviceRecord(name: "x", type: .homePod, presetID: UUID(), mode: .appIssued, identifier: "home.wifi.x")
        let decoded = try JSONDecoder().decode(DeviceRecord.self, from: try JSONEncoder().encode(rec))
        XCTAssertEqual(decoded.uuids, rec.uuids)
    }

    func testPEAPPasswordIsEscapedAndRoundTrips() throws {
        var inp = input(mode: .peap)
        let tricky = "a&b<c>d\"e'f"
        inp.peapPassword = tricky
        let data = try ProfileBuilder.build(inp)
        let xml = String(decoding: data, as: UTF8.self)
        XCTAssertTrue(xml.contains("a&amp;b&lt;c&gt;d"), xml)
        let top = try PropertyListSerialization.propertyList(from: data, format: nil) as! [String: Any]
        let wifi = (top["PayloadContent"] as! [[String: Any]]).last!
        let eap = wifi["EAPClientConfiguration"] as! [String: Any]
        XCTAssertEqual(eap["UserPassword"] as? String, tricky)
        XCTAssertEqual(eap["AcceptEAPTypes"] as? [Int], [25])
        XCTAssertEqual(eap["TLSMaximumVersion"] as? String, "1.3")
        XCTAssertEqual(eap["OuterIdentity"] as? String, "anonymous")
        XCTAssertNil(wifi["PayloadCertificateUUID"])
        XCTAssertFalse(ProfileBuilder.passwordWarnings(tricky).isEmpty)
        XCTAssertTrue(ProfileBuilder.passwordWarnings("plainPassword1").isEmpty)
    }

    func testRefusesEmptyPEAPPasswordAndBadInput() {
        var inp = input(mode: .peap)
        inp.peapPassword = ""
        XCTAssertThrowsError(try ProfileBuilder.build(inp))
        var noSSID = input(); noSSID.ssid = " "
        XCTAssertThrowsError(try ProfileBuilder.build(noSSID))
        var noNames = input(); noNames.trustedServerNames = [" "]
        XCTAssertThrowsError(try ProfileBuilder.build(noNames))
        for broad in ["*", "*.arpa", "a.*.arpa", "*.*.arpa", "radius..arpa"] {
            var b = input(); b.trustedServerNames = [broad]
            XCTAssertThrowsError(try ProfileBuilder.build(b), broad)
        }
        var ok = input(); ok.trustedServerNames = ["*.home.arpa", "radius.home.arpa"]
        XCTAssertNoThrow(try ProfileBuilder.build(ok))
        var noP12 = input(); noP12.p12Data = nil
        XCTAssertThrowsError(try ProfileBuilder.build(noP12))
    }

    // MARK: Signing

    func testSignAndVerifyRoundTrip() throws {
        let ca = try makeCA()
        let signer = try PKI.issue(commonName: "Home Profile Signing", purpose: .profileSigning, ca: ca, settings: AppSettings(), validDays: 3650)
        XCTAssertEqual(signer.certificate.extendedKeyUsages, [OID.codeSigning])
        let identity = try PKCS12.open(signer.p12, password: signer.password).identity
        let device = try PKI.issue(commonName: "homepod1", purpose: .wifiClient, ca: ca, settings: AppSettings(), validDays: 365)
        let xml = try ProfileBuilder.build(input(ca: ca, p12: device))
        let signed = try ProfileSigner.sign(xml, identity: identity, supportingCertificates: [ca.certificate.secCertificate!])

        let good = ProfileInspector.inspect(signed, anchor: ca.certificate.secCertificate)
        XCTAssertEqual(good.signature, .validTrusted)
        XCTAssertEqual(good.signerCommonName, "Home Profile Signing")
        XCTAssertEqual(good.problems, [])
        XCTAssertEqual(good.plist?["PayloadIdentifier"] as? String, "home.wifi.homepod1")

        // Another CA: signature intact but not ours.
        let other = try makeCA()
        if case .validUntrusted = ProfileInspector.inspect(signed, anchor: other.certificate.secCertificate).signature {} else {
            XCTFail("Expected untrusted")
        }

        // Tamper with the content: change one byte of the SSID inside the signed blob.
        var bytes = [UInt8](signed)
        let needle = Array("HomeNet".utf8)
        let idx = try XCTUnwrap((0...(bytes.count - needle.count)).first { Array(bytes[$0..<($0 + needle.count)]) == needle })
        bytes[idx] = UInt8(ascii: "X")
        let tampered = ProfileInspector.inspect(Data(bytes), anchor: ca.certificate.secCertificate)
        if case .invalid = tampered.signature {} else { XCTFail("Tampering not detected: \(tampered.signature)") }

        // `security cms -D` decodes it too.
        let dir = try tempDir()
        let f = dir.appendingPathComponent("p.mobileconfig")
        try signed.write(to: f)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/security")
        p.arguments = ["cms", "-D", "-i", f.path]
        let out = Pipe(); p.standardOutput = out
        try p.run(); let d = out.fileHandleForReading.readDataToEndOfFile(); p.waitUntilExit()
        XCTAssertEqual(p.terminationStatus, 0)
        XCTAssertEqual(d, xml)
    }

    func testInspectorFindsBrokenReferences() throws {
        var top = try ProfileBuilder.dictionary(input())
        var payloads = top["PayloadContent"] as! [[String: Any]]
        payloads.remove(at: 1) // drop the identity payload
        top["PayloadContent"] = payloads
        let data = try PropertyListSerialization.data(fromPropertyList: top, format: .xml, options: 0)
        let r = ProfileInspector.inspect(data)
        XCTAssertTrue(r.problems.contains { $0.contains("isn't in the profile") }, "\(r.problems)")
        XCTAssertFalse(ProfileInspector.inspect(Data("not a plist".utf8)).problems.isEmpty)
    }

    // MARK: Server checks

    func testKeyEnciphermentOnlyCertificateFailsTLS13Check() throws {
        let dir = try tempDir()
        let crt = dir.appendingPathComponent("old.crt").path
        let (status, out) = try run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", dir.appendingPathComponent("k").path,
                                     "-out", crt, "-days", "30", "-subj", "/CN=radius",
                                     "-addext", "keyUsage=critical,keyEncipherment", "-addext", "extendedKeyUsage=serverAuth",
                                     "-addext", "subjectAltName=DNS:radius.home.arpa"])
        XCTAssertEqual(status, 0, out)
        let old = try CertificateInfo(der: try XCTUnwrap(PEM.certificates(in: try String(contentsOfFile: crt, encoding: .utf8)).first))
        XCTAssertEqual(CertificateChecker.digitalSignatureCheck(old, role: "server").level, .fail)
        let ca = try makeCA()
        let modern = try PKI.issue(commonName: "x", purpose: .wifiClient, ca: ca, settings: AppSettings(), validDays: 30).certificate
        XCTAssertEqual(CertificateChecker.digitalSignatureCheck(modern, role: "device").level, .pass)
        XCTAssertEqual(CertificateChecker.digitalSignatureCheck(ca.certificate, role: "server").level, .pass)
    }

    func testServerCertificateChecks() throws {
        let ca = try makeCA()
        let key = try KeyTools.generate(.rsa2048)
        let longLived = try X509Builder.issue(subject: .init(commonName: "radius"), publicKey: try KeyTools.publicKey(of: key),
                                              purpose: .server(dnsNames: ["*.home.arpa"]), validDays: 3650, hash: .sha256,
                                              issuer: ca.certificate, issuerKey: ca.key)
        XCTAssertEqual(longLived.dnsNames, ["*.home.arpa"])
        let checks = CertificateChecker.checkServer(longLived, ca: ca.certificate, trustedNames: ["radius.home.arpa"])
        XCTAssertFalse(checks.contains { $0.level == .fail }, checks.map(\.title).description)
        XCTAssertFalse(checks.contains { $0.title.contains("825") }, "Wi-Fi sign-in has no 825-day limit")

        let short = try X509Builder.issue(subject: .init(commonName: "radius"), publicKey: try KeyTools.publicKey(of: key),
                                          purpose: .server(dnsNames: ["radius.home.arpa"]), validDays: 800, hash: .sha256,
                                          issuer: ca.certificate, issuerKey: ca.key)
        XCTAssertTrue(CertificateChecker.checkServer(short, ca: ca.certificate, trustedNames: ["radius.home.arpa"]).allSatisfy { $0.level == .pass })
        // A client certificate used as a server certificate fails.
        let client = try PKI.issue(commonName: "x", purpose: .wifiClient, ca: ca, settings: AppSettings(), validDays: 30).certificate
        XCTAssertTrue(CertificateChecker.checkServer(client, ca: ca.certificate, trustedNames: []).contains { $0.level == .fail })
        XCTAssertTrue(CertificateChecker.matches(name: "*.home.arpa", pattern: "radius.home.arpa"))
        XCTAssertFalse(CertificateChecker.matches(name: "*.home.arpa", pattern: "a.b.home.arpa"))
    }

    /// Without a DNS SAN, Apple devices match the Common Name, so that is a warning, not a failure.
    func testServerWithoutSANFallsBackToCommonName() throws {
        let ca = try makeCA()
        let key = try KeyTools.generate(.rsa2048)
        let cnOnly = try X509Builder.issue(subject: .init(commonName: "radius.home.arpa"), publicKey: try KeyTools.publicKey(of: key),
                                           purpose: .server(dnsNames: []), validDays: 800, hash: .sha256,
                                           issuer: ca.certificate, issuerKey: ca.key)
        XCTAssertEqual(cnOnly.serverNames, ["radius.home.arpa"])
        let checks = CertificateChecker.checkServer(cnOnly, ca: ca.certificate, trustedNames: ["radius.home.arpa"])
        XCTAssertFalse(checks.contains { $0.level == .fail }, checks.map(\.title).description)
        XCTAssertTrue(checks.contains { $0.level == .warn && $0.title == "No Subject Alternative Names" })
        XCTAssertTrue(checks.contains { $0.level == .pass && $0.title == "Server name matches" })
    }

    /// pfSense's "Revoke by Serial" refuses serials above a signed 64-bit integer.
    func testSerialsFitPfSenseRevokeBySerial() throws {
        let ca = try makeCA()
        for _ in 0..<20 {
            let cert = try PKI.issue(commonName: "x", purpose: .wifiClient, ca: ca, settings: AppSettings(), validDays: 30).certificate
            let decimal = CertificateInfo.decimal(fromHex: cert.serialHex)
            XCTAssertNotNil(Int64(decimal), decimal)
            XCTAssertGreaterThan(Int64(decimal) ?? 0, 0)
        }
        XCTAssertEqual(CertificateInfo.decimal(fromHex: "7FFFFFFFFFFFFFFF"), "9223372036854775807")
        XCTAssertEqual(CertificateInfo.decimal(fromHex: "00FF"), "255")
        XCTAssertEqual(CertificateInfo.decimal(fromHex: "0123456789ABCDEF0123456789ABCDEF"), "1512366075204170929049582354406559215")
    }

    /// A cleared text field means its default, shown as the field's placeholder.
    func testEmptySettingsFallBackToDefaults() {
        var s = AppSettings()
        s.organization = " "; s.identifierPrefix = ""; s.fileNamePattern = ""; s.profileDescription = ""
        let e = s.effective
        XCTAssertEqual(e.organization, AppSettings.standard.organization)
        XCTAssertEqual(e.identifierPrefix, AppSettings.standard.identifierPrefix)
        XCTAssertEqual(e.fileNamePattern, AppSettings.standard.fileNamePattern)
        XCTAssertEqual(e.profileDescription, AppSettings.standard.profileDescription)
        XCTAssertEqual(e.consentMessage, "")
    }
}

/// The memory-safety rework replaced pointer-based code with safe Swift. These pin down that the
/// replacements produce exactly what the old code did, so existing data keeps working.
final class MemorySafetyTests: XCTestCase {
    private func bytes(hex: String) -> [UInt8] {
        var out: [UInt8] = [], chars = Array(hex)
        while chars.count >= 2 { out.append(UInt8(String(chars.prefix(2)), radix: 16) ?? 0); chars.removeFirst(2) }
        return out
    }

    /// Equal keys give equal MACs, so the derived key is compared without reading its bytes.
    private func assertKey(_ key: SymmetricKey, equals hex: String, file: StaticString = #filePath, line: UInt = #line) {
        let probe = Data("probe".utf8)
        XCTAssertEqual(Data(HMAC<SHA256>.authenticationCode(for: probe, using: key)),
                       Data(HMAC<SHA256>.authenticationCode(for: probe, using: SymmetricKey(data: bytes(hex: hex)))),
                       file: file, line: line)
    }

    /// Known answers (RFC 7914 §11, and Python's hashlib for a non-ASCII passphrase), so backups
    /// made before the change still open.
    func testBackupKeyDerivationKnownAnswers() throws {
        assertKey(try Backup.deriveKey("passwd", salt: Array("salt".utf8), rounds: 1),
                  equals: "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc")
        assertKey(try Backup.deriveKey("pässwörd ✓ 123", salt: Array(0..<16), rounds: 1000),
                  equals: "3ce0eff57ec75cc577c454679b4c71270da7b545b42eb68884ecbf9b1bf4b128")
    }

    func testBackupHeaderStoresRoundsBigEndian() {
        XCTAssertEqual(Backup.bigEndianBytes(600_000), [0x00, 0x09, 0x27, 0xC0])
        XCTAssertEqual(Backup.bigEndianBytes(0x0102_0304), [1, 2, 3, 4])
    }

    /// Serials, fingerprints and stored profile fingerprints are compared with earlier values.
    func testHexMatchesTheOldFormatting() {
        for b in UInt8.min ... UInt8.max {
            let digits = String(b, radix: 16, uppercase: true)
            let expected = (digits.count == 1 ? "0" : "") + digits
            XCTAssertEqual(Hex.string([b]), expected)
            XCTAssertEqual(Hex.string([b], uppercase: false), expected.lowercased())
        }
        XCTAssertEqual(Hex.string([0x0A, 0xFF, 0x00], separator: ":"), "0A:FF:00")
        XCTAssertEqual(Hex.string([UInt8]()), "")
    }

    func testTimeTextIsZeroPadded() throws {
        let date = DER.utc.date(from: DateComponents(year: 2007, month: 1, day: 2, hour: 3, minute: 4, second: 5))!
        XCTAssertEqual(try DER.parse(DER.time(date)).0.content, Array("070102030405Z".utf8))
        let late = DER.utc.date(from: DateComponents(year: 2051, month: 12, day: 31, hour: 23, minute: 59, second: 9))!
        XCTAssertEqual(try DER.parse(DER.time(late)).0.content, Array("20511231235909Z".utf8))
    }

    func testSecureRandomBytes() {
        let a = SecureRandom.bytes(32), b = SecureRandom.bytes(32)
        XCTAssertEqual(a.count, 32)
        XCTAssertNotEqual(a, b)
        XCTAssertTrue(SecureRandom.bytes(0).isEmpty)
        // Every byte value turns up in a large sample, so no range is cut off.
        XCTAssertEqual(Set(SecureRandom.bytes(20_000)).count, 256)
    }

    func testRandomPasswordUsesTheWholeAlphabet() {
        let seen = Set((0..<200).flatMap { _ in KeyTools.randomPassword() })
        XCTAssertEqual(seen.count, 57)
        XCTAssertEqual(KeyTools.randomPassword(length: 0), "")
    }

    /// A data file or backup could hold any number; it must neither overflow nor be used as-is.
    func testAbsurdLifetimesAreClamped() throws {
        var s = AppSettings()
        s.clientValidityYears = .max; s.signingValidityYears = .min
        XCTAssertEqual(s.clientValidityDays, 20 * 365)
        XCTAssertEqual(s.signingValidityDays, 365)
        let key = try KeyTools.generate(.ecP256)
        for days in [0, -5, .max] {
            XCTAssertThrowsError(try X509Builder.issue(subject: .init(commonName: "x"), publicKey: try KeyTools.publicKey(of: key),
                                                       purpose: .certificateAuthority, validDays: days, hash: .sha256,
                                                       issuer: nil, issuerKey: key))
        }
    }

    func testLargeFilesAreRefusedUnread() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("CertDeployTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("big.p12")
        try Data(repeating: 7, count: 1001).write(to: file)
        XCTAssertThrowsError(try file.readSmallFile(limit: 1000))
        XCTAssertEqual(try file.readSmallFile(limit: 1001).count, 1001)
        XCTAssertThrowsError(try dir.appendingPathComponent("missing").readSmallFile())
    }

    func testPrivateWriteCreatesAnOwnerOnlyFileAndNoLeftovers() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("CertDeployTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("a.mobileconfig")
        try Data().writePrivately(to: file)
        try Data("second".utf8).writePrivately(to: file)
        XCTAssertEqual(try Data(contentsOf: file), Data("second".utf8))
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int), 0o600)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: dir.path), ["a.mobileconfig"])
        XCTAssertThrowsError(try Data().writePrivately(to: dir.appendingPathComponent("no/such/folder.p12")))
    }

    /// An empty or one-byte message used to reach a force-unwrapped pointer; now it's just unreadable.
    func testInspectorSurvivesTinyAndDamagedInput() {
        for data in [Data(), Data([0x30]), Data([0x30, 0x80]), Data([0x30, 0x82, 0xFF, 0xFF, 0x01])] {
            let r = ProfileInspector.inspect(data)
            XCTAssertFalse(r.problems.isEmpty)
        }
    }

    func testDamagedP12IsAnErrorNotACrash() {
        XCTAssertThrowsError(try PKCS12.open(Data(), password: "x"))
        XCTAssertThrowsError(try PKCS12.open(Data([0x30, 0x03, 0x02, 0x01, 0x03]), password: "x"))
    }
}
