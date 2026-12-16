// MARK: - ProfileBuilder.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// UUIDs that stay the same for a device across rebuilds and renewals, so a reinstall
/// replaces the old profile instead of adding a second one.
nonisolated struct PayloadUUIDs: Codable, Hashable, Sendable {
    var profile = UUID()
    var rootCA = UUID()
    var identity = UUID()
    var wifi = UUID()
}

nonisolated enum EAPMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case tls, peap
    var id: String { rawValue }
    var label: String { self == .tls ? "EAP-TLS (certificate)" : "PEAP (username and password)" }
    var eapType: Int { self == .tls ? 13 : 25 }
}

/// A TLS version a profile can require. The maximum is always 1.3; the minimum is chosen per network,
/// for RADIUS servers that only go up to 1.2.
nonisolated enum TLSVersion: String, Codable, CaseIterable, Identifiable, Sendable {
    case v1_2 = "1.2", v1_3 = "1.3"
    var id: String { rawValue }
    var label: String { "TLS \(rawValue)" }
    static let maximum: TLSVersion = .v1_3
    static let defaultMinimum: TLSVersion = .v1_3
}

nonisolated enum WiFiSecurity: String, Codable, CaseIterable, Identifiable, Sendable {
    // These are the exact values Apple's EncryptionType key accepts.
    case wpa2 = "WPA2", wpa3 = "WPA3", any = "Any"
    var id: String { rawValue }
    var label: String {
        switch self {
        case .wpa2: "WPA2 Enterprise"
        case .wpa3: "WPA3 Enterprise"
        case .any: "Any (let the device pick)"
        }
    }
}

nonisolated struct ProfileInput: Sendable {
    var displayName: String
    var identifier: String
    var uuids: PayloadUUIDs
    var organization: String
    var description: String
    var consentText: String?

    var caCertificateDER: Data
    var caName: String

    var mode: EAPMode
    // EAP-TLS
    var p12Data: Data?
    var p12Password: String?
    var p12FileName: String?
    // PEAP
    var peapUserName: String?
    var peapPassword: String?
    var outerIdentity: String?

    var ssid: String
    var hidden: Bool
    var autoJoin: Bool
    var security: WiFiSecurity
    var trustedServerNames: [String]
    /// EAP-TLS: optional identity (username) the device sends.
    var eapIdentity: String?
    var disableMACRandomization: Bool
    /// The lowest TLS version the device accepts; the highest is always TLSVersion.maximum.
    var tlsMinimum: TLSVersion = .defaultMinimum
}

nonisolated enum ProfileBuilder {
    /// Characters that have caused trouble in hand-edited or third-party-generated profiles.
    static let troublesomeCharacters: Set<Character> = ["&", "<", ">", "\"", "'"]

    static func passwordWarnings(_ password: String) -> [String] {
        let bad = password.filter { troublesomeCharacters.contains($0) }
        guard !bad.isEmpty else { return [] }
        return ["The password contains \(Set(bad).map { "\($0)" }.sorted().joined(separator: " ")). This application escapes them correctly, but other tools (and hand edits) often don't. If a device rejects the password, try one without these characters."]
    }

    static func validate(_ input: ProfileInput) throws {
        if input.ssid.trimmingCharacters(in: .whitespaces).isEmpty { throw AppError.profileInvalid("The network name (SSID) is empty.") }
        if input.ssid.utf8.count > 32 { throw AppError.profileInvalid("The network name (SSID) is longer than 32 bytes, which Wi-Fi doesn't allow.") }
        let names = cleanedServerNames(input.trustedServerNames)
        if names.isEmpty {
            throw AppError.profileInvalid("Add at least one trusted server name to the network preset. Without one, the device would accept any server certificate your CA ever issued.")
        }
        if let bad = names.first(where: { !isAcceptableServerName($0) }) {
            throw AppError.profileInvalid("\"\(bad)\" is too broad to be a trusted server name. Use the RADIUS server's full name, such as radius.home.arpa, or a wildcard with at least two labels after it, such as *.home.arpa.")
        }
        switch input.mode {
        case .tls:
            guard let p12 = input.p12Data, !p12.isEmpty, let pw = input.p12Password, !pw.isEmpty else {
                throw AppError.profileInvalid("The device certificate (.p12) or its password is missing.")
            }
        case .peap:
            guard let user = input.peapUserName, !user.isEmpty else { throw AppError.profileInvalid("PEAP needs a username.") }
            guard let pw = input.peapPassword, !pw.isEmpty else { throw AppError.profileInvalid("PEAP needs a password. An empty password always fails on the server, so the application won't build this profile.") }
        }
    }

    static func dictionary(_ input: ProfileInput) throws -> [String: Any] {
        try validate(input)
        let u = input.uuids
        let base = input.identifier

        let root: [String: Any] = [
            "PayloadType": "com.apple.security.root",
            "PayloadVersion": 1,
            "PayloadIdentifier": "\(base).rootca",
            "PayloadUUID": u.rootCA.uuidString,
            "PayloadDisplayName": input.caName,
            "PayloadDescription": "Trust anchor: The certificate authority that signed the Wi-Fi server's certificate.",
            "PayloadContent": input.caCertificateDER,
        ]

        var eap: [String: Any] = [
            "AcceptEAPTypes": [input.mode.eapType],
            "PayloadCertificateAnchorUUID": [u.rootCA.uuidString],
            // Ignored on iOS 8 and later (there, listing anchors + server names is what disables the prompt),
            // but still honored by macOS.
            "TLSAllowTrustExceptions": false,
            "TLSMinimumVersion": input.tlsMinimum.rawValue,
            "TLSMaximumVersion": TLSVersion.maximum.rawValue,
            "TLSTrustedServerNames": cleanedServerNames(input.trustedServerNames),
        ]

        var wifi: [String: Any] = [
            "PayloadType": "com.apple.wifi.managed",
            "PayloadVersion": 1,
            "PayloadIdentifier": "\(base).wifi",
            "PayloadUUID": u.wifi.uuidString,
            "PayloadDisplayName": "Wi-Fi (\(input.ssid))",
            "SSID_STR": input.ssid,
            "HIDDEN_NETWORK": input.hidden,
            "AutoJoin": input.autoJoin,
            "EncryptionType": input.security.rawValue,
        ]
        if input.disableMACRandomization { wifi["DisableAssociationMACRandomization"] = true }

        var content: [[String: Any]] = [root]
        switch input.mode {
        case .tls:
            // validate(_:) has checked these; binding them keeps the build from depending on that.
            guard let p12 = input.p12Data, let p12Password = input.p12Password else {
                throw AppError.profileInvalid("The device certificate (.p12) or its password is missing.")
            }
            if let id = input.eapIdentity, !id.isEmpty { eap["UserName"] = id }
            let identity: [String: Any] = [
                "PayloadType": "com.apple.security.pkcs12",
                "PayloadVersion": 1,
                "PayloadIdentifier": "\(base).identity",
                "PayloadUUID": u.identity.uuidString,
                "PayloadDisplayName": "Device certificate",
                "PayloadCertificateFileName": input.p12FileName ?? "device.p12",
                "PayloadContent": p12,
                "Password": p12Password,
            ]
            content.append(identity)
            wifi["PayloadCertificateUUID"] = u.identity.uuidString
        case .peap:
            guard let user = input.peapUserName, let password = input.peapPassword else {
                throw AppError.profileInvalid("PEAP needs a username and a password.")
            }
            eap["UserName"] = user
            eap["UserPassword"] = password
            if let outer = input.outerIdentity, !outer.isEmpty { eap["OuterIdentity"] = outer }
        }
        wifi["EAPClientConfiguration"] = eap
        content.append(wifi)

        var top: [String: Any] = [
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadIdentifier": base,
            "PayloadUUID": u.profile.uuidString,
            "PayloadDisplayName": input.displayName,
            "PayloadOrganization": input.organization,
            "PayloadDescription": input.description,
            "PayloadRemovalDisallowed": false,
            "PayloadContent": content,
        ]
        if let consent = input.consentText, !consent.isEmpty { top["ConsentText"] = ["default": consent] }
        return top
    }

    /// The unsigned profile as an XML property list. PropertyListSerialization escapes
    /// `& < > " '` correctly, so no hand-built XML is involved.
    static func build(_ input: ProfileInput) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: try dictionary(input), format: .xml, options: 0)
    }

    static func cleanedServerNames(_ names: [String]) -> [String] {
        names.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    /// Rejects names that would match far more than the RADIUS server: "*", "*.arpa", "*.*.home".
    static func isAcceptableServerName(_ name: String) -> Bool {
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.contains(where: \.isEmpty) else { return false }
        if name.hasPrefix("*") {
            return labels.first == "*" && labels.count >= 3 && !labels.dropFirst().contains { $0.contains("*") }
        }
        return !name.contains("*")
    }

    /// "home.wifi" + "Living Room HomePod" -> "home.wifi.living-room-homepod"
    static func identifier(prefix: String, deviceName: String) -> String {
        let slug = deviceName.lowercased().map { $0.isLetter || $0.isNumber ? String($0) : "-" }.joined()
            .split(separator: "-").joined(separator: "-")
        let p = prefix.trimmingCharacters(in: CharacterSet(charactersIn: ". "))
        return "\(p.isEmpty ? "home.wifi" : p).\(slug.isEmpty ? "device" : slug)"
    }
}
