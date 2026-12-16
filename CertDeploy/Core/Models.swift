// MARK: - Models.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

nonisolated enum DeviceType: String, Codable, CaseIterable, Identifiable, Sendable {
    case homePod, appleTV, iPhone, mac
    var id: String { rawValue }
    var label: String {
        switch self {
        case .homePod: "HomePod"
        case .appleTV: "Apple TV"
        case .iPhone: "iPhone or iPad"
        case .mac: "Mac"
        }
    }
    var symbol: String {
        switch self {
        case .homePod: "homepod.fill"
        case .appleTV: "appletv.fill"
        case .iPhone: "iphone"
        case .mac: "laptopcomputer"
        }
    }
}

nonisolated enum IssuingMode: String, Codable, Sendable {
    /// The app made the certificate with the CA key it holds.
    case appIssued
    /// A .p12 made in pfSense (System > Certificates) was imported.
    case importedP12
    /// PEAP: no certificate, just a username and password.
    case peap
}

nonisolated struct NetworkPreset: Codable, Identifiable, Hashable, Sendable {
    var id = UUID()
    var name = "Home Wi-Fi"
    var ssid = ""
    var hidden = false
    var autoJoin = true
    var security: WiFiSecurity = .wpa2
    var trustedServerNames: [String] = []
    /// Optional identity sent by EAP-TLS devices. "{device}" is replaced by the device name.
    var eapIdentity = ""
    var disableMACRandomization = false
    var mode: EAPMode = .tls
    var peapOuterIdentity = ""
    /// Stored only when it isn't the default, so presets saved before this setting existed still
    /// load, and their profiles aren't marked out of date. Use `tlsMinimum`.
    var storedTLSMinimum: TLSVersion?

    /// The lowest TLS version devices accept on this network.
    var tlsMinimum: TLSVersion {
        get { storedTLSMinimum ?? .defaultMinimum }
        set { storedTLSMinimum = newValue == .defaultMinimum ? nil : newValue }
    }
}

nonisolated struct AppSettings: Codable, Hashable, Sendable {
    // Profile metadata
    var identifierPrefix = "home.wifi"
    var organization = "Home Network"
    var profileDescription = "Connects this device to the home Wi-Fi network."
    var consentMessage = ""
    // PKI
    var keyType: KeyType = .rsa2048
    var signatureHash: SignatureHash = .sha256
    var clientValidityYears = 5
    var signingValidityYears = 10
    var subjectOrganization = ""
    var subjectOrganizationalUnit = ""
    var subjectEmail = ""
    // Output
    var signProfiles = true
    var outputFolderPath = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Documents/CertDeploy Profiles").path
    var fileNamePattern = "{device} - {ssid}"
    var saveP12Copy = false
    // Expiry warnings
    var warnDaysBeforeExpiry = 60

    /// Lifetimes in days, kept to the ranges Settings offers. The data file or a backup could hold
    /// any number, and an absurd one would overflow when converted to days.
    var clientValidityDays: Int { min(max(clientValidityYears, 1), 20) * 365 }
    var signingValidityDays: Int { min(max(signingValidityYears, 1), 30) * 365 }

    /// The defaults, shown as placeholders in the text fields that fall back to them.
    static let standard = AppSettings()

    /// These settings with every cleared field that has a default replaced by that default,
    /// so an empty field means "use the placeholder", never an empty value.
    var effective: AppSettings {
        var s = self
        let d = Self.standard
        func fill(_ keyPath: WritableKeyPath<AppSettings, String>) {
            if s[keyPath: keyPath].trimmingCharacters(in: .whitespaces).isEmpty { s[keyPath: keyPath] = d[keyPath: keyPath] }
        }
        fill(\.identifierPrefix)
        fill(\.organization)
        fill(\.profileDescription)
        fill(\.outputFolderPath)
        fill(\.fileNamePattern)
        return s
    }
}

nonisolated struct DeviceRecord: Codable, Identifiable, Hashable, Sendable {
    var id = UUID()
    var name: String
    var type: DeviceType
    var presetID: UUID
    var mode: IssuingMode
    var uuids = PayloadUUIDs()
    var identifier: String
    var certificateSerial: String?
    var certificateFingerprint: String?
    var certificateNotBefore: Date?
    var certificateNotAfter: Date?
    /// The device certificate itself (public), for the checks on the "Devices" tab.
    var certificateDER: Data?
    var peapUserName: String?
    var createdAt = Date()
    var lastBuiltAt = Date()
    var profilePath: String?
    var signed = false
    /// `AppStore.profileFingerprint` when the profile was last built; nil for profiles built
    /// before it was recorded.
    var profileFingerprint: String?

    /// Records the device certificate's details (the certificate itself goes in the keychain).
    mutating func apply(_ cert: CertificateInfo) {
        certificateSerial = cert.serialHex
        certificateFingerprint = cert.sha256Fingerprint
        certificateNotBefore = cert.notBefore
        certificateNotAfter = cert.notAfter
        certificateDER = cert.der
    }
}

nonisolated struct AppState: Codable, Sendable {
    var settings = AppSettings()
    var presets: [NetworkPreset] = []
    var devices: [DeviceRecord] = []
    var caCertificateDER: Data?
    var serverCertificateDER: Data?
    var signingCertificateDER: Data?
    var pfSenseStepsConfirmed = false
}
