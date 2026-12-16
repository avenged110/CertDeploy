// MARK: - SettingsView.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import SwiftUI

struct SettingsView: View {
    @Environment(AppStore.self) private var store

    var body: some View {
        @Bindable var store = store
        let s = $store.state.settings
        PageScrollView {
            VStack(alignment: .leading, spacing: 20) {
                TableSection("Profile") {
                    TableRow("Identifier prefix", note: "The device name will be appended.",
                             help: HelpText(what: "Each profile's unique ID starts with this. A device that installs a profile with the same ID replaces the old one, which is how renewing works.",
                                            whenToChange: "Rarely. After a change, new profiles install alongside the old ones instead of replacing them, so remove the old ones by hand.")) {
                        field(s.identifierPrefix, placeholder: AppSettings.standard.identifierPrefix)
                    }
                    TableRow("Organization", note: "Shown on the device as who the profile is from.") {
                        field(s.organization, placeholder: AppSettings.standard.organization)
                    }
                    TableRow("On-device installation description") {
                        field(s.profileDescription, placeholder: AppSettings.standard.profileDescription)
                    }
                    TableRow("Consent message", note: "Optional text the device shows before it installs the profile.") {
                        field(s.consentMessage, placeholder: "None")
                    }
                    TableToggle("Sign profiles", note: "Adds a tamper seal. Devices that already trust your CA show signed profiles as \"Verified.\"", isOn: s.signProfiles)
                }

                TableSection("Device Certificates", footer: "Organization, unit, and email are optional and are added to the name of each new certificate. None of these settings change certificates which have already been issued.") {
                    TableRow("Key type") {
                        Picker("Key type", selection: s.keyType) { ForEach(KeyType.allCases) { Text($0.label).tag($0) } }
                            .labelsHidden().fixedSize()
                    }
                    TableRow("Signature hash") {
                        Picker("Signature hash", selection: s.signatureHash) { ForEach(SignatureHash.allCases) { Text($0.label).tag($0) } }
                            .labelsHidden().fixedSize()
                    }
                    TableRow("Lifetime", note: "Do not exceed the CA's own lifetime.") {
                        StandardStepper(value: s.clientValidityYears, in: 1...20, unit: .years)
                    }
                    TableRow("Organization (O)") { field(s.subjectOrganization, placeholder: "None") }
                    TableRow("Organizational unit (OU)") { field(s.subjectOrganizationalUnit, placeholder: "None") }
                    TableRow("Email") { field(s.subjectEmail, placeholder: "None") }
                }

                TableSection("Signing and Expiry") {
                    TableRow("Signing certificate lifetime", note: "Used the next time you create or renew it.") {
                        StandardStepper(value: s.signingValidityYears, in: 1...30, unit: .years)
                    }
                    TableRow("Expiry warning", note: "How early the \"Home\" tab warns about expiring certificates.") {
                        StandardStepper(value: s.warnDaysBeforeExpiry, in: 7...365, step: 7, unit: .days)
                    }
                }

                TableSection("Output") {
                    SaveFolderRow(path: s.outputFolderPath)
                    TableRow("File name pattern", note: "Choose from {device}, {ssid}, {type}, and {date}. The device name is appended no matter what to avoid collisions, but you can choose where it's placed.") {
                        field(s.fileNamePattern, placeholder: AppSettings.standard.fileNamePattern)
                    }
                    TableToggle("Also save the .p12", note: "Saves the device certificate as a separate file next to the profile. Its password is found on the \"Devices\" tab.", isOn: s.saveP12Copy)
                }

                TableSection("Backup and Restore", footer: "The backup contains your CA's private key, so anyone with the file and its passphrase can issue certificates for your network. Keep both safe, and export again after every change.") {
                    TableRow("Settings, devices, keys, and certificates", note: "One file locked with a passphrase, for moving to a new Mac or recovering after a reinstall.") {
                        HStack {
                            Button("Restore…") { restore() }
                            Button("Export…") { export() }
                        }
                    }
                }
            }
            .padding(24)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .onChange(of: store.state.settings) { store.save() }
    }

    private func field(_ text: Binding<String>, placeholder: String) -> some View {
        TableTextField(text, placeholder: placeholder)
    }

    private func askPassphrase(_ title: String, confirm: Bool) -> String? {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = confirm ? "At least \(Backup.minimumPassphraseLength) characters. Store it in your password manager — it can't be recovered." : ""
        let stack = NSStackView(frame: NSRect(x: 0, y: 0, width: 260, height: confirm ? 56 : 24))
        stack.orientation = .vertical
        let a = NSSecureTextField(), b = NSSecureTextField()
        a.placeholderString = "Passphrase"; b.placeholderString = "Repeat passphrase"
        stack.addArrangedSubview(a); if confirm { stack.addArrangedSubview(b) }
        alert.accessoryView = stack
        alert.addButton(withTitle: "OK"); alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { return nil }
        if confirm && a.stringValue != b.stringValue {
            store.report(AppError.rejected("The two passphrases don't match."), subject: .backup, outcome: "No backup was saved."); return nil
        }
        return a.stringValue
    }

    private func export() {
        Task {
            guard let url = await chooseSaveLocation(suggestedName: "CertDeploy Backup \(AppStore.today()).cdbackup",
                                                     types: ["cdbackup"], title: "Save a Backup"),
                  let pass = askPassphrase("Choose a Backup Passphrase", confirm: true) else { return }
            await store.exportBackup(to: url, passphrase: pass)
        }
    }

    private func restore() {
        Task {
            guard let url = await chooseFile(["cdbackup"], title: "Choose a Backup to Restore", prompt: "Restore") else { return }
            if store.caCertificate != nil || !store.state.devices.isEmpty {
                let warn = NSAlert()
                warn.messageText = "Replace Your Current Setup?"
                warn.informativeText = "Restoring replaces this Mac's CA, signing certificate, network presets, and devices with the backup's. Export a backup of the current setup first if you might need it."
                warn.alertStyle = .warning
                warn.addButton(withTitle: "Replace"); warn.addButton(withTitle: "Cancel")
                guard warn.runModal() == .alertFirstButtonReturn else { return }
            }
            guard let pass = askPassphrase("Enter the Backup Passphrase", confirm: false) else { return }
            await store.importBackup(from: url, passphrase: pass)
        }
    }
}

// MARK: - Save folder

/// Where profiles are saved, after nvNotes' folder chooser: the path bar on the label's line,
/// a note under it, then the buttons.
private struct SaveFolderRow: View {
    @Binding var path: String
    @State private var choosing = false

    private var folder: URL { URL(fileURLWithPath: path.isEmpty ? AppSettings.standard.outputFolderPath : path, isDirectory: true) }
    private var isDefault: Bool { folder.standardizedFileURL.path == URL(fileURLWithPath: AppSettings.standard.outputFolderPath).standardizedFileURL.path }

    var body: some View {
        let syncs = Self.syncsToICloud(folder)
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Text("Save profiles in:").fixedSize(horizontal: true, vertical: false)
                // The table row's own fill is the bar's default; the window's sets the bar apart from it.
                PathBarView(url: folder, isUnavailable: !Self.isReachable(folder),
                            fill: .contrasting)
            }
            if !Self.isReachable(folder) {
                StatusLabel(.warn, "Profiles can't be saved here: The folder is on a disconnected drive, belongs to another account, or is read-only. Choose another folder, or use the default.", diameter: 14)
                    .font(.caption)
            }
            Text("Each profile holds its device's private key and the key's password, so anyone with the file can join your network as that device. Profiles are saved readable only by you, and old ones go to the Trash when replaced. If \"Desktop & Documents Folders\" syncing is enabled in iCloud Drive's settings, profiles stored there are also uploaded to iCloud; select a folder elsewhere to keep them local.")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if syncs {
                StatusLabel(.info, "This folder syncs with iCloud Drive.", diameter: 14)
                    .font(.caption)
            }
            HStack {
                Button("Change…") { Task { await choose() } }
                    .disabled(choosing)
                Button("Use Default") { path = AppSettings.standard.outputFolderPath }
                    .disabled(isDefault)
                    .help(AppSettings.standard.outputFolderPath)
                Spacer()
            }
        }
    }

    private func choose() async {
        choosing = true; defer { choosing = false }
        let selection = await OpenPanelPresenter.present(configuration: .init(
            canChooseFiles: false, canChooseDirectories: true,
            title: "Choose a Folder for Profiles", message: "New profiles, and .p12 copies if you save them, go in this folder.",
            prompt: "Choose", directoryURL: Self.nearestExisting(folder), canCreateDirectories: true))
        if case .urls(let urls) = selection, let url = urls.first { path = url.path }
    }

    /// The folder itself, or the closest enclosing folder that exists (the default is only
    /// created when the first profile is saved).
    private static func nearestExisting(_ url: URL) -> URL {
        var candidate = url
        while !FileManager.default.fileExists(atPath: candidate.path), candidate.pathComponents.count > 1 {
            candidate = candidate.deletingLastPathComponent()
        }
        return candidate
    }

    /// True when profiles can be saved there: the folder, or the nearest enclosing folder that
    /// exists (from which the rest is created), can be written to. A missing drive leaves
    /// "/Volumes", and another Mac's home folder leaves "/Users", neither of which can.
    private static func isReachable(_ url: URL) -> Bool {
        FileManager.default.isWritableFile(atPath: nearestExisting(url).path)
    }

    /// True when macOS reports the folder (or the nearest enclosing one) as an iCloud Drive item.
    private static func syncsToICloud(_ url: URL) -> Bool {
        (try? nearestExisting(url).resourceValues(forKeys: [.isUbiquitousItemKey]))?.isUbiquitousItem ?? false
    }
}
