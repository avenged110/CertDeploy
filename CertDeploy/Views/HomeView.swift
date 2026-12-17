// MARK: - HomeView.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import SwiftUI

struct HomeView: View {
    @Environment(AppStore.self) private var store
    @Environment(Navigation.self) private var nav

    var body: some View {
        PageScrollView(scrollsIfNeeded: true) {
            VStack(alignment: .leading, spacing: 20) {
                Text("Home Wi-Fi Certificates").font(.largeTitle.bold())
                Text("This application gives each Apple device its own certificate for your WPA2 or WPA3 Enterprise network (EAP-TLS) and packages it as a profile you install on the device. Work through the checklist once; after that, adding a device only takes a name.")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)

                // The Settings tab's tables: a titled card of rows, each with its note under the label.
                let checklist = store.checklist
                TableSection("Getting Started", detail: "\(checklist.filter(\.done).count) of \(checklist.count) done") {
                    ForEach(checklist) { item in
                        HStack(spacing: SettingsMetrics.tableControlSpacing) {
                            Group {
                                if item.done {
                                    StatusBadge(.pass, diameter: 18)
                                } else {
                                    Circle().strokeBorder(.secondary, lineWidth: 1.5).frame(width: 18, height: 18)
                                }
                            }
                            .accessibilityLabel(item.done ? "Done" : "Not done")
                            SettingsRowLabel(item.title, description: item.help)
                            Spacer(minLength: SettingsMetrics.tableControlSpacing)
                            Button(item.done ? "Review" : "Do This") { nav.selection = item.destination }.settingsTrailingControl()
                        }
                    }
                }

                let stale = store.state.devices.filter { store.profileOutOfDate($0) }
                if !stale.isEmpty {
                    TableSection("Profiles Out of Date", detail: AppStore.count(stale.count, "device"),
                                 footer: "A setting these profiles use has changed since they were built. Rebuild \(stale.count == 1 ? "it" : "them") on the \"Devices\" tab and install \(stale.count == 1 ? "it" : "them") again.") {
                        ForEach(stale) { device in
                            AttentionRow(level: .warn, title: device.name, note: "Built \(device.lastBuiltAt.formatted(date: .long, time: .omitted))",
                                         button: "Show Devices") { nav.selection = .devices }
                        }
                    }
                }

                let soon = expiringSoon
                if !soon.isEmpty {
                    TableSection("Expired or Expiring Soon", detail: AppStore.count(soon.count, "certificate"),
                                 footer: "Renew devices on the \"Devices\" tab and the signing certificate on the \"Certificates\" tab. The server certificate and the CA are renewed in pfSense\(store.state.devices.contains { $0.mode == .importedP12 } ? ", and so is a device added with a pfSense .p12: Export a new one, then delete the device and add it again" : "").") {
                        ForEach(Array(soon.enumerated()), id: \.offset) { _, item in
                            let expired = item.date < Date()
                            AttentionRow(level: expired ? .fail : .warn, title: item.name,
                                         note: "\(expired ? "Expired" : "Expires") \(item.date.formatted(date: .long, time: .omitted))",
                                         button: item.destination == .devices ? "Show Devices" : "Show Certificates") { nav.selection = item.destination }
                        }
                    }
                }

                HStack {
                    Button { nav.showAddDevice = true } label: { Label("Add Device", systemImage: "plus") }
                        .controlSize(.large).buttonStyle(.borderedProminent)
                        .disabled(!store.canAddDevice)
                        .help(store.addDeviceBlocker ?? "Add a device (⌘N)")
                    Button("Add a Device in 5 Steps") { nav.showCheatSheet = true }.controlSize(.large)
                }
                Text("\(AppStore.count(store.state.devices.count, "device")) set up.").foregroundStyle(.secondary)
            }
            .padding(24)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var expiringSoon: [(name: String, date: Date, destination: SidebarItem)] {
        let limit = Date().addingTimeInterval(Double(store.state.settings.warnDaysBeforeExpiry) * 86_400)
        var out = store.state.devices.compactMap { d in d.certificateNotAfter.flatMap { $0 < limit ? (name: d.name, date: $0, destination: SidebarItem.devices) : nil } }
        if let s = store.signingCertificate, s.notAfter < limit { out.append((name: "Profile-signing certificate", date: s.notAfter, destination: .certificates)) }
        if let s = store.serverCertificate, s.notAfter < limit { out.append((name: "RADIUS server certificate", date: s.notAfter, destination: .certificates)) }
        if let c = store.caCertificate, c.notAfter < limit { out.append((name: "Your CA", date: c.notAfter, destination: .certificates)) }
        return out
    }
}

/// A Home table row that needs attention: a status badge, the item with a note under it, and a
/// button to the screen that fixes it.
private struct AttentionRow: View {
    let level: StatusLevel
    let title: String
    let note: String
    let button: String
    let action: () -> Void

    var body: some View {
        HStack(spacing: SettingsMetrics.tableControlSpacing) {
            StatusBadge(level, diameter: 18)
            SettingsRowLabel(title, description: note)
            Spacer(minLength: SettingsMetrics.tableControlSpacing)
            Button(button, action: action).settingsTrailingControl()
        }
    }
}
