// MARK: - DevicesView.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import SwiftUI
import UniformTypeIdentifiers

struct DevicesView: View {
    @Environment(AppStore.self) private var store
    @Environment(Navigation.self) private var nav
    @State private var selection: DeviceRecord.ID?
    /// The device whose .p12 password is shown. The password is read from the keychain as it's
    /// drawn, so it's never shown under another device or left stale after a renewal.
    @State private var passwordShownFor: DeviceRecord.ID?
    @State private var confirmDelete: DeviceRecord?

    /// The Device column's glyph frame: the widest device glyph (the laptop) at the table's font size.
    private static let deviceGlyphWidth: CGFloat = 22

    /// The table's rows, in the order its headers set (the order added, until one is clicked).
    private var rows: [DeviceRow] {
        store.state.devices.map { d in
            DeviceRow(device: d, network: store.preset(d.presetID)?.ssid ?? "—",
                      profile: store.profileOutOfDate(d) ? .outOfDate : d.signed ? .signed : .unsigned)
        }.sorted(using: nav.deviceSort)
    }

    var body: some View {
        @Bindable var nav = nav
        VStack(alignment: .leading, spacing: 0) {
            if store.state.devices.isEmpty {
                ContentUnavailableView {
                    Label("No Devices Yet", systemImage: "homepod.and.appletv")
                } description: {
                    Text("Each device gets its own certificate and profile. " + (store.addDeviceBlocker ?? "Click Add Device to make the first one."))
                } actions: {
                    Button("Add Device") { nav.showAddDevice = true }.disabled(!store.canAddDevice)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                // Ideal widths: macOS starts columns at these and adds or removes the same number of
                // points from each as the window resizes. With no width set, a column's ideal is
                // 100. Method, Expires, and Profile are 10% narrower than the defaults (measured in
                // a 760-point table), and Device and Network share what that frees.
                // FixedColumns keeps the user from dragging them; a fixed width here would also
                // stop them from following the table.
                let warnAfter = Date().addingTimeInterval(Double(store.state.settings.warnDaysBeforeExpiry) * 86_400)
                Table(rows, selection: $selection, sortOrder: $nav.deviceSort) {
                    TableColumn("Device", value: \.device.name, comparator: .localizedStandard) { r in
                        Label {
                            Text(r.device.name)
                        } icon: {
                            // One width for every glyph (the laptop's is the widest), so names line up.
                            Image(systemName: r.device.type.symbol).frame(width: Self.deviceGlyphWidth)
                        }
                    }.width(ideal: 120)
                    TableColumn("Network", value: \.network, comparator: .localizedStandard) { r in Text(r.network) }.width(ideal: 120)
                    TableColumn("Method", value: \.method) { r in Text(r.method) }
                        .width(ideal: 87)
                    TableColumn("Expires", value: \.expires) { r in
                        if let e = r.device.certificateNotAfter {
                            Text(e.formatted(date: .abbreviated, time: .omitted)).foregroundStyle(e < warnAfter ? .orange : .primary)
                        } else { Text("—") }
                    }.width(ideal: 87)
                    TableColumn("Profile", value: \.profile) { r in
                        switch r.profile {
                        case .outOfDate: StatusLabel(.warn, "Rebuild needed", diameter: 14)
                        case .signed: StatusLabel(.pass, "Signed", diameter: 14)
                        case .unsigned: StatusLabel(.neutral, "Unsigned", diameter: 14)
                        }
                    }.width(min: 105, ideal: 105)
                }
                .background(FixedColumns())
                detail(selection.flatMap { id in store.state.devices.first { $0.id == id } })
                    .padding()
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.background.secondary)
            }
        }
        // Selecting another device (or none) hides the password again.
        .onChange(of: selection) { passwordShownFor = nil }
        .alert("Delete Profile?", isPresented: Binding(get: { confirmDelete != nil }, set: { if !$0 { confirmDelete = nil } })) {
            Button("Delete", role: .destructive) { if let d = confirmDelete { store.deleteDevice(d.id); selection = nil } }
        } message: {
            if let d = confirmDelete { Text(deleteMessage(for: d)) }
        }
    }

    /// The delete alert's description, naming the profile (shortened with an ellipsis when long).
    private func deleteMessage(for d: DeviceRecord) -> String {
        let name = d.name.truncated(to: 40)
        if d.mode == .peap {
            return "This will remove the profile \u{201C}\(name)\u{201D} from CertDeploy, delete its saved PEAP password from your keychain, and move the profile to the Trash. It doesn't remove the profile from the device or the user from FreeRADIUS."
        }
        return "This will remove the profile \u{201C}\(name)\u{201D} from CertDeploy, delete its certificate from your keychain, and move the profile to the Trash. It doesn't remove the profile from the device or revoke the certificate.\n\nNote its serial number first if you plan on revoking the certificate. See the guide for more information on revocations."
    }

    /// The details under the table. It's always there: with no device selected it keeps the
    /// same layout, with dashes for the values and its buttons disabled, so selecting a device
    /// only fills it in instead of making it appear.
    @ViewBuilder private func detail(_ d: DeviceRecord?) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(d?.name ?? "No Device Selected").font(.title3.bold())
                Spacer()
                Button("Show in Finder") { store.reveal(d?.profilePath) }
                    .disabled(d?.profilePath == nil)
                if let path = d?.profilePath {
                    ShareLink(item: URL(fileURLWithPath: path)) { Label("Share…", systemImage: "square.and.arrow.up") }
                } else {
                    Button {} label: { Label("Share…", systemImage: "square.and.arrow.up") }.disabled(true)
                }
                Button("Rebuild Profile") { if let d { Task { await store.renew(d.id, newCertificate: false) } } }
                    .help("Rebuild the profile with the current settings and the same certificate. Installing it replaces the old one.")
                    .disabled(d == nil)
                if d == nil || d?.mode == .appIssued {
                    Button("Renew Certificate") { if let d { Task { await store.renew(d.id, newCertificate: true) } } }
                        .help("Issue a fresh certificate and rebuild the profile. Installing it replaces the old one.")
                        .disabled(d == nil)
                }
                Button("Delete…", role: .destructive) { confirmDelete = d }
                    .disabled(d == nil)
            }
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
                row("Profile identifier:") { Text(d?.identifier ?? Self.dash).textSelection(.enabled) }
                if d == nil || d?.certificateFingerprint != nil {
                    row("SHA-256 fingerprint:") { Text(d?.certificateFingerprint ?? Self.dash).font(.caption.monospaced()).textSelection(.enabled) }
                    if d == nil || d?.certificateSerial != nil {
                        row("Serial number:") { Text(d?.certificateSerial.map(CertificateInfo.decimal(fromHex:)) ?? Self.dash).font(.caption.monospaced()).textSelection(.enabled) }
                    }
                }
                if let u = d?.peapUserName { row("PEAP username:") { Text(u) } }
                row("Last built:") { Text(d?.lastBuiltAt.formatted() ?? Self.dash) }
                if d?.mode != .peap {
                    row(".p12 password:") {
                        HStack {
                            let shown = d != nil && passwordShownFor == d?.id
                            Text(shown ? d.flatMap { store.p12Password(for: $0.id) } ?? "Missing from the keychain" : d == nil ? Self.dash : "••••••••")
                                .font(.body.monospaced()).textSelection(.enabled)
                            Button(shown ? "Hide" : "Show") { passwordShownFor = shown ? nil : d?.id }
                                .disabled(d == nil)
                            HelpButton(what: "The password that protects the device certificate inside the profile. The profile already contains it, so you only need it if you install the .p12 file by itself.")
                        }
                    }
                }
            }
            if let d, store.profileOutOfDate(d) {
                StatusLabel(.warn, "Settings, the network preset, or a certificate changed since this profile was built. Rebuild it and install it again for the change to reach the device.")
                    .font(.callout)
            }
            Divider()
            Text("Certificate Checks").font(.headline)
            if let d {
                if let checks = store.clientChecks(for: d) {
                    ForEach(checks) { CheckRow(check: $0) }
                } else if d.mode == .peap {
                    StatusLabel(.neutral, "This device signs in with a PEAP username and password, so it has no certificate to check.")
                } else {
                    StatusLabel(.fail, "This device's certificate couldn't be read. Renew it, or delete the device and add it again.")
                }
            } else {
                // The checks a device certificate gets, as placeholders.
                ForEach(Self.placeholderChecks, id: \.self) { title in
                    StatusLabel(level: .neutral) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(title).bold()
                            Text("Select a device to check its certificate.").foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .foregroundStyle(d == nil ? .secondary : .primary)
    }

    private static let dash = "—"
    private static let placeholderChecks = ["Marked for client use", "Allows digital signatures", "Name", "Currently valid", "Chains to your CA"]

    private func row(_ label: String, @ViewBuilder value: () -> some View) -> some View {
        GridRow { Text(label).foregroundStyle(.secondary); value() }
    }
}

/// A device with what its table row shows, so every column can be sorted.
struct DeviceRow: Identifiable {
    /// In sorting order: the profiles that need attention first.
    enum Profile: Int, Comparable {
        case outOfDate, signed, unsigned
        static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }
    }

    let device: DeviceRecord
    let network: String
    let profile: Profile
    var id: DeviceRecord.ID { device.id }
    var method: String {
        switch device.mode {
        case .peap: "PEAP"
        case .importedP12: "EAP-TLS (pfSense .p12)"
        case .appIssued: "EAP-TLS"
        }
    }
    /// Devices without a certificate sort after every date.
    var expires: Date { device.certificateNotAfter ?? .distantFuture }
}

/// Keeps the user from resizing the columns of the table it's the background of. The columns
/// still share out the table's width as it changes, and their headers still sort: SwiftUI has no
/// setting for this that doesn't also fix the widths. It also allows resizing again when the
/// table updates (after a sort, say), so that's watched and turned off each time.
private struct FixedColumns: NSViewRepresentable {
    func makeNSView(context: Context) -> Probe { Probe() }
    func updateNSView(_ view: Probe, context: Context) { view.apply() }

    final class Probe: NSView {
        private var observation: NSKeyValueObservation?
        private weak var table: NSTableView?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            // The table joins the window in the same pass as its background; by the next turn
            // of the run loop it's there.
            Task { [weak self] in self?.apply() }
        }

        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        func apply() {
            // The nearest table above this view is the one it's behind.
            var ancestor = unsafe superview
            while let view = ancestor {
                if let found = Self.table(in: view) { if found !== table { fix(found) }; return }
                ancestor = unsafe view.superview
            }
        }

        private func fix(_ table: NSTableView) {
            self.table = table
            observation = table.observe(\.allowsColumnResizing, options: .initial) { table, _ in
                MainActor.assumeIsolated {
                    if table.allowsColumnResizing { table.allowsColumnResizing = false }
                }
            }
        }

        private static func table(in view: NSView) -> NSTableView? {
            if let table = view as? NSTableView { return table }
            for subview in view.subviews { if let table = table(in: subview) { return table } }
            return nil
        }
    }
}

struct AddDeviceSheet: View {
    @Environment(AppStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State private var new = AppStore.NewDevice()
    @State private var useImportedP12 = false
    @State private var p12Name: String?

    var body: some View {
        let preset = new.presetID.flatMap { store.preset($0) }
        SheetChrome("Add a Device") {
            // The Settings tab's table: rows on a card, help buttons beside the labels. (Every way to
            // open this sheet needs the setup to be complete; see AppStore.addDeviceBlocker.)
            VStack(alignment: .leading, spacing: 6) {
                SettingsTable {
                    HelpRow("Device name",
                             help: HelpText(what: "A short, unique name, used for the certificate's name (CN), the profile, and its file. It appears in the FreeRADIUS log, so pick something you'll recognize. For PEAP, it's also the suggested username.",
                                            whenToChange: "Once a profile has been created, the device name cannot be changed. To rename a device, delete it and add it again.")) {
                        field(TextField("", text: $new.name, prompt: Text("homepod1")))
                    }
                    SettingsRow("Device type", description: "Tailors the installation instructions.") {
                        Picker("Device type", selection: $new.type) {
                            ForEach(DeviceType.allCases) { Text($0.label).tag($0) }
                        }.labelsHidden().fixedSize()
                    }
                    SettingsRow("Network preset") {
                        Picker("Network preset", selection: $new.presetID) {
                            Text("Select…").tag(UUID?.none)
                            ForEach(store.state.presets) { Text("\($0.name) (\($0.ssid))").tag(UUID?.some($0.id)) }
                        }.labelsHidden().fixedSize()
                    }
                    if preset?.mode == .peap {
                        SettingsRow("PEAP username", description: "Leave empty to use the device name.") {
                            field(TextField("", text: $new.peapUserName, prompt: Text(new.name.isEmpty ? "Device name" : new.name)))
                        }
                        SettingsRow("PEAP password") { field(SecureField("", text: $new.peapPassword)) }
                        ForEach(ProfileBuilder.passwordWarnings(new.peapPassword), id: \.self) {
                            StatusLabel(.warn, $0).font(.callout)
                        }
                    } else {
                        SettingsRow("Certificate") {
                            Picker("Certificate", selection: $useImportedP12) {
                                Text("Issue a new one (recommended)").tag(false)
                                Text("Use a .p12 from pfSense").tag(true)
                            }.labelsHidden().fixedSize()
                        }
                        if useImportedP12 {
                            SettingsRow(".p12 file", description: p12Name ?? "No file chosen") {
                                Button("Choose…") {
                                    Task {
                                        guard let url = await chooseFile(["p12", "pfx"], title: "Choose the Device's .p12") else { return }
                                        // A file that can't be read counts as none, so its name isn't shown as chosen.
                                        new.importP12 = try? url.readSmallFile()
                                        p12Name = new.importP12 == nil ? "\(url.lastPathComponent) couldn't be read" : url.lastPathComponent
                                    }
                                }
                            }
                            SettingsRow(".p12 password", description: "The password you chose when exporting it.") {
                                field(SecureField("", text: $new.importP12Password))
                            }
                        }
                    }
                }
            }
        } buttons: {
            Button { dismiss() } label: { GutterLabel("Cancel") }.keyboardShortcut(.cancelAction)
            Spacer()
            Button {
                var request = new
                if !useImportedP12 { request.importP12 = nil }
                dismiss()
                Task {
                    // Let this sheet finish closing; otherwise an immediate error panel can fail to appear.
                    try? await Task.sleep(for: .milliseconds(400))
                    await store.addDevice(request)
                }
            } label: { GutterLabel("Create Profile") }
            .keyboardShortcut(.defaultAction)
            .disabled(store.busy || !store.canAddDevice || new.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || preset == nil || (useImportedP12 && new.importP12 == nil && preset?.mode != .peap))
        }
        .onAppear { if new.presetID == nil { new.presetID = store.state.presets.first?.id } }
    }

    /// A text field in the Settings tab's style.
    private func field(_ field: some View) -> some View {
        field.labelsHidden().textFieldStyle(.roundedBorder).frame(width: 220)
    }
}
