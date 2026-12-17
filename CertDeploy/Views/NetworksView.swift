// MARK: - NetworksView.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import SwiftUI

struct NetworksView: View {
    @Environment(AppStore.self) private var store
    @State private var selection: NetworkPreset.ID?
    @State private var confirmDelete: NetworkPreset?

    /// The preset list's width, fixed so the editor beside it has one layout to fit.
    private static let listWidth: CGFloat = 220

    var body: some View {
        HStack(spacing: 0) {
            // No spacing: the bar under the list is only the buttons and their even padding,
            // so they sit centered in it.
            VStack(alignment: .leading, spacing: 0) {
                List(store.state.presets, selection: $selection) { p in
                    VStack(alignment: .leading) {
                        Text(p.name).bold()
                        Text("\(p.ssid.isEmpty ? "No SSID" : p.ssid) · \(p.mode == .tls ? "EAP-TLS" : "PEAP")").font(.caption).foregroundStyle(.secondary)
                    }
                }
                HStack {
                    Button { addPreset() } label: { Image(systemName: "plus") }
                    Button { removeSelected() } label: { Image(systemName: "minus") }.disabled(selection == nil)
                }.padding(8)
            }
            .frame(width: Self.listWidth)

            Divider()

            if let id = selection, let current = store.state.presets.first(where: { $0.id == id }) {
                // Bound by id, not array index, so removing a preset can't index past the end.
                PresetEditor(inUse: store.state.devices.contains { $0.presetID == id }, preset: Binding(
                    get: { store.state.presets.first { $0.id == id } ?? current },
                    set: { new in if let i = store.state.presets.firstIndex(where: { $0.id == id }) { store.state.presets[i] = new } }))
                .id(id)
            } else {
                ContentUnavailableView("No Network Selected", systemImage: "wifi",
                                       description: Text("A network preset holds your Wi-Fi name and security settings. Click + to create one."))
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .alert("Delete Network Preset?", isPresented: Binding(get: { confirmDelete != nil }, set: { if !$0 { confirmDelete = nil } })) {
            Button("Delete", role: .destructive) { if let p = confirmDelete { delete(p.id) } }
        } message: {
            if let p = confirmDelete {
                Text("This will remove the network preset \u{201C}\(p.name.truncated(to: 40))\u{201D} and its settings from CertDeploy. No devices use it, so no profiles are affected.")
            }
        }
        .onChange(of: store.state.presets) { store.save() }
        .onAppear { if selection == nil { selection = store.state.presets.first?.id } }
    }

    private func addPreset() {
        var p = NetworkPreset()
        if let server = store.serverCertificate { p.trustedServerNames = server.serverNames }
        store.state.presets.append(p)
        selection = p.id
        store.lastResult = ActionResult(subject: .networkPreset, headline: "\"\(p.name)\" is ready for your network's details.", happened: "A preset named \"\(p.name)\" was added with safe defaults: WPA2 Enterprise, EAP-TLS, and a minimum of TLS 1.3\(p.trustedServerNames.isEmpty ? "" : ", trusting \(p.trustedServerNames.joined(separator: ", "))").",
                                        next: ["Type your Wi-Fi network name (SSID) exactly as it appears on your devices.",
                                               "Check that \"Trusted server names\" matches a name in the RADIUS server certificate.",
                                               "Then add your first device (⌘N)."])
    }

    private func removeSelected() {
        guard let id = selection else { return }
        if store.state.devices.contains(where: { $0.presetID == id }) {
            store.report(AppError.rejected("Devices still use this preset. Delete those devices first."), subject: .networkPreset, outcome: "The preset wasn't removed.")
            return
        }
        confirmDelete = store.state.presets.first { $0.id == id }
    }

    private func delete(_ id: NetworkPreset.ID) {
        store.state.presets.removeAll { $0.id == id }
        selection = store.state.presets.first?.id
    }
}

struct PresetEditor: View {
    /// Devices were added with this preset, so its sign-in method can't change under them.
    let inUse: Bool
    @Binding var preset: NetworkPreset
    /// The trusted names as typed. Parsed into the preset on every change but never rewritten
    /// from it while editing, so a comma or space being typed doesn't vanish.
    @State private var serverNamesText = ""

    var body: some View {
        PageScrollView {
            VStack(alignment: .leading, spacing: 20) {
                SettingsSection("Network") {
                    SettingsRow("CertDeploy label") {
                        TableTextField($preset.name, placeholder: "Home Wi-Fi", width: Self.fieldWidth)
                    }
                    SettingsRow("Network name (SSID)", description: "Accuracy matters.") {
                        TableTextField($preset.ssid, placeholder: "Required", width: Self.fieldWidth)
                    }
                    if preset.ssid != preset.ssid.trimmingCharacters(in: .whitespaces) {
                        StatusLabel(.warn, "The name starts or ends with a space. Devices only join if the broadcast name has it too.", diameter: 14)
                            .font(.caption)
                    }
                    SettingsDescribedToggle("Hidden network", isOn: $preset.hidden)
                    SettingsDescribedToggle("Join automatically", isOn: $preset.autoJoin)
                    SettingsRow("Security") {
                        Picker("Security", selection: $preset.security) { ForEach(WiFiSecurity.allCases) { Text($0.label).tag($0) } }
                            .labelsHidden().fixedSize()
                    }
                    SettingsDescribedToggle("Turn off private Wi-Fi address",
                                description: "Force the device to use its real hardware MAC address on this network. Requires iOS 14 or later, macOS 15 or later, and does not support Apple TV.",
                                isOn: $preset.disableMACRandomization)
                }

                SettingsSection("Authentication Method") {
                    SettingsRow("EAP Type", description: inUse
                             ? "Create a new preset to choose another method."
                             : "Use PEAP only for devices not yet transitioned to EAP-TLS.") {
                        Picker("EAP Type", selection: $preset.mode) { ForEach(EAPMode.allCases) { Text($0.label).tag($0) } }
                            .labelsHidden().fixedSize()
                            .disabled(inUse)
                    }
                    HelpRow("Trusted server names",
                             description: "A RADIUS server whose certificate does not contain any of these names is refused.",
                             help: HelpText(what: "This is what stops look-alike networks. The names are only compared with the certificate, never looked up in DNS, so they need no host override. Separate individual names with commas; wildcards like *.lan.home.arpa are allowed.",
                                            defaultValue: "The names in the server certificate you imported, if any.",
                                            whenToChange: "When FreeRADIUS starts using a certificate that includes different names.")) {
                        TableTextField($serverNamesText, placeholder: "radius.lan.home.arpa", width: Self.fieldWidth)
                            .onAppear { serverNamesText = preset.trustedServerNames.joined(separator: ", ") }
                            .onChange(of: serverNamesText) { _, text in
                                preset.trustedServerNames = text.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                            }
                    }
                    if preset.mode == .tls {
                        SettingsRow("EAP identity", description: "The username sent before the certificate exchange; {device} becomes the device name. Use {device} if FreeRADIUS checks the client certificate CN, or leave it empty to let the device choose.") {
                            TableTextField($preset.eapIdentity, placeholder: "{device}", width: Self.fieldWidth)
                        }
                    } else {
                        SettingsRow("Outer identity", description: "An anonymous name, such as \"anonymous\", sent in the clear before the encrypted tunnel is established. When it's empty, the real username is sent in clear text.") {
                            TableTextField($preset.peapOuterIdentity, placeholder: "None", width: Self.fieldWidth)
                        }
                    }
                }

                SettingsSection("Encryption") {
                    SettingsRow("Minimum TLS version", description: "Devices always use TLS 1.3 if the RADIUS server accepts it. See the guide for more information.") {
                        Picker("Minimum version", selection: $preset.tlsMinimum) { ForEach(TLSVersion.allCases) { Text($0.label).tag($0) } }
                            .labelsHidden().fixedSize()
                    }
                }
            }
            .padding(24)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    /// Narrower than the Settings tab's fields: this pane shares the window with the preset list.
    private static let fieldWidth: CGFloat = 200
}
