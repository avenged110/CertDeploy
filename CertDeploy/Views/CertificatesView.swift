// MARK: - CertificatesView.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import SwiftUI

struct CertificatesView: View {
    @Environment(AppStore.self) private var store
    @State private var caCertPEM = ""
    @State private var caKeyPEM = ""
    @State private var caPassphrase = ""
    @State private var serverPEM = ""
    @State private var confirmReplaceCA = false
    @State private var replacingServer = false

    var body: some View {
        PageScrollView {
            VStack(alignment: .leading, spacing: 20) {
                caSection
                serverSection
                signingSection
            }
            .padding(24)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        // Don't keep pasted key text around after leaving the screen.
        .onDisappear { caKeyPEM = ""; caPassphrase = "" }
    }

    // MARK: CA

    @ViewBuilder private var caSection: some View {
        CardSection(title: "1. Your Certificate Authority (CA)", help: "The CA is the trusted \"stamp\" that signs every certificate on your network. Devices trust the Wi-Fi server because your CA signed it, and FreeRADIUS trusts devices for the same reason. The private key is stored only in your login keychain.") {
            if let ca = store.caCertificate, !confirmReplaceCA {
                summary(ca)
                HStack {
                    Spacer()
                    Button("Replace CA…") { confirmReplaceCA = true }
                }
            } else {
                Text("In pfSense, go to **System > Certificates > Authorities**. On your CA's row, click the certificate icon (exports the CA certificate) and the key icon (exports its private key). Then paste both below or choose the downloaded files.")
                    .fixedSize(horizontal: false, vertical: true)
                pemField("CA certificate", text: $caCertPEM, placeholder: "-----BEGIN CERTIFICATE-----", ext: ["crt", "pem", "cer"])
                pemField("CA private key", text: $caKeyPEM, placeholder: "-----BEGIN PRIVATE KEY-----", ext: ["key", "pem"])
                TableRow("Key passphrase", note: "Only needed if the key file is encrypted (its text says ENCRYPTED). pfSense exports keys without a passphrase, so leave it empty.") {
                    SecureField("", text: $caPassphrase, prompt: Text("None"))
                        .labelsHidden().textFieldStyle(.roundedBorder).multilineTextAlignment(.trailing).frame(width: 200)
                }
                HStack {
                    if confirmReplaceCA { Button("Cancel") { confirmReplaceCA = false } }
                    Spacer()
                    Button("Import CA") {
                        Task {
                            await store.importCA(certPEM: caCertPEM, keyPEM: caKeyPEM, passphrase: caPassphrase)
                            if store.caCertificate != nil, store.lastResult?.isError == false {
                                caKeyPEM = ""; caPassphrase = ""; caCertPEM = ""; confirmReplaceCA = false
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(caCertPEM.isEmpty || caKeyPEM.isEmpty)
                }
            }
        }
    }

    // MARK: Server

    @ViewBuilder private var serverSection: some View {
        CardSection(title: "2. FreeRADIUS Server Certificate", help: "Before a device sends anything, it checks the server's certificate. If anything below is red, devices will refuse to connect or ask you to trust the server — which a HomePod can't do.") {
            if let server = store.serverCertificate, !replacingServer {
                summary(server)
                ForEach(store.serverChecks) { CheckRow(check: $0) }
                HStack {
                    Spacer()
                    Button("Replace Certificate…") { replacingServer = true }
                }
            } else {
                Text("In pfSense, go to **System > Certificates > Certificates** and click the certificate icon (export) on the certificate chosen as **SSL Server Certificate** in **Services > FreeRADIUS > EAP**. Only the certificate is needed, never its key.")
                    .fixedSize(horizontal: false, vertical: true)
                pemField("Server certificate", text: $serverPEM, placeholder: "-----BEGIN CERTIFICATE-----", ext: ["crt", "pem", "cer"])
                HStack {
                    if replacingServer { Button("Cancel") { replacingServer = false; serverPEM = "" } }
                    Spacer()
                    Button("Check Certificate") {
                        store.importServerCertificate(pem: serverPEM)
                        if store.lastResult?.isError == false { serverPEM = ""; replacingServer = false }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(serverPEM.isEmpty)
                }
            }
        }
    }

    // MARK: Signing

    @ViewBuilder private var signingSection: some View {
        CardSection(title: "3. Profile-Signing Certificate", help: "A tamper seal for the profile files this application makes. It has nothing to do with Wi-Fi sign-in, and it isn't a web server certificate: It's a small certificate from your CA marked for code signing. pfSense can't make certificates with that usage, so click Create Signing Certificate and the application has your CA issue one and keeps it in your login keychain. Import .p12 is only for a code-signing certificate made with another tool. Devices that already trust your CA show signed profiles as \"Verified\".") {
            if let s = store.signingCertificate { summary(s) }
            HStack {
                Spacer()
                Button("Import .p12…") {
                    Task {
                        guard let url = await chooseFile(["p12", "pfx"], title: "Choose the Signing Certificate's .p12") else { return }
                        let data: Data
                        do { data = try url.readSmallFile() } catch { store.report(error, subject: .certificates, outcome: "The signing certificate wasn't imported."); return }
                        let alert = NSAlert()
                        alert.messageText = "Enter the Password for \(url.lastPathComponent)"
                        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 240, height: 24))
                        alert.accessoryView = field
                        alert.addButton(withTitle: "Import"); alert.addButton(withTitle: "Cancel")
                        if alert.runModal() == .alertFirstButtonReturn { store.importSigningIdentity(p12: data, password: field.stringValue) }
                    }
                }
                Button(store.signingCertificate == nil ? "Create Signing Certificate" : "Renew Signing Certificate") {
                    Task { await store.createSigningIdentity() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.caCertificate == nil)
            }
        }
    }

    // MARK: Pieces

    private func summary(_ c: CertificateInfo) -> some View {
        Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 4) {
            GridRow { Text("Name:").foregroundStyle(.secondary); Text(c.subjectCommonName ?? "—").bold() }
            GridRow { Text("Issued by:").foregroundStyle(.secondary); Text(c.issuerCommonName ?? "—") }
            GridRow { Text("Valid:").foregroundStyle(.secondary); Text("\(c.notBefore.formatted(date: .abbreviated, time: .omitted)) – \(c.notAfter.formatted(date: .abbreviated, time: .omitted))") }
            if !c.dnsNames.isEmpty { GridRow { Text("DNS names:").foregroundStyle(.secondary); Text(c.dnsNames.joined(separator: ", ")) } }
            GridRow { Text("SHA-256:").foregroundStyle(.secondary); Text(c.sha256Fingerprint).font(.caption.monospaced()).textSelection(.enabled) }
        }
    }

    private func pemField(_ title: String, text: Binding<String>, placeholder: String, ext: [String]) -> some View {
        VStack(alignment: .leading) {
            HStack {
                Text(title)
                Spacer()
                Button("Choose File…") {
                    Task {
                        guard let url = await chooseFile(title: "Choose the " + title.split(separator: " ").map { $0.prefix(1).uppercased() + $0.dropFirst() }.joined(separator: " ")) else { return }
                        do {
                            guard let s = String(data: try url.readSmallFile(), encoding: .utf8) else { throw AppError.rejected("That file isn't text. Choose the PEM file pfSense exported.") }
                            text.wrappedValue = s
                        } catch { store.report(error, subject: .certificates, outcome: "\"\(url.lastPathComponent)\" couldn't be read.") }
                    }
                }
            }
            TextEditor(text: text)
                .font(.caption.monospaced())
                .autocorrectionDisabled()
                .scrollContentBackground(.hidden)
                .padding(4)
                .frame(height: 70)
                .fieldEdgeChrome()
                .overlay(alignment: .topLeading) {
                    if text.wrappedValue.isEmpty { Text(placeholder).font(.caption.monospaced()).foregroundStyle(.tertiary).padding(4).allowsHitTesting(false) }
                }
        }
    }
}

/// A titled card on the Certificates page: the title with its help button, then a grouped table.
private struct CardSection<Content: View>: View {
    let title: String
    let help: String
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack { Text(title).font(.headline); HelpButton(what: help) }
            GroupedTable { content }
        }
    }
}
