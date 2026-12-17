// MARK: - VerifyView.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import Security
import SwiftUI
import UniformTypeIdentifiers

struct VerifyView: View {
    @Environment(AppStore.self) private var store
    @Environment(Navigation.self) private var nav
    @State private var inspection: ProfileInspection?
    @State private var fileName: String?
    @State private var targeted = false
    /// The file being checked. Opening another cancels it, so a slower, earlier file can't
    /// replace the results of a later one.
    @State private var check: Task<Void, Never>?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SettingsTable {
                HStack(spacing: SettingsMetrics.tableControlSpacing) {
                    Text("Open any .mobileconfig file to see exactly what's inside (like `security cms -D`), check its signature, and find common mistakes. Drop a file here or select one.")
                        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: SettingsMetrics.tableControlSpacing)
                    Button("Select Profile…") { pick() }.settingsTrailingControl()
                }
            }
            if let r = inspection {
                GroupBox {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(fileName ?? "").font(.headline)
                        signatureRow(r)
                        ForEach(Array(r.problems.enumerated()), id: \.offset) { StatusLabel(.fail, $0.element) }
                        ForEach(Array(r.notes.enumerated()), id: \.offset) { StatusLabel(.info, $0.element) }
                        if r.problems.isEmpty { StatusLabel(.pass, "No structural problems found.") }
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(6)
                }
                Text("Decoded Contents").font(.headline)
                PageScrollView(resetKey: fileName) {
                    Text(r.xml).font(.caption.monospaced()).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).padding(8)
                }
                .background(.background.secondary, in: RoundedRectangle(cornerRadius: 6))
            } else {
                RoundedRectangle(cornerRadius: 12).strokeBorder(style: StrokeStyle(lineWidth: 2, dash: [6]))
                    .foregroundStyle(targeted ? Color.accentColor : .secondary)
                    .overlay { Label("Drop a .mobileconfig file here", systemImage: "doc.badge.gearshape").font(.title3).foregroundStyle(.secondary) }
            }
        }
        .padding(24)
        .onDrop(of: [.fileURL], isTargeted: $targeted) { providers in
            _ = providers.first?.loadObject(ofClass: URL.self) { url, _ in
                if let url { Task { @MainActor in open(url) } }
            }
            return true
        }
        .onAppear { if nav.openVerifyPicker { nav.openVerifyPicker = false; pick() } }
        .onChange(of: nav.openVerifyPicker) { if nav.openVerifyPicker { nav.openVerifyPicker = false; pick() } }
    }

    @ViewBuilder private func signatureRow(_ r: ProfileInspection) -> some View {
        switch r.signature {
        case .unsigned:
            StatusLabel(.neutral, "Not signed. Devices show it as \"Unsigned\" — it still installs and works.")
        case .validTrusted:
            StatusLabel(.pass, "Signed by \(r.signerCommonName ?? "?") — the signature is intact and was made by a certificate \(r.checkedAgainstCA ? "from your CA" : "this Mac trusts (import your CA to check it against yours)").")
        case .validUntrusted(let why):
            StatusLabel(.warn, "Signed by \(r.signerCommonName ?? "?"). \(why) Devices that don't trust the signer show it as \"Not Verified\", but it still installs.")
        case .invalid(let why):
            StatusLabel(.fail, "Signature problem: \(why)")
        }
    }

    private func pick() {
        Task { if let url = await chooseFile(["mobileconfig"], title: "Choose a Profile to Verify") { open(url) } }
    }

    private func open(_ url: URL) {
        let data: Data
        do { data = try url.readSmallFile() } catch let error as AppError {
            store.report(error, subject: .verification, outcome: "The profile couldn't be opened."); return
        } catch {
            store.report(AppError.rejected("That file couldn't be read."), subject: .verification, outcome: "The profile couldn't be opened."); return
        }
        let name = url.lastPathComponent
        let anchor = store.caCertificate?.der
        check?.cancel()
        check = Task {
            // Signature and trust checks run off the main thread.
            let result = await Task.detached {
                ProfileInspector.inspect(data, anchor: anchor.flatMap { SecCertificateCreateWithData(nil, $0 as CFData) })
            }.value
            guard !Task.isCancelled else { return }
            // Set together, so the previous file's results never show under this file's name.
            fileName = name
            inspection = result
        }
    }
}
