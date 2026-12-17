// MARK: - GuideView.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import SwiftUI

struct GuideView: View {
    @Environment(AppStore.self) private var store
    @State private var topic: Topic = .pfsense

    enum Topic: String, CaseIterable, Identifiable {
        case pfsense = "pfSense"
        case install = "Installing"
        case homepodSetup = "HomePod Setup"
        case revoke = "Revoking"
        case trouble = "Troubleshooting"
        case glossary = "Glossary"
        var id: String { rawValue }

        var introduction: String {
            switch self {
            case .pfsense: "One-time setup in pfSense so FreeRADIUS accepts the certificates this application issues."
            case .install: "How to put a profile on each kind of device."
            case .homepodSetup: "A brand-new or reset HomePod needs a little help before it can take a profile."
            case .revoke: "How to lock out a device whose certificate you no longer trust."
            case .trouble: "Find what you see, on the device or in the FreeRADIUS log, and follow the fix."
            case .glossary: "The words used throughout this application, in plain English."
            }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            Picker("Topic", selection: $topic) { ForEach(Topic.allCases) { Text($0.rawValue).tag($0) } }
                .pickerStyle(.segmented)
                .labelsHidden()
                .padding(.horizontal, 24)
                .padding(.vertical, 12)
                .frame(width: Layout.pageWidth)
            // The page fills the window, so this line spans it when the sidebar is hidden,
            // while the picker and the cards keep the page width.
            Divider()
            // Each topic starts at the top.
            PageScrollView(resetKey: topic) {
                VStack(alignment: .leading, spacing: 16) {
                    Text(topic.introduction)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    content
                }
                .padding(24)
                .frame(width: Layout.pageWidth)
                .frame(maxWidth: .infinity)
            }
        }
    }

    @ViewBuilder private var content: some View {
        switch topic {
        case .pfsense:
            ForEach(Self.pfSense) { GuideCard(section: $0) }
            ConfirmCard()
        case .install:
            ForEach(DeviceType.allCases) { type in
                GuideCard(section: GuideSection(symbol: type.symbol, title: type.label,
                                                body: InstallGuide.steps(for: type).enumerated().map { "\($0.offset + 1). \($0.element)" }.joined(separator: "\n")))
            }
        case .homepodSetup: ForEach(Self.homePod) { GuideCard(section: $0) }
        case .revoke: ForEach(Self.revoke) { GuideCard(section: $0) }
        case .trouble: ForEach(Self.trouble) { GuideCard(section: $0) }
        case .glossary:
            SettingsTable {
                ForEach(Self.glossary, id: \.0) { term, meaning in
                    HStack(alignment: .firstTextBaseline, spacing: 16) {
                        Text(term).bold().frame(width: 170, alignment: .leading)
                        Text(meaning).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
    }

    // MARK: Content

    static let pfSense: [GuideSection] = [
        .init(symbol: "1.circle", title: "Export the CA", body: """
        In pfSense, open **System > Certificates > Authorities**.
        1. On your CA's row, click the certificate icon (saves a .crt) and the key icon (saves a .key).
        2. Import both on the \"Certificates\" tab.
        3. Delete the .key file and empty the Trash — the key now lives only in your keychain.
        """),
        .init(symbol: "2.circle", title: "Export the Server Certificate", body: """
        Open **System > Certificates > Certificates**, find the certificate FreeRADIUS uses, and click its certificate icon to export it. Check it on the \"Certificates\" tab.
        • The name in its **Alternative Names** (pfSense copies the Common Name there automatically) is only a label. The network preset's trusted server names must match it, so a device can tell your server from an impostor. Devices never look it up in DNS, so it needs no host override, and a short name works as well as a full one such as radius.lan.home.arpa.
        • Its lifetime can be as long as you like. Apple's 825-day limit is for websites, not Wi-Fi sign-in.
        • Its key usage must include Digital Signature, which TLS 1.3 needs. pfSense's **Server Certificate** type includes it.
        """),
        .init(symbol: "3.circle", title: "FreeRADIUS EAP Settings", body: """
        Open **Services > FreeRADIUS > EAP**, then:
        • **SSL CA Certificate:** Choose your CA.
        • **SSL Server Certificate:** Choose the server certificate from step 2.
        • **Default EAP Type:** You can leave it on **PEAP**. Devices with an EAP-TLS profile ask for TLS and FreeRADIUS agrees, and any PEAP devices keep working.
        • **Check Client Certificate CN** (optional): FreeRADIUS then requires the EAP identity to equal the certificate's name. If you turn it on, set the network preset's **EAP identity** to {device}.
        • **Check Cert Issuer** (optional): Leave it off unless you need it. FreeRADIUS already accepts only certificates from the **SSL CA Certificate**. If you turn it on, fill in **CA Subject** with your CA's subject exactly as FreeRADIUS writes it, such as /CN=My Home CA/C=US. With it on and the subject empty, FreeRADIUS can reject every device.
        • Click **Save**.
        """),
        .init(symbol: "lock.shield", title: "TLS Version", body: """
        Each network preset sets the oldest TLS version its devices accept: **1.3** (the default) or **1.2**. The newest is always 1.3, so devices use 1.3 whenever the RADIUS server allows it.
        Out of the box, FreeRADIUS on pfSense supports up to TLS 1.2, so devices that require 1.3 can't authenticate. Its EAP settings page only has a **Minimum TLS version** setting; leave it at **1.2**.
        To allow TLS 1.3, change two lines in FreeRADIUS's EAP settings by hand, as below. Otherwise, set the network preset's minimum version to **1.2** in CertDeploy.
        1. Open **Diagnostics > Edit File**, type /usr/local/etc/raddb/mods-enabled/eap, and click **Load**.
        2. Find the line tls_min_version = "1.2" and add this line below it:
        `tls_max_version = "1.3"`
        3. Find the line ecdh_curve = "prime256v1" and change it to:
        `ecdh_curve = "X25519:prime256v1"`
        4. Click **Save**.
        5. Open **Status > Services** and restart **radiusd**. FreeRADIUS reads its settings only when it starts, so nothing changes until then.
        Why step 3: With only prime256v1 allowed, FreeRADIUS asks a device that offers X25519 to start the TLS 1.3 handshake over. macOS can hang at that point and never join, while iOS devices seem to tolerate it. Allowing X25519 avoids the restart, and prime256v1 stays available for everything else.
        Note: pfSense rewrites this file whenever you save a FreeRADIUS settings page or the package updates, which undoes both changes. See the card below for how to set up a Cron job that automatically puts them back.
        """),
        .init(symbol: "clock.arrow.circlepath", title: "Keep TLS 1.3 Supported in FreeRADIUS", body: """
        A small script checks the EAP settings file every minute. If the tls_max_version line is missing or ecdh_curve has been reset, it fixes the file and restarts FreeRADIUS. If both are already right, it does nothing, so FreeRADIUS restarts only after pfSense has rewritten the file.
        1. Open **Diagnostics > Edit File**, type /root/radius-tls13.sh, paste this script, and click **Save**:
        `#!/bin/sh`
        `# Re-applies FreeRADIUS EAP tweaks after pfSense rewrites the EAP file:`
        `# - TLS 1.3 support (tls_max_version)`
        `# - X25519 alongside P-256 (ecdh_curve); with P-256 alone the server asks the`
        `#   client to retry the TLS 1.3 handshake, and macOS's 802.1X client hangs on that.`
        `f=$(realpath /usr/local/etc/raddb/mods-enabled/eap)`
        `curve='ecdh_curve = "X25519:prime256v1"'`
        `changed=0`
        `if ! grep -q 'tls_max_version' "$f"; then`
        `  sed -i '' '/tls_min_version = /a\\`
        `tls_max_version = "1.3"`
        `' "$f"`
        `  changed=1`
        `fi`
        `if ! grep -qF "$curve" "$f"; then`
        `  if grep -q '^[[:space:]]*ecdh_curve' "$f"; then`
        `    sed -i '' 's/^\\([[:space:]]*ecdh_curve[[:space:]]*=\\).*/\\1 "X25519:prime256v1"/' "$f"`
        `  else`
        `    sed -i '' '/^[[:space:]]*tls_max_version/a\\`
        `ecdh_curve = "X25519:prime256v1"`
        `' "$f"`
        `  fi`
        `  changed=1`
        `fi`
        `[ "$changed" -eq 1 ] && service radiusd onerestart`
        `exit 0`
        2. Open **Diagnostics > Command Prompt**, run the script once, and check that it finishes without errors:
        `sh /root/radius-tls13.sh`
        3. Run this to check that both lines are in place. It should print each with its line number:
        `grep -n -E 'tls_max_version|ecdh_curve' /usr/local/etc/raddb/mods-enabled/eap`
        4. Open **System > Package Manager > Available Packages** and install **Cron**.
        5. Open **Services > Cron** and click **Add**. Set Minute, Hour, Day of the Month, Month, and Day of the Week to \\*, User to root, and Command to /bin/sh /root/radius-tls13.sh, then click **Save**.
        Note: After you save a FreeRADIUS settings page, TLS 1.3 support can take up to a minute to work. Until then, devices whose preset requires 1.3 can't join.
        """),
    ]

    static let homePod: [GuideSection] = [
        .init(symbol: "questionmark.circle", title: "Why It's Tricky", body: """
        A HomePod can't install a profile until it's set up, and setup copies the iPhone's current Wi-Fi network. If the iPhone is on WPA2 Enterprise, the HomePod can't copy those credentials, so setup stalls.
        """),
        .init(symbol: "homepod", title: "The Reliable Path", body: """
        1. On the iPhone, join a **WPA2/WPA3 Personal** network (for example, a guest or temporary SSID).
        2. Set up the HomePod in the Home application. It joins the same Personal network.
        3. Install the EAP-TLS profile on the HomePod through the iPhone (see Installing > HomePod).
        4. The HomePod moves to the enterprise network. Switch the iPhone back.
        If the HomePod doesn't move, restart it from the Home app.
        """),
        .init(symbol: "arrow.triangle.branch", title: "Fallbacks", body: """
        • Avoid setting up over the iPhone's Personal Hotspot — the HomePod would then try to stay on the hotspot.
        • Keep the PEAP profile on the HomePod while testing EAP-TLS, then remove it (Home app > HomePod settings > Profiles) so the two don't compete.
        Note: These steps follow Apple's documented behavior. Setup can change between audioOS versions.
        """),
    ]

    static let revoke: [GuideSection] = [
        .init(symbol: "info.circle", title: "How It Works", body: """
        FreeRADIUS refuses a certificate listed in your CA's Certificate Revocation List (CRL). pfSense's revocation page only lists certificates stored in pfSense, but it can also revoke any certificate by its serial number.
        """),
        .init(symbol: "wrench.and.screwdriver", title: "Revoke a Device", body: """
        1. On the \"Devices\" tab, select the device and copy its **Serial number**.
        2. In pfSense, open **System > Certificates > Revocation**. Edit your CA's CRL, or add one (method **Create an Internal Certificate Revocation List**) and save it first.
        3. Paste the serial number into **Revoke by Serial**, choose a reason, and click **Add**.
        4. In **Services > FreeRADIUS > EAP**, choose that CRL as the **SSL Revocation List** and save.
        5. Delete the device in this application, and remove the profile from the device if you still can.
        """),
    ]

    static let trouble: [GuideSection] = [
        .init(symbol: "wifi.exclamationmark", title: "\"Unable to Join the Network\" with No Log Lines", body: """
        The device stopped before FreeRADIUS decided anything. With a profile, a device never asks; it just fails.
        • The TLS version: If the preset requires TLS 1.3, FreeRADIUS must allow it (see TLS Version).
        • Trust: On the \"Certificates\" tab, the server certificate must be signed by your CA and have a name matching the preset's trusted server names.
        • A Mac that seems to connect, then keeps trying: See the next card.
        • To see the device's own reason, connect it to a Mac, open Console, select the device, click **Start**, search for eapolclient, and try to join again.
        • If the log shows nothing even for devices that work, check that logging is on (see pfSense > Turn On Logging).
        """),
        .init(symbol: "laptopcomputer.trianglebadge.exclamationmark", title: "A Mac Seems to Connect, Then Keeps Trying", body: """
        System Settings briefly shows the network as connected, the menu bar keeps showing the trying-to-connect animation, and FreeRADIUS logs nothing. Other devices may join without trouble.
        The cause: FreeRADIUS allows only the prime256v1 curve, so it asks the Mac to start the TLS 1.3 handshake over, and the Mac's 802.1X client (eapolclient) stops responding at that point. A stuck eapolclient blocks every later attempt on the Mac, even with PEAP or a different profile, and even when the server has been fixed.
        1. On pfSense, allow X25519 (see TLS Version, step 3) and check that the Cron script keeps it in place.
        2. On the Mac, open Terminal and stop the stuck client. The Mac starts a new one on the next join:
        `pkill eapolclient`
        3. Join the network again.
        To see what the Mac's 802.1X client did, run this in Terminal. A join that hangs logs "send_second_client_hello" and nothing after it; one that works ends with "successfully authenticated".
        `/usr/bin/log show --last 30m --style compact --predicate 'process == "eapolclient"' | grep -E 'handshake state|authenticated'`
        """),
        .init(symbol: "key.slash", title: "\"MS-CHAP2-Response is incorrect\"", body: """
        A PEAP error: The server computed a different answer from the password. If the \"Verify\" tab shows the profile has the right password, the cause is the device's supplicant or FreeRADIUS, not the profile.
        • Fix: Move that device to EAP-TLS, which doesn't use MS-CHAPv2 at all.
        """),
        .init(symbol: "lock.slash", title: "TLS Alert \"protocol version\" or the Handshake Stops at Once", body: """
        The device requires a newer TLS version than the server allows. In FreeRADIUS's debug output, "recv TLS 1.3 Handshake, ClientHello" is followed by "send TLS 1.2 Alert, fatal protocol_version".
        • Fix: Set the network preset's TLS minimum to 1.2 and rebuild its profiles, or let FreeRADIUS use TLS 1.3 (see TLS Version).
        """),
        .init(symbol: "questionmark.diamond", title: "TLS Alert \"unknown ca\"", body: """
        One side doesn't trust the other's certificate.
        • Sent by the **device**: The profile's CA doesn't match the one that signed the server certificate. Re-check the \"Certificates\" tab.
        • Sent by **FreeRADIUS**: The device certificate wasn't issued by the CA chosen in **Services > FreeRADIUS > EAP > SSL CA Certificate**.
        """),
        .init(symbol: "clock.badge.exclamationmark", title: "\"certificate expired\"", body: """
        • A device certificate: Renew it on the \"Devices\" tab and reinstall. For a device added with a pfSense .p12, export a new one, then delete the device and add it again.
        • The server certificate: Renew it in pfSense, then re-check it here.
        • Also check that pfSense's clock is correct.
        """),
        .init(symbol: "ellipsis.rectangle", title: "The Device Keeps Asking for a Password", body: """
        With EAP-TLS there's no password, so the device isn't using the profile: An older profile or a manually joined network for the same SSID is winning.
        • Forget the network on the device, remove old profiles, and reinstall.
        """),
        .init(symbol: "seal", title: "Profile Shows \"Not Verified\"", body: """
        The device doesn't trust the certificate that signed the profile yet. The profile carries your CA, but a device checks the signature before installing anything, so a first install usually shows "Not Verified". Profiles installed after your CA is trusted can show "Verified".
        • Unsigned profiles show "Unsigned". Either way the profile works.
        """),
        .init(symbol: "homepod", title: "The HomePod Won't Switch Networks", body: """
        Restart it from the Home app.
        • No log lines at all: It isn't trying, or it refused the server's certificate (see "Unable to Join the Network" above). Reinstall the profile (see HomePod Setup).
        • **Login incorrect** lines: A certificate problem listed above.
        """),
    ]

    static let glossary: [(String, String)] = [
        ("CA", "Certificate authority: The master stamp. Your pfSense CA signs certificates, and anything that trusts the CA trusts what it signed."),
        ("Certificate", "A public ID card: A name, a validity period, and a public key, signed by a CA."),
        ("Private key", "The secret half that goes with a certificate. Whoever has it can prove they own the certificate, so it never leaves your keychain or the device."),
        (".p12", "A password-protected file holding a certificate and its private key together."),
        ("EAP-TLS", "Wi-Fi sign-in where the device proves who it is with its certificate. No passwords to type or leak."),
        ("PEAP", "Wi-Fi sign-in with a username and password inside an encrypted tunnel (MS-CHAPv2)."),
        ("RADIUS", "The server (FreeRADIUS here) that says yes or no when a device joins. Your access points ask it about every device."),
        ("TLS", "The encryption used between the device and FreeRADIUS during sign-in. Devices use 1.3 when the server allows it, and 1.2 only if a network preset permits it."),
        ("VLAN", "A separate virtual network sharing the same cables and access points. Each Wi-Fi network (SSID) can be placed on its own VLAN."),
        ("Profile", "A .mobileconfig settings file Apple devices install. This application's profiles hold your CA, the device certificate, and the Wi-Fi settings."),
        ("Signing", "A tamper seal on the profile. If anyone edits the file, the seal breaks. The seal is made with the profile-signing certificate, which your CA issues and this application keeps in your keychain; pfSense doesn't need it and can't make one."),
        ("Trusted server name", "The name a device expects to find in the FreeRADIUS certificate before it sends anything. It's compared only with the certificate, never looked up in DNS."),
        ("Trust anchor", "The certificate a device starts from when deciding whom to trust — here, your CA."),
    ]
}

/// One titled section of the guide, in a card.
struct GuideSection: Identifiable {
    var id: String { title }
    let symbol: String
    let title: String
    /// Lines: "• " bullets, "1. " steps, a whole line in `backticks` as a code sample (consecutive ones
    /// form one sample),
    /// "(…)" as a footnote; anything else is a paragraph. **Bold** is Markdown.
    let body: String
}

private struct GuideCard: View {
    let section: GuideSection

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: section.symbol)
                    .font(.title2)
                    .foregroundStyle(.secondary)
                    .frame(width: 28)
                Text(section.title).font(.headline)
            }
            // The card's padding above, less 2 points: optically centered between the card's
            // top edge and the divider.
            .padding(.bottom, Self.padding - 2)
            // Inside the card's padding, so it spans the text, not the card.
            Divider()
            VStack(alignment: .leading, spacing: 12) {
                ForEach(Array(Self.blocks(section.body).enumerated()), id: \.offset) { _, line in
                    GuideLine(line: line)
                }
            }
            .padding(.top, 12)
        }
        .padding(Self.padding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .fieldEdgeChrome(.card)
    }

    private static let padding: CGFloat = 14

    /// The body's lines, with consecutive code lines joined into one multi-line code sample.
    static func blocks(_ body: String) -> [String] {
        var out: [String] = []
        var code: [String] = []
        func flush() { if !code.isEmpty { out.append("`" + code.joined(separator: "\n") + "`"); code = [] } }
        for line in body.components(separatedBy: "\n") {
            if line.hasPrefix("`"), line.hasSuffix("`"), line.count > 2 {
                code.append(String(line.dropFirst().dropLast()))
            } else {
                flush(); out.append(line)
            }
        }
        flush()
        return out
    }
}

private struct GuideLine: View {
    let line: String

    /// Bullets and step numbers share one column this wide, so item text always starts at the
    /// same indent, and code samples (which follow steps) start there too.
    private static let markerWidth: CGFloat = 20
    private static let markerSpacing: CGFloat = 8

    var body: some View {
        if line.hasPrefix("• ") {
            HStack(alignment: .firstTextBaseline, spacing: Self.markerSpacing) {
                Image(systemName: "circle.fill").font(.system(size: 5)).foregroundStyle(.tertiary)
                    .frame(width: Self.markerWidth)
                    .alignmentGuide(.firstTextBaseline) { $0[.bottom] + 1 }
                text(String(line.dropFirst(2)))
            }
        } else if let dot = line.firstIndex(of: "."), let n = Int(line[..<dot]), line[line.index(after: dot)...].hasPrefix(" ") {
            HStack(alignment: .firstTextBaseline, spacing: Self.markerSpacing) {
                Text("\(n)")
                    .font(.caption.bold().monospacedDigit())
                    .foregroundStyle(.secondary)
                    .frame(width: Self.markerWidth, height: Self.markerWidth)
                    .background(.fill.tertiary, in: Circle())
                    .alignmentGuide(.firstTextBaseline) { $0[.firstTextBaseline] }
                text(String(line[line.index(dot, offsetBy: 2)...]))
            }
        } else if line.hasPrefix("`"), line.hasSuffix("`"), line.count > 2 {
            let code = String(line.dropFirst().dropLast())
            // The Copy button sits on the first line by a fixed guide rather than by its glyph's
            // baseline, so it doesn't move when its glyph changes.
            HStack(alignment: .firstTextBaseline) {
                Text(code)
                    .font(.callout.monospaced())
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                CopyButton(value: code)
                    .alignmentGuide(.firstTextBaseline) { $0[VerticalAlignment.center] + 4 }
            }
            .padding(.horizontal, 10).padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.fill.quaternary, in: RoundedRectangle(cornerRadius: 6))
            .padding(.leading, Self.markerWidth + Self.markerSpacing)
        } else if line.hasPrefix("(") {
            Text(LocalizedStringKey(line)).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        } else {
            text(line)
        }
    }

    private func text(_ s: String) -> some View {
        Text(LocalizedStringKey(s)).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
    }
}

/// The checklist item for the pfSense steps.
private struct ConfirmCard: View {
    @Environment(AppStore.self) private var store

    var body: some View {
        @Bindable var store = store
        SettingsTable {
            SettingsDescribedToggle("I've done the pfSense steps above", description: "Checks off the last item on the \"Home\" tab's checklist.",
                        isOn: $store.state.pfSenseStepsConfirmed)
        }
        .onChange(of: store.state.pfSenseStepsConfirmed) { store.save() }
    }
}
