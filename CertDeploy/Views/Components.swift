// MARK: - Components.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import SwiftUI
import UniformTypeIdentifiers

enum SidebarItem: String, CaseIterable, Identifiable, Hashable {
    case home, devices, networks, certificates, verify, guide, settings
    var id: String { rawValue }
    var label: String {
        switch self {
        case .home: "Home"
        case .devices: "Devices"
        case .networks: "Networks"
        case .certificates: "Certificates"
        case .verify: "Verify a Profile"
        case .guide: "Guide"
        case .settings: "Settings"
        }
    }
    var symbol: String {
        switch self {
        case .home: "house"
        case .devices: "homepod.and.appletv"
        case .networks: "wifi"
        case .certificates: "checkmark.seal"
        case .verify: "magnifyingglass"
        case .guide: "book"
        case .settings: "gearshape"
        }
    }
}

/// What a "?" button explains: what the setting does, its default, and when to change it.
struct HelpText {
    var what: String
    var defaultValue: String? = nil
    var whenToChange: String? = nil
}

/// macOS's standard round help button, opening a popover that explains a setting.
struct HelpButton: View {
    let text: HelpText
    @State private var shown = false

    init(_ text: HelpText) { self.text = text }
    init(what: String, defaultValue: String? = nil, whenToChange: String? = nil) {
        text = HelpText(what: what, defaultValue: defaultValue, whenToChange: whenToChange)
    }

    var body: some View {
        HelpLink { shown.toggle() }
            .controlSize(.small)
            .help("What is this?")
            .popover(isPresented: $shown, arrowEdge: .trailing) {
                VStack(alignment: .leading, spacing: 8) {
                    Text(text.what)
                    if let d = text.defaultValue { Text("**Default:** \(d)") }
                    if let w = text.whenToChange { Text("**When to change it:** \(w)") }
                }
                .font(.callout)
                .foregroundStyle(.primary)
                // A popover inherits its anchor's environment, and a grouped Form's trailing
                // column right-aligns text; help reads from the left wherever its button sits.
                .multilineTextAlignment(.leading)
                .frame(width: 320, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
                .padding()
            }
    }
}

// MARK: - Sheets

/// Every sheet's frame, after Film Tracker's: the name in a title strip across the top (on the
/// control background), the content on the window background below it, and the buttons in a
/// gutter along the bottom. All sheets share one fixed size.
///
/// The content isn't in a scroll view: the Add a Device and 5-steps sheets always fit. Only a
/// sheet whose text varies (the result sheet) passes `scrollsIfNeeded`, and even then a scroll
/// view is used only when that particular content is taller than the sheet.
struct SheetChrome<Content: View, Buttons: View>: View {
    let title: String
    var scrollsIfNeeded = false
    let content: Content
    let buttons: Buttons

    init(_ title: String, scrollsIfNeeded: Bool = false,
         @ViewBuilder content: () -> Content, @ViewBuilder buttons: () -> Buttons) {
        self.title = title
        self.scrollsIfNeeded = scrollsIfNeeded
        self.content = content()
        self.buttons = buttons()
    }

    var body: some View {
        VStack(spacing: 0) {
            Text(title)
                .font(.system(size: 14, weight: .semibold, design: .rounded))
                .lineLimit(1).truncationMode(.tail)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10).padding(.horizontal, 20)
                .background(Color(NSColor.controlBackgroundColor))
                .overlay(Divider(), alignment: .bottom)
            Group {
                if scrollsIfNeeded {
                    // The first view that fits wins: the plain content, else the same in a scroll view.
                    ViewThatFits(in: .vertical) {
                        padded.frame(maxHeight: .infinity, alignment: .top)
                        ScrollView { padded }
                    }
                } else {
                    padded.frame(maxHeight: .infinity, alignment: .top)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            Divider()
            HStack(spacing: 12) { buttons }
                .padding(.vertical, 12).padding(.horizontal, 20)
        }
        .background(Color(NSColor.windowBackgroundColor))
        .frame(width: Layout.sheetSize, height: Layout.sheetSize)
    }

    private var padded: some View {
        content.padding(20).frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// A gutter button's label, as in Film Tracker: 12 pt text with a little room around it.
struct GutterLabel: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View { Text(text).padding(4).font(.system(size: 12)) }
}

/// "What just happened and what do I do next": the outcome beside its badge, then the two
/// sections as the Settings tab's tables.
struct ResultPanel: View {
    let result: ActionResult
    let dismiss: () -> Void

    var body: some View {
        SheetChrome(result.title, scrollsIfNeeded: true) {
            VStack(alignment: .leading, spacing: 18) {
                StatusLabel(result.isError ? .fail : result.hasWarnings ? .warn : .pass, result.headline, diameter: 18)
                    .font(.headline)
                if !result.happened.isEmpty {
                    SettingsSection(result.isError ? "What Went Wrong" : "What Just Happened", footer: result.happenedFooter) {
                        Text(result.happened).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    }
                }
                if !result.next.isEmpty {
                    SettingsSection("What to Do Next") {
                        ForEach(Array(result.next.enumerated()), id: \.offset) { i, step in
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                // Numbered only when there's more than one step.
                                if result.next.count > 1 { Text("\(i + 1).").monospacedDigit().foregroundStyle(.secondary) }
                                Text(step).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                }
            }
        } buttons: {
            if let url = result.fileURL {
                Button { NSWorkspace.shared.activateFileViewerSelecting([url]) } label: { GutterLabel("Show in Finder") }
                ShareLink(item: url) { GutterLabel("Share (AirDrop)…") }
            }
            Spacer()
            Button(action: dismiss) { GutterLabel("Done") }.keyboardShortcut(.defaultAction)
        }
    }
}

// MARK: - Status badges

/// The outcome a status badge shows.
enum StatusLevel {
    case pass, warn, fail, info, neutral

    init(_ level: CertificateCheck.Level) {
        switch level {
        case .pass: self = .pass
        case .warn: self = .warn
        case .fail: self = .fail
        }
    }

    var glyph: String {
        switch self {
        case .pass: "checkmark"
        case .warn: "exclamationmark"
        case .fail: "xmark"
        case .info: "info"
        case .neutral: "minus"
        }
    }

    var color: Color {
        switch self {
        case .pass: .green
        case .warn: .orange
        case .fail: .red
        case .info: .blue
        case .neutral: .gray
        }
    }
}

/// A status glyph on a colored circle, from UtilityKit's shared GlyphBadge.
struct StatusBadge: View {
    let level: StatusLevel
    var diameter: CGFloat = 16

    init(_ level: StatusLevel, diameter: CGFloat = 16) {
        self.level = level
        self.diameter = diameter
    }

    var body: some View {
        GlyphBadge(systemName: level.glyph, color: level.color, diameter: diameter)
            .frame(width: diameter, height: diameter)
            .accessibilityHidden(true)
    }
}

/// A status badge beside text, the badge centered on the text's first line.
struct StatusLabel<Content: View>: View {
    let level: StatusLevel
    var diameter: CGFloat = 16
    @ViewBuilder let content: Content

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            BaselineBadge(level: level, diameter: diameter)
            content.fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// A status badge whose center sits a little above the text baseline, as a capital's middle does.
private struct BaselineBadge: View {
    let level: StatusLevel
    let diameter: CGFloat

    var body: some View {
        let lift = diameter * 0.3
        StatusBadge(level, diameter: diameter)
            .alignmentGuide(.firstTextBaseline) { $0[VerticalAlignment.center] + lift }
    }
}

extension StatusLabel where Content == Text {
    init(_ level: StatusLevel, _ text: String, diameter: CGFloat = 16) {
        self.level = level
        self.diameter = diameter
        self.content = Text(text)
    }
}

/// Copies a value to the clipboard. After a successful copy its glyph turns into a
/// checkmark for two seconds, both ways with the native replace animation. The glyph sits
/// in a fixed box, so the button keeps its size whichever glyph it shows. (The same button
/// as CalShare's.)
struct CopyButton: View {
    let value: String
    @State private var copied = false
    @State private var reset: Task<Void, Never>?

    static let glyphSize: CGFloat = 16

    var body: some View {
        Button {
            NSPasteboard.general.clearContents()
            guard NSPasteboard.general.setString(value, forType: .string) else { return }
            copied = true
            reset?.cancel()
            reset = Task { @MainActor in
                try? await Task.sleep(for: .seconds(2))
                guard !Task.isCancelled else { return }
                copied = false
            }
        } label: {
            Image(systemName: copied ? "checkmark.circle.fill" : "doc.on.doc")
                .contentTransition(.symbolEffect(.replace))
                .frame(width: Self.glyphSize, height: Self.glyphSize)
                // The pages turn animations off (PageSwitcher); this change turns them on.
                .transaction(value: copied) { transaction in
                    transaction.disablesAnimations = false
                    transaction.animation = .default
                }
        }
        .controlSize(.small)
        .help("Copy")
        .onDisappear { reset?.cancel() }
    }
}

struct CheckRow: View {
    let check: CertificateCheck
    var body: some View {
        StatusLabel(level: StatusLevel(check.level)) {
            VStack(alignment: .leading, spacing: 2) {
                Text(check.title).bold()
                Text(check.detail).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

// MARK: - File dialogs

/// Picks one file with UtilityKit's shared open panel, shown as a sheet on the front window.
/// `types` are file name extensions; none allows any file.
@MainActor func chooseFile(_ types: [String] = [], title: String, prompt: String = "Choose") async -> URL? {
    let selection = await OpenPanelPresenter.present(configuration: .init(
        allowedContentTypes: types.compactMap { UTType(filenameExtension: $0) }, title: title, prompt: prompt))
    guard case .urls(let urls) = selection else { return nil }
    return urls.first
}

/// Asks where to save, as a sheet on the front window, the way the open panel is shown.
/// (UtilityKit has no save panel; this follows its open panel's presentation.)
@MainActor func chooseSaveLocation(suggestedName: String, types: [String], title: String) async -> URL? {
    let panel = NSSavePanel()
    panel.title = title
    panel.nameFieldStringValue = suggestedName
    panel.allowedContentTypes = types.compactMap { UTType(filenameExtension: $0) }
    panel.canCreateDirectories = true
    guard let window = NSApp.keyWindow ?? NSApp.mainWindow else {
        return panel.runModal() == .OK ? panel.url : nil
    }
    let response = await panel.beginSheetModal(for: window)
    return response == .OK ? panel.url : nil
}

// MARK: - Scrolling

/// Re-injects what an NSHostingView doesn't inherit from the enclosing SwiftUI environment.
struct ModelEnvironment: ViewModifier {
    let store: AppStore
    let nav: Navigation

    func body(content: Content) -> some View {
        content
            .environment(store)
            .environment(nav)
            .settingsTableStyle(.card)
            // Each hosted page is a SwiftUI tree of its own, so PageSwitcher's transaction
            // doesn't reach it. Without this, the page animates its own re-layout while
            // AppKit resizes the detail column for the sidebar.
            .transaction { transaction in
                transaction.animation = nil
                transaction.disablesAnimations = true
            }
    }
}

/// The app's scroll container: UtilityKit's AppKitScrollView, with the models re-injected.
///
/// The window is a fixed size, so whether a page overflows is known: Settings, Certificates
/// and the Guide always do. A page that fits except in some states (Home, with many devices
/// expiring) passes `scrollsIfNeeded`: its content then sits in a scroll view only while it's
/// taller than the page.
struct PageScrollView<Content: View>: View {
    @Environment(AppStore.self) private var store
    @Environment(Navigation.self) private var nav
    var resetKey: AnyHashable?
    var scrollsIfNeeded = false
    let content: Content

    init(resetKey: AnyHashable? = nil, scrollsIfNeeded: Bool = false, @ViewBuilder content: () -> Content) {
        self.resetKey = resetKey
        self.scrollsIfNeeded = scrollsIfNeeded
        self.content = content()
    }

    var body: some View {
        if scrollsIfNeeded {
            // The first view that fits wins: the plain content, else the same in a scroll view.
            ViewThatFits(in: .vertical) {
                content.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
                scrolling
            }
        } else {
            scrolling
        }
    }

    private var scrolling: some View {
        AppKitScrollView(modifier: ModelEnvironment(store: store, nav: nav), contentResetKey: resetKey) { content }
    }
}

extension String {
    /// The string, cut to at most `limit` characters with an ellipsis when it's longer.
    /// For naming user-entered items in alerts.
    func truncated(to limit: Int) -> String {
        count > limit ? prefix(limit - 1).trimmingCharacters(in: .whitespaces) + "…" : self
    }
}
