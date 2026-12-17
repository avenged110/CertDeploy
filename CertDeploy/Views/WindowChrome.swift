// MARK: - WindowChrome.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only
// Fixed-size window construction, following CalShare's MainWindowConfigurator.

import AppKit
import SwiftUI

enum WindowID {
    static let main = "main"
}

/// Fixed dimensions. The window never resizes, so every page knows exactly how much room it has.
enum Layout {
    static let sidebarWidth: CGFloat = 220
    /// The split view's divider between the sidebar and the page.
    static let dividerWidth: CGFloat = 1
    /// Wide enough for the Devices table and the Networks list beside its editor.
    static let pageWidth: CGFloat = 760
    /// The sidebar, its divider and the page, so the window is already the width the shown
    /// sidebar needs, even when it opens with the sidebar hidden.
    static let windowWidth = sidebarWidth + dividerWidth + pageWidth
    static let windowHeight: CGFloat = 720
    /// Every sheet is this wide and this tall.
    static let sheetSize: CGFloat = 500
}

// MARK: - SidebarToggleFocus

/// Keeps the toolbar's sidebar button out of keyboard focus, so it doesn't show a focus ring
/// after every toggle when keyboard navigation is on. Reached through its toolbar item, by
/// SwiftUI's identifier for it; should that identifier change, the button keeps its focus ring.
@MainActor
final class SidebarToggleFocus: NSObject {
    private static let identifier = NSToolbarItem.Identifier("com.apple.SwiftUI.navigationSplitView.toggleSidebar")
    private static var shared: SidebarToggleFocus?

    static func install() {
        guard shared == nil else { return }
        let observer = SidebarToggleFocus()
        shared = observer
        NotificationCenter.default.addObserver(observer, selector: #selector(toolbarWillAddItem(_:)),
                                               name: NSToolbar.willAddItemNotification, object: nil)
    }

    @objc private func toolbarWillAddItem(_ notification: Notification) {
        guard let item = notification.userInfo?["item"] as? NSToolbarItem,
              item.itemIdentifier == Self.identifier else { return }
        // The item's button is in place by the next turn of the run loop.
        Task { item.view.map(Self.refuseFocus) }
    }

    private static func refuseFocus(_ view: NSView) {
        (view as? NSControl)?.refusesFirstResponder = true
        view.subviews.forEach(refuseFocus)
    }
}

// MARK: - MainWindowConfigurator

/// Applies the fixed-size policy to the main window as soon as it exists.
///
/// `.windowResizability(.contentSize)` fixes the size but leaves the zoom button live, so this
/// clears the `.resizable` mask (AppKit then disables zoom) and opts out of full screen and tabs.
/// SwiftUI sets `.resizable` again whenever the content's size range changes — which showing or
/// hiding the sidebar does — so the mask is watched and cleared each time it comes back.
struct MainWindowConfigurator: NSViewRepresentable {
    @MainActor
    final class Coordinator {
        var styleMaskObservation: NSKeyValueObservation?
        var toolbarObservation: (any NSObjectProtocol)?
        /// Where AppKit restored the window, kept until the toolbar is in place.
        var restoredTopLeft: NSPoint?
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> WindowProbeView {
        let probe = WindowProbeView(frame: .zero)
        let coordinator = context.coordinator
        // Runs from `viewDidMoveToWindow`, before the first display.
        probe.onAttach = { configure($0, coordinator) }
        return probe
    }

    func updateNSView(_ nsView: WindowProbeView, context: Context) {
        // Frame restoration can resize the window after the first pass; everything here is idempotent.
        configure(nsView.hostWindow, context.coordinator)
    }

    @MainActor
    private func configure(_ window: NSWindow?, _ coordinator: Coordinator) {
        guard let window else { return }
        if coordinator.styleMaskObservation == nil, window.toolbar == nil {
            coordinator.restoredTopLeft = NSPoint(x: window.frame.minX, y: window.frame.maxY)
        }
        if coordinator.styleMaskObservation == nil {
            coordinator.styleMaskObservation = window.observe(\.styleMask) { window, _ in
                MainActor.assumeIsolated {
                    if window.styleMask.contains(.resizable) { window.styleMask.remove(.resizable) }
                }
            }
        }
        window.styleMask.remove(.resizable)
        window.collectionBehavior.remove(.fullScreenPrimary)
        window.collectionBehavior.insert(.fullScreenNone)
        window.tabbingMode = .disallowed

        // SwiftUI adds the toolbar after the window is restored and grows the window for it,
        // which would drop it by the toolbar's height on every launch. Keep the restored corner
        // and put it back once the toolbar is in, before the window is first shown.
        guard window.toolbar != nil else {
            if coordinator.toolbarObservation == nil {
                coordinator.toolbarObservation = NotificationCenter.default.addObserver(
                    forName: NSWindow.didResizeNotification, object: window, queue: nil) { [weak window] _ in
                    MainActor.assumeIsolated {
                        if let window, window.toolbar != nil { configure(window, coordinator) }
                    }
                }
            }
            return
        }
        if let observer = coordinator.toolbarObservation {
            NotificationCenter.default.removeObserver(observer)
            coordinator.toolbarObservation = nil
        }
        // The size is SwiftUI's, from the content; only the corner is put back.
        let topLeft = coordinator.restoredTopLeft ?? NSPoint(x: window.frame.minX, y: window.frame.maxY)
        coordinator.restoredTopLeft = nil
        if topLeft != NSPoint(x: window.frame.minX, y: window.frame.maxY) { window.setFrameTopLeftPoint(topLeft) }
        let contentSize = window.contentRect(forFrameRect: window.frame).size
        window.contentMinSize = contentSize
        window.contentMaxSize = contentSize
    }
}

/// Zero-size view whose only job is to report the moment it is attached to a window.
final class WindowProbeView: NSView {
    var onAttach: ((NSWindow) -> Void)?
    /// AppKit's own `window` is `unowned(unsafe)`; this is the same window, held weakly.
    private(set) weak var hostWindow: NSWindow?

    override func viewWillMove(toWindow newWindow: NSWindow?) {
        super.viewWillMove(toWindow: newWindow)
        hostWindow = newWindow
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if let hostWindow { onAttach?(hostWindow) }
    }
}

/// Shows or hides the sidebar. A view of its own, so its title follows the sidebar.
struct SidebarCommand: View {
    let nav: Navigation
    var body: some View {
        Button(nav.sidebarVisible ? "Hide Sidebar" : "Show Sidebar") {
            withAnimation { nav.sidebarVisible.toggle() }
        }
    }
}
