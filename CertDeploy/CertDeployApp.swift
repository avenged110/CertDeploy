// MARK: - CertDeployApp.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import SwiftUI

@main
struct CertDeployApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var store = AppStore()
    @State private var nav = Navigation()

    var body: some Scene {
        // `Window` rather than `WindowGroup`: CertDeploy has exactly one main window.
        Window("CertDeploy", id: WindowID.main) {
            ContentView()
                .environment(store)
                .environment(nav)
                .settingsTableStyle(.card)
                // No frame here: the detail column carries the size (see ContentView), and
                // MainWindowConfigurator pins the window to it. A background, so the
                // zero-size probe never takes a click.
                .background(MainWindowConfigurator())
        }
        .windowResizability(.contentSize)
        .defaultSize(width: Layout.windowWidth, height: Layout.windowHeight)
        .commands {
            // About, through UtilityKit's AboutPanel: it reads Credits.html without WebKit.
            CommandGroup(replacing: .appInfo) {
                Button("About CertDeploy") { AboutPanel.show() }
            }
            // The standard Settings… item (⌘,) in the app menu, opening the Settings page
            // rather than a separate window.
            CommandGroup(replacing: .appSettings) {
                Button("Settings…") { nav.selection = .settings }
                    .keyboardShortcut(",", modifiers: .command)
            }
            CommandGroup(replacing: .newItem) {
                Button("Add Device…") { nav.selection = .devices; nav.showAddDevice = true }
                    .keyboardShortcut("n")
                    .disabled(!store.canAddDevice)
                Button("Verify a Profile…") { nav.selection = .verify; nav.openVerifyPicker = true }
                    .keyboardShortcut("o")
            }
            // A page per number, then the sidebar. Replacing the sidebar slot also drops
            // SwiftUI's own sidebar item, whose ⌃⌘S this ⌥⌘S takes over from.
            CommandGroup(replacing: .sidebar) {
                ForEach(Array(SidebarItem.allCases.enumerated()), id: \.element) { index, item in
                    Button(item.label) { nav.selection = item }
                        // ⌘1 to ⌘9; a tenth item would get none (a two-digit number isn't one key).
                        .keyboardShortcut(index < 9 ? KeyboardShortcut(KeyEquivalent(Character("\(index + 1)")), modifiers: .command) : nil)
                }
                Divider()
                SidebarCommand(nav: nav)
                    .keyboardShortcut("s", modifiers: [.command, .option])
            }
            CommandGroup(replacing: .help) {
                Button("Add a Device in 5 Steps") { nav.showCheatSheet = true }
                    .keyboardShortcut("/", modifiers: .command)
                Button("pfSense & FreeRADIUS Guide") { nav.selection = .guide }
            }
        }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    override init() {
        // Writing to a pipe whose reader (openssl) has exited must return an error, not terminate the app.
        signal(SIGPIPE, SIG_IGN)
        // A fixed-size single-window app has no use for window tabbing.
        NSWindow.allowsAutomaticWindowTabbing = false
        // Before the window exists, so the toolbar's sidebar button is caught as it's added.
        SidebarToggleFocus.install()
        // Open panels start where the last one left off (pfSense exports usually land in
        // Downloads), instead of UtilityKit's default, the Desktop.
        OpenPanelPresenter.defaults.directory = .system
        super.init()
    }

    /// One window: closing it quits.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@MainActor @Observable
final class Navigation {
    var selection: SidebarItem = .home
    var showAddDevice = false
    var showCheatSheet = false
    var openVerifyPicker = false
    /// The Devices table's sorting, kept while other pages are shown. Empty: the order added.
    var deviceSort: [KeyPathComparator<DeviceRow>] = []
    /// Whether the sidebar is shown, remembered across launches in UserDefaults.
    var sidebarVisible: Bool {
        didSet {
            // The split view also writes the value back unchanged as it lays out.
            if sidebarVisible != oldValue { UserDefaults.standard.set(sidebarVisible, forKey: DefaultsKey.sidebarVisible) }
        }
    }

    init() {
        UserDefaults.standard.register(defaults: [DefaultsKey.sidebarVisible: true])
        sidebarVisible = UserDefaults.standard.bool(forKey: DefaultsKey.sidebarVisible)
    }
}

/// The app's UserDefaults keys.
enum DefaultsKey {
    /// Bool, default true: whether the main window's sidebar is shown.
    static let sidebarVisible = "sidebarVisible"
}

struct ContentView: View {
    @Environment(AppStore.self) private var store
    @Environment(Navigation.self) private var nav

    var body: some View {
        @Bindable var nav = nav
        NavigationSplitView(columnVisibility: Binding(
            get: { nav.sidebarVisible ? .all : .detailOnly },
            set: { nav.sidebarVisible = $0 != .detailOnly })) {
            Sidebar()
                .navigationSplitViewColumnWidth(min: Layout.sidebarWidth, ideal: Layout.sidebarWidth, max: Layout.sidebarWidth)
        } detail: {
            PageSwitcher()
                // The size goes on the detail column's content, never on the split view or
                // anything around it: a fixed frame outside the split view makes it re-layout
                // both columns against that frame while AppKit animates the sidebar in.
                .frame(minWidth: Layout.pageWidth, minHeight: Layout.windowHeight)
                .navigationTitle(nav.selection.label)
                .toolbar {
                    ToolbarItem {
                        Button { nav.showCheatSheet = true } label: { Label("Add a Device in 5 Steps", systemImage: "list.number") }
                            .help("Add a device in 5 steps (⌘/)")
                    }
                    ToolbarItem {
                        Button { nav.showAddDevice = true } label: { Label("Add Device", systemImage: "plus") }
                            .disabled(!store.canAddDevice)
                            .help(store.addDeviceBlocker ?? "Add a device (⌘N)")
                    }
                }
        }
        .navigationSplitViewStyle(.prominentDetail)
        .sheet(isPresented: $nav.showAddDevice) { AddDeviceSheet() }
        .sheet(isPresented: $nav.showCheatSheet) { CheatSheet() }
        .sheet(item: Binding(get: { store.lastResult }, set: { store.lastResult = $0 })) { result in
            ResultPanel(result: result) { store.lastResult = nil }
        }
        .overlay {
            if store.busy {
                ZStack {
                    // Takes every click while an action runs, so nothing can start a second one or
                    // delete what the first is working on.
                    Color.clear.contentShape(Rectangle())
                    ProgressView("Working…").padding(24).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12))
                }
            }
        }
    }
}

/// The sidebar. Its List holds a local selection, so a click updates the row at once and the
/// navigation follows; programmatic changes (menus, buttons) flow back down.
private struct Sidebar: View {
    @Environment(Navigation.self) private var nav
    @State private var localSelection: SidebarItem = .home

    var body: some View {
        List(selection: $localSelection) {
            ForEach(SidebarItem.allCases) { item in
                Label(item.label, systemImage: item.symbol).tag(item)
            }
        }
        .listStyle(.sidebar)
        // AppKit animates the sidebar column itself; any SwiftUI animation inside it would
        // run against that and slide the other way.
        .transaction { transaction in
            transaction.animation = nil
            transaction.disablesAnimations = true
        }
        .onAppear { localSelection = nav.selection }
        .onChange(of: nav.selection) { _, new in if new != localSelection { localSelection = new } }
        .onChange(of: localSelection) { _, new in if nav.selection != new { nav.selection = new } }
    }
}

/// One stable container for every page.
private struct PageSwitcher: View {
    @Environment(Navigation.self) private var nav

    var body: some View {
        Group {
            switch nav.selection {
            case .home: HomeView().id(SidebarItem.home)
            case .devices: DevicesView().id(SidebarItem.devices)
            case .networks: NetworksView().id(SidebarItem.networks)
            case .certificates: CertificatesView().id(SidebarItem.certificates)
            case .verify: VerifyView().id(SidebarItem.verify)
            case .guide: GuideView().id(SidebarItem.guide)
            case .settings: SettingsView().id(SidebarItem.settings)
            }
        }
        // Every page has the same fixed width: hiding the sidebar never re-lays a page out, it
        // only lets the page center itself in the wider window. The exceptions fill the window:
        // Networks has a sidebar of its own and Devices a table, as macOS's own split views and
        // tables do, and the Guide's header line spans the window while its cards stay page-wide.
        .frame(width: ([.networks, .devices, .guide] as [SidebarItem]).contains(nav.selection) ? nil : Layout.pageWidth)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        // No animations of any kind on the detail column's content, which AppKit moves and
        // resizes as the sidebar is shown or hidden.
        .transaction { transaction in
            transaction.animation = nil
            transaction.disablesAnimations = true
        }
    }
}

struct CheatSheet: View {
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        SheetChrome("Add a New Device in 5 Steps") {
            VStack(alignment: .leading, spacing: 14) {
                ForEach(Array(InstallGuide.fiveSteps.enumerated()), id: \.offset) { i, step in
                    HStack(alignment: .top, spacing: 12) {
                        Text("\(i + 1)").font(.title3.bold()).frame(width: 28, height: 28)
                            .background(Circle().fill(.tint.opacity(0.2)))
                        VStack(alignment: .leading) {
                            Text(step.0).bold()
                            Text(step.1).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
        } buttons: {
            Spacer()
            Button { dismiss() } label: { GutterLabel("Close") }.keyboardShortcut(.defaultAction)
        }
    }
}
