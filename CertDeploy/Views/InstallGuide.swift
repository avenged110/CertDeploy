// MARK: - InstallGuide.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only

import Foundation

/// Device install steps. Steps marked "(not verified)" come from Apple's documentation or
/// common practice and haven't been tried on a real device by this app.
enum InstallGuide {
    static func steps(for type: DeviceType) -> [String] {
        switch type {
        case .homePod:
            return [
                "The HomePod must already be set up and working on some network (see the guide for more information if it isn't).",
                "On the Mac, click Share > AirDrop and send the profile to the iPhone that manages the HomePod (same Apple Account, same \"Home\").",
                "On the iPhone, a sheet asks where to install the profile. Select Accessories > HomePod (not \"iPhone\").",
                "Open Settings on the iPhone > tap \"Profile Downloaded\" at the top (or General > VPN & Device Management). Tap Install and enter the iPhone passcode.",
                "Wait about a minute. The HomePod should move to the network on its own. Confirm in the FreeRADIUS log that you see \"Login OK\" with the HomePod's name.",
            ]
        case .iPhone:
            return [
                "Click Share > AirDrop and send the profile to the iPhone or iPad.",
                "If asked where to install it, choose \"iPhone\" (or \"iPad\").",
                "Open Settings > tap \"Profile Downloaded\" at the top (or General > VPN & Device Management) > Install, then enter the passcode.",
                "If you have an old PEAP profile for the same network, remove it under General > VPN & Device Management so the two don't compete.",
                "Open Settings > Wi-Fi and join the network. You should not be asked for a password or to trust a certificate.",
            ]
        case .mac:
            return [
                "Double-click the .mobileconfig file (or AirDrop it to the Mac).",
                "Open System Settings > General > Device Management (on older macOS: Privacy & Security > Profiles).",
                "Double-click the profile, click Install, and enter your Mac's password.",
                "Choose the network from the Wi-Fi menu. It should connect without asking for anything.",
            ]
        case .appleTV:
            return [
                "Easiest: Use Apple Configurator on a Mac. Pair the Apple TV (Apple TV: Settings > Remotes and Devices > Remote App and Devices), then in Apple Configurator drag the profile onto the Apple TV. (Menu names can differ between tvOS versions.)",
                "Alternative: Put the profile on a web server on your network. On the Apple TV, go to Settings > General > Privacy & Security, highlight \"Send to Apple\", and press the Play/Pause button to reveal \"Add Profile\", then type the profile's URL. (Menu names can differ between tvOS versions.)",
                "Apple TV ignores the \"disable MAC address randomization\" option.",
                "Check the FreeRADIUS log for \"Login OK\" with the Apple TV's name.",
            ]
        }
    }

    static let fiveSteps: [(String, String)] = [
        ("Click \"Add Device\"", "On the \"Home\" or \"Devices\" tab (or press ⌘N)."),
        ("Name It", "Use a short, unique name like homepod-kitchen. It becomes the certificate's name and appears in the FreeRADIUS log."),
        ("Pick the Type and Network", "The type tailors the installation instructions. The network preset holds your Wi-Fi settings."),
        ("Click \"Create Profile\"", "The application issues a certificate, builds the profile, signs it, and saves it."),
        ("Install It", "Follow the steps shown for that device type, then look for \"Login OK\" in the FreeRADIUS log."),
    ]
}
