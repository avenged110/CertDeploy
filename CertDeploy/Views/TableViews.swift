// MARK: - TableViews.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only
// What the app adds to SettingsKit's settings-style tables; the stepper follows Film Tracker's
// StandardStepper.

import AppKit
import SwiftUI

// MARK: - Tables and cards

extension FieldEdgeStyle {
    /// CalShare's card: the standard field edge, rounder.
    static let card = FieldEdgeStyle(cornerRadius: 12)
}

extension SettingsTableStyle {
    /// SettingsKit's tables in the app's card chrome. Set on the window's content, and again in
    /// each scrolled page, which doesn't inherit it (see ModelEnvironment).
    static let card = SettingsTableStyle(cornerRadius: FieldEdgeStyle.card.cornerRadius,
                                         chrome: { AnyView($0.fieldEdgeChrome(.card)) })
}

/// A SettingsSection with a caption trailing its title (such as a count).
struct TableSection<Content: View>: View {
    @Environment(\.settingsTableStyle) private var style
    let title: String
    var detail: String?
    var footer: String?
    let content: Content

    init(_ title: String, detail: String? = nil, footer: String? = nil,
         @ViewBuilder content: () -> Content) {
        self.title = title
        self.detail = detail
        self.footer = footer
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: style.titleSpacing) {
            HStack(alignment: .firstTextBaseline) {
                Text(title).font(style.titleFont)
                Spacer()
                if let detail { Text(detail).font(style.footerFont).foregroundStyle(.secondary) }
            }
            .padding(.horizontal, style.rowHorizontalPadding)
            SettingsTable { content }
            if let footer { SettingsSectionFooter(footer) }
        }
    }
}

/// A SettingsRow with a help button beside its label.
struct HelpRow<Control: View>: View {
    let title: String
    var description: String?
    let help: HelpText
    let control: Control

    init(_ title: String, description: String? = nil, help: HelpText, @ViewBuilder control: () -> Control) {
        self.title = title
        self.description = description
        self.help = help
        self.control = control()
    }

    var body: some View {
        HStack(alignment: description == nil ? .firstTextBaseline : .center, spacing: SettingsMetrics.tableControlSpacing) {
            SettingsRowLabel(title, description: description)
            HelpButton(help)
            Spacer(minLength: SettingsMetrics.tableControlSpacing)
            control.settingsTrailingControl()
        }
    }
}

/// A table row's text field: macOS's rounded field at one width, its text right-aligned like
/// the row's other controls, its placeholder what an empty value means.
struct TableTextField: View {
    @Binding var text: String
    var placeholder: String
    var width: CGFloat = 260

    init(_ text: Binding<String>, placeholder: String, width: CGFloat = 260) {
        self._text = text
        self.placeholder = placeholder
        self.width = width
    }

    var body: some View {
        TextField("", text: $text, prompt: Text(placeholder))
            .labelsHidden()
            .textFieldStyle(.roundedBorder)
            // The field sits at the row's trailing edge, so its text does too.
            .multilineTextAlignment(.trailing)
            .frame(width: width)
    }
}

// MARK: - Stepper

/// The stepper's fill: under-page background in Dark Mode, the unemphasized selection
/// background in Light Mode. Resolved at draw time, so it follows appearance changes.
let stepperEnabledFillColor = Color(NSColor(name: nil) { appearance in
    var resolved = NSColor.underPageBackgroundColor
    appearance.performAsCurrentDrawingAppearance {
        resolved = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
            ? NSColor.underPageBackgroundColor
            : NSColor.unemphasizedSelectedContentBackgroundColor
    }
    return resolved
})

private let stepperBorderColor = Color(NSColor.quaternaryLabelColor)

extension View {
    /// The rounded chrome every stepper wears: the fill, inside a 1 pt quaternary-label border.
    func stepperChrome() -> some View {
        background(RoundedRectangle(cornerRadius: 8).fill(stepperEnabledFillColor))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(stepperBorderColor, lineWidth: 1))
    }
}

/// A stepper's unit, singular and plural ("year", "years").
struct StepperUnit {
    let singular: String
    let plural: String
    static let years = StepperUnit(singular: "year", plural: "years")
    static let days = StepperUnit(singular: "day", plural: "days")
    /// Every unit in use, so each stepper's unit slot fits the widest of them.
    static let all: [StepperUnit] = [.years, .days]
    func label(for value: Int) -> String { value == 1 ? singular : plural }
}

/// The plain clamped stepper: the value, right-aligned, then its unit, beside the arrows, in the
/// stepper chrome, as in Film Tracker's DurationStepper.
struct StandardStepper: View {
    @Binding var value: Int
    let range: ClosedRange<Int>
    var step: Int = 1
    let unit: StepperUnit

    init(value: Binding<Int>, in range: ClosedRange<Int>, step: Int = 1, unit: StepperUnit) {
        self._value = value
        self.range = range
        self.step = step
        self.unit = unit
    }

    var body: some View {
        Stepper(value: $value, in: range, step: step) {
            HStack(spacing: 4) {
                // Each part is as wide as the widest value any stepper shows, so every stepper
                // is the same width and never changes width.
                widest(Text("\(value)").monospacedDigit(), [Self.widestNumber], alignment: .trailing)
                widest(Text(unit.label(for: value)), StepperUnit.all.map(\.plural), alignment: .leading)
            }
            .foregroundStyle(.primary)
            .contentTransition(.identity)
        }
        .padding(.leading, 7)
        .padding(.trailing, 3)
        .padding(.vertical, 3)
        .stepperChrome()
    }

    /// Room for three digits, the most any stepper's range reaches.
    private static let widestNumber = "000"

    /// `text`, in a frame as wide as the widest of `samples` (drawn hidden).
    private func widest(_ text: Text, _ samples: [String], alignment: Alignment) -> some View {
        ZStack(alignment: alignment) {
            ForEach(samples, id: \.self) { Text($0).monospacedDigit().hidden() }
            text
        }
    }
}
