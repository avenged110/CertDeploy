// MARK: - TableViews.swift
// Copyright © 2026 avenged110.
// SPDX-License-Identifier: GPL-3.0-only
// Grouped tables and settings rows, following CalShare's SharedViews; the stepper follows
// Film Tracker's StandardStepper.

import AppKit
import SwiftUI

// MARK: - Tables and cards

/// A grouped table: rows on the card fill, divided by separators, like a grouped Form section
/// but without a scroll view of its own.
struct GroupedTable<Content: View>: View {
    let content: Content
    static var edgePadding: CGFloat { 9 }

    init(@ViewBuilder content: () -> Content) { self.content = content() }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Group(subviews: content) { rows in
                ForEach(Array(rows.enumerated()), id: \.offset) { index, row in
                    if index > 0 { Divider().padding(.horizontal, 12) }
                    row
                        .padding(.horizontal, 12)
                        .padding(.vertical, Self.edgePadding)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .fieldEdgeChrome(.card)
    }
}

/// A titled table with an optional footer, and an optional caption trailing the title (such as
/// a count).
struct TableSection<Content: View>: View {
    let title: String
    var detail: String?
    var footer: String?
    let content: Content

    init(_ title: String, detail: String? = nil, footer: String? = nil, @ViewBuilder content: () -> Content) {
        self.title = title
        self.detail = detail
        self.footer = footer
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text(title).font(.headline)
                Spacer()
                if let detail { Text(detail).font(.caption).foregroundStyle(.secondary) }
            }
            .padding(.trailing, 4)
            GroupedTable { content }
            if let footer { TableFooter(footer) }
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

/// A labeled row: the label (with its help button) leading, the control trailing. A note sits
/// under the label; the control then centers on label and note together.
struct TableRow<Control: View>: View {
    let label: String
    var note: String?
    var help: HelpText?
    let control: Control

    init(_ label: String, note: String? = nil, help: HelpText? = nil, @ViewBuilder control: () -> Control) {
        self.label = label
        self.note = note
        self.help = help
        self.control = control()
    }

    var body: some View {
        HStack(alignment: note == nil ? .firstTextBaseline : .center, spacing: 12) {
            LabelWithNote(label, note: note)
            if let help { HelpButton(help) }
            Spacer(minLength: 12)
            control
        }
    }
}

struct TableToggle: View {
    let title: String
    var note: String?
    var help: HelpText?
    @Binding var isOn: Bool

    init(_ title: String, note: String? = nil, help: HelpText? = nil, isOn: Binding<Bool>) {
        self.title = title
        self.note = note
        self.help = help
        self._isOn = isOn
    }

    var body: some View {
        TableRow(title, note: note, help: help) {
            Toggle(title, isOn: $isOn).labelsHidden()
        }
    }
}

let disabledControlTextColor = Color(nsColor: .disabledControlTextColor)

struct LabelWithNote: View {
    @Environment(\.isEnabled) private var isEnabled
    let title: String
    let note: String?

    init(_ title: String, note: String?) {
        self.title = title
        self.note = note
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .foregroundStyle(isEnabled ? AnyShapeStyle(.primary) : AnyShapeStyle(disabledControlTextColor))
            if let note {
                Text(note)
                    .font(.caption)
                    .foregroundStyle(isEnabled ? AnyShapeStyle(.secondary) : AnyShapeStyle(.quaternary))
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

struct TableFooter: View {
    let text: String

    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text)
            .font(.caption).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, 4)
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

extension FieldEdgeStyle {
    /// CalShare's card: the standard field edge, rounder.
    static let card = FieldEdgeStyle(cornerRadius: 12)
}
