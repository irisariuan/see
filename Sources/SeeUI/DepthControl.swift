import SwiftUI

/// The depth selector shared by the graph panes (call graph, proximity): a step counter
/// (− value +). Clicking the value opens a popover with a slider over the whole range.
struct DepthControl: View {
    @Binding var depth: Int
    /// Allowed depths. A single-value range disables the control.
    let range: ClosedRange<Int>
    var help: String = "Depth"
    @State private var showSlider = false

    private var value: Int { min(max(depth, range.lowerBound), range.upperBound) }
    private var adjustable: Bool { range.upperBound > range.lowerBound }

    var body: some View {
        HStack(spacing: 2) {
            Text("Depth").foregroundStyle(.secondary).padding(.trailing, 4)
            Button("Decrease Depth", systemImage: "minus") { depth = max(range.lowerBound, value - 1) }
                .disabled(!adjustable || value <= range.lowerBound)
                .help("Decrease depth")
            Button { showSlider.toggle() } label: {
                Text("\(value)/\(range.upperBound)").monospacedDigit().frame(minWidth: 36)
                    .contentShape(Rectangle())
            }
            .disabled(!adjustable)
            .help("\(help) — click for a slider")
            .accessibilityLabel("Depth \(value) of \(range.upperBound)")
            .popover(isPresented: $showSlider, arrowEdge: .bottom) { sliderPopover }
            Button("Increase Depth", systemImage: "plus") { depth = min(range.upperBound, value + 1) }
                .disabled(!adjustable || value >= range.upperBound)
                .help("Increase depth")
        }
        .buttonStyle(.borderless)
        .labelStyle(.iconOnly)
        .font(.callout)
    }

    private var sliderPopover: some View {
        HStack(spacing: 8) {
            Text("\(range.lowerBound)").font(.caption).foregroundStyle(.secondary).monospacedDigit()
            Slider(value: Binding(get: { Double(value) }, set: { depth = Int($0.rounded()) }),
                   in: Double(range.lowerBound)...Double(max(range.upperBound, range.lowerBound + 1)), step: 1)
                .labelsHidden()
                .frame(width: 180)
            Text("\(range.upperBound)").font(.caption).foregroundStyle(.secondary).monospacedDigit()
            Text("\(value)").font(.callout.weight(.semibold)).monospacedDigit().frame(minWidth: 24)
        }
        .padding(12)
    }
}
