import SwiftUI

/// Layout pieces for tool panes, which can be any shape: a short strip under the listing, a
/// tall column beside it, or a whole window.

/// Two panes side by side when there is room across, stacked when the space is tall or
/// narrow. The panes keep their identity (and state) when the axis flips, and the divider
/// between them drags; each axis remembers its own position.
struct AdaptiveSplit<First: View, Second: View>: View {
    /// Smallest useful size of each pane; decides when they no longer fit side by side.
    var minFirst: CGSize
    var minSecond: CGSize
    /// The first pane's share of the space when side by side, and when stacked.
    var across: Double = 0.5
    var down: Double = 0.5
    @ViewBuilder var first: First
    @ViewBuilder var second: Second

    @State private var acrossOverride: Double?
    @State private var downOverride: Double?
    @State private var dragStart: Double?
    @State private var hovering = false

    var body: some View {
        GeometryReader { geo in
            let horizontal = Self.isHorizontal(geo.size, minFirst: minFirst, minSecond: minSecond)
            let total = horizontal ? geo.size.width : geo.size.height
            let share = Self.clampedShare((horizontal ? acrossOverride : downOverride) ?? (horizontal ? across : down),
                                          total: total,
                                          minFirst: horizontal ? minFirst.width : minFirst.height,
                                          minSecond: horizontal ? minSecond.width : minSecond.height)
            let a = max(0, (total - 1) * share)
            let stack = horizontal ? AnyLayout(HStackLayout(spacing: 0)) : AnyLayout(VStackLayout(spacing: 0))
            stack {
                first
                    .frame(width: horizontal ? a : nil, height: horizontal ? nil : a)
                    .frame(maxWidth: horizontal ? nil : .infinity, maxHeight: horizontal ? .infinity : nil)
                    .clipped()
                divider(horizontal: horizontal, total: total)
                second
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .clipped()
            }
        }
    }

    private func divider(horizontal: Bool, total: CGFloat) -> some View {
        Rectangle()
            .fill(hovering || dragStart != nil ? Color.accentColor.opacity(0.6) : Color(nsColor: .separatorColor))
            .frame(width: horizontal ? 1 : nil, height: horizontal ? nil : 1)
            .overlay {
                Color.clear
                    .frame(width: horizontal ? 9 : nil, height: horizontal ? nil : 9)
                    .contentShape(Rectangle())
                    .pointerStyle(horizontal ? .columnResize : .rowResize)
                    .onHover { hovering = $0 }
                    .gesture(DragGesture(minimumDistance: 1, coordinateSpace: .global)
                        .onChanged { v in
                            let current = (horizontal ? acrossOverride : downOverride) ?? (horizontal ? across : down)
                            let start = dragStart ?? current
                            if dragStart == nil { dragStart = current }
                            let delta = horizontal ? v.translation.width : v.translation.height
                            let value = min(0.95, max(0.05, start + delta / max(total, 1)))
                            if horizontal { acrossOverride = value } else { downOverride = value }
                        }
                        .onEnded { _ in dragStart = nil })
                    .onTapGesture(count: 2) {
                        withAnimation(.snappy) { if horizontal { acrossOverride = nil } else { downOverride = nil } }
                    }
            }
            .zIndex(1)
    }

    /// Side by side when only that fits; stacked when only that fits; otherwise by shape.
    static func isHorizontal(_ size: CGSize, minFirst: CGSize, minSecond: CGSize) -> Bool {
        let fitsAcross = size.width >= minFirst.width + minSecond.width
        let fitsDown = size.height >= minFirst.height + minSecond.height
        if fitsAcross != fitsDown { return fitsAcross }
        return size.width >= size.height * 1.25
    }

    /// The first pane's share, kept inside what leaves both panes their minimum where possible.
    static func clampedShare(_ share: Double, total: CGFloat, minFirst: CGFloat, minSecond: CGFloat) -> Double {
        guard total > 1 else { return share }
        let lo = Double(min(0.5, minFirst / total))
        let hi = Double(max(0.5, 1 - minSecond / total))
        return min(hi, max(lo, share))
    }
}

/// Lays its children out in a row at their natural widths, wrapping onto more rows when the
/// width runs out (toolbars in narrow panes). Spacers become plain gaps once it wraps.
struct FlowRow: Layout {
    var spacing: CGFloat = 8
    var lineSpacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let lines = Self.lines(subviews.map { $0.sizeThatFits(.unspecified) }, width: proposal.width ?? .infinity, spacing: spacing)
        let width = lines.map(\.width).max() ?? 0
        let height = lines.map(\.height).reduce(0, +) + lineSpacing * CGFloat(max(0, lines.count - 1))
        return CGSize(width: proposal.width.map { min($0, width) } ?? width, height: height)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let sizes = subviews.map { $0.sizeThatFits(.unspecified) }
        var y = bounds.minY
        for line in Self.lines(sizes, width: bounds.width, spacing: spacing) {
            var x = bounds.minX
            for i in line.range {
                let s = sizes[i]
                subviews[i].place(at: CGPoint(x: x, y: y + (line.height - s.height) / 2),
                                  proposal: ProposedViewSize(width: min(s.width, bounds.width), height: s.height))
                x += s.width + spacing
            }
            y += line.height + lineSpacing
        }
    }

    struct Line: Equatable { var range: Range<Int>; var width: CGFloat; var height: CGFloat }

    /// Greedy line breaking: each line takes children until the next would overflow.
    static func lines(_ sizes: [CGSize], width: CGFloat, spacing: CGFloat) -> [Line] {
        var lines: [Line] = []
        var start = 0, x: CGFloat = 0, h: CGFloat = 0
        for (i, s) in sizes.enumerated() {
            let needed = i == start ? s.width : x + spacing + s.width
            if i > start, needed > width {
                lines.append(Line(range: start..<i, width: x, height: h))
                start = i; x = s.width; h = s.height
            } else {
                x = needed; h = max(h, s.height)
            }
        }
        if start < sizes.count { lines.append(Line(range: start..<sizes.count, width: x, height: h)) }
        return lines
    }
}

/// A tool's control row: one line, laid out like an HStack, while it fits; wrapped onto more
/// lines with icon-only labels once the pane gets too narrow.
struct ToolbarRow<Content: View>: View {
    var spacing: CGFloat = 8
    @ViewBuilder var content: Content

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: spacing) { content }
            HStack(spacing: spacing) { content }.labelStyle(.iconOnly)
            FlowRow(spacing: spacing) { content }.labelStyle(.iconOnly)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
