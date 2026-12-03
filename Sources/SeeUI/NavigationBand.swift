import SwiftUI
import AppKit
import SeeCore
import SeeLoaders
import SeeAnalysis

/// Overview of the whole mapped address space, bucketed by what each region holds. Built off
/// the main actor; the view only resamples `buckets` to pixel columns when it draws.
///
/// Gaps between mapped ranges are dropped: the band shows mapped bytes back to back, with a
/// thin divider where one range ends and the next begins.
nonisolated struct NavigationBandMap: Sendable, Equatable {
    enum Category: UInt8, CaseIterable, Sendable {
        case unmapped, function, unexplored, imports, data, strings, metadata, zeroFill

        var title: String {
            switch self {
            case .unmapped: "Unknown"
            case .function: "Function"
            case .unexplored: "Unexplored code"
            case .imports: "Imports and stubs"
            case .data: "Data"
            case .strings: "Strings"
            case .metadata: "Objective-C / Swift metadata"
            case .zeroFill: "Zero-fill"
            }
        }

        init(_ kind: SeeLoaders.Section.Kind) {
            switch kind {
            case .code: self = .unexplored
            case .symbolStubs, .nonLazyPointers, .lazyPointers: self = .imports
            case .cstrings, .cfStrings, .utf16Strings: self = .strings
            case .objcMethodNames, .objcClassNames, .objcClassList, .objcSelRefs, .objcClassRefs,
                 .objcCategoryList, .swiftMetadata: self = .metadata
            case .zeroFill: self = .zeroFill
            case .data, .constData, .other: self = .data
            }
        }

        /// Section kind, with Objective-C and Swift metadata the loader files as data
        /// (`__objc_methlist`, `__objc_const`, `__swift5_types`, ...) recognised by name.
        init(_ section: SeeLoaders.Section) {
            let name = section.name
            if section.kind != .code, name.hasPrefix("__objc_") || name.hasPrefix("__swift5_") || name.hasPrefix("__swift_") {
                self = .metadata
            } else {
                self.init(section.kind)
            }
        }
    }

    /// A mapped address range and where it starts in the band's linear (gap-free) space.
    struct Span: Sendable, Equatable {
        var start: Address
        var length: UInt64
        var offset: UInt64
        var end: Address { start &+ length }
    }

    static let defaultBucketCount = 4096

    let spans: [Span]
    /// Mapped bytes in all spans.
    let total: UInt64
    let buckets: [Category]

    static let empty = NavigationBandMap(spans: [], total: 0, buckets: [])

    var isEmpty: Bool { total == 0 || buckets.isEmpty }

    /// Address at `fraction` (0...1) of the band.
    func address(atFraction fraction: Double) -> Address? {
        guard total > 0 else { return nil }
        let f = min(max(fraction, 0), 1)
        let offset = min(UInt64((Double(total) * f).rounded(.down)), total - 1)
        // Last span whose offset <= target.
        var lo = 0, hi = spans.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if spans[mid].offset <= offset { lo = mid + 1 } else { hi = mid }
        }
        let s = spans[max(lo - 1, 0)]
        return s.start &+ min(offset - s.offset, s.length - 1)
    }

    /// Position of `address` along the band (0...1), nil when it is not mapped.
    func fraction(of address: Address) -> Double? {
        guard total > 0, let s = span(containing: address) else { return nil }
        return (Double(s.offset) + Double(address - s.start)) / Double(total)
    }

    /// Bucket at `fraction` (0...1).
    func category(atFraction fraction: Double) -> Category {
        guard !buckets.isEmpty else { return .unmapped }
        return buckets[min(max(Int(fraction * Double(buckets.count)), 0), buckets.count - 1)]
    }

    /// Fractions where one span ends and the next starts.
    var spanBoundaries: [Double] {
        guard total > 0 else { return [] }
        return spans.dropFirst().map { Double($0.offset) / Double(total) }
    }

    private func span(containing address: Address) -> Span? {
        var lo = 0, hi = spans.count
        while lo < hi {
            let mid = (lo + hi) / 2
            if spans[mid].end <= address { lo = mid + 1 } else { hi = mid }
        }
        guard lo < spans.count, spans[lo].start <= address, address < spans[lo].end else { return nil }
        return spans[lo]
    }

    // MARK: Building

    /// Builds the band for a program: segments (or sections, for images without segments)
    /// define the mapped space, sections give each byte a base kind, and functions and found
    /// strings are laid over it.
    static func build(program: Program, bucketCount: Int = defaultBucketCount) -> NavigationBandMap {
        let image = program.image
        let mapped = image.segments
            .filter { $0.vmsize > 0 && $0.name != "__PAGEZERO" }
            .map(\.range)
        return build(mapped: mapped, sections: image.sections, functions: program.functions(),
                     strings: program.strings(), bucketCount: bucketCount)
    }

    static func build(mapped: [Range<Address>], sections: [SeeLoaders.Section], functions: [FunctionInfo],
                      strings: [StringLiteral], bucketCount: Int = defaultBucketCount) -> NavigationBandMap {
        let sections = sections.filter { $0.size > 0 && $0.address != 0 }.sorted { $0.address < $1.address }
        let ranges = mapped.isEmpty ? sections.map(\.range) : mapped
        let spans = mergedSpans(ranges)
        let total = spans.last.map { $0.offset + $0.length } ?? 0
        guard total > 0 else { return .empty }

        let n = Int(min(UInt64(max(bucketCount, 1)), total))
        let categories = Category.allCases.count
        var weights = [Double](repeating: 0, count: n * categories)
        let scale = Double(n) / Double(total)

        /// Adds `sign` × the bytes of `range` that fall in each bucket to `category`.
        func add(_ range: Range<Address>, _ category: Category, _ sign: Double = 1) {
            guard !range.isEmpty else { return }
            // First span that ends after range.lowerBound.
            var lo = 0, hi = spans.count
            while lo < hi {
                let mid = (lo + hi) / 2
                if spans[mid].end <= range.lowerBound { lo = mid + 1 } else { hi = mid }
            }
            var i = lo
            while i < spans.count, spans[i].start < range.upperBound {
                let s = spans[i]
                let a = max(range.lowerBound, s.start), b = min(range.upperBound, s.end)
                if a < b {
                    let o0 = Double(s.offset + (a - s.start)) * scale
                    let o1 = Double(s.offset + (b - s.start)) * scale
                    var bucket = min(Int(o0), n - 1)
                    let last = min(Int(o1.nextDown), n - 1)
                    while bucket <= last {
                        let overlap = min(o1, Double(bucket + 1)) - max(o0, Double(bucket))
                        if overlap > 0 { weights[bucket * categories + Int(category.rawValue)] += sign * overlap }
                        bucket += 1
                    }
                }
                i += 1
            }
        }

        /// Kind of the section holding `address`, if any.
        func sectionCategory(at address: Address) -> Category? {
            var lo = 0, hi = sections.count
            while lo < hi {
                let mid = (lo + hi) / 2
                if sections[mid].address &+ sections[mid].size <= address { lo = mid + 1 } else { hi = mid }
            }
            guard lo < sections.count, sections[lo].range.contains(address) else { return nil }
            return Category(sections[lo])
        }

        // Mapped bytes outside any section stay `.unmapped`, which loses to any known kind.
        for s in spans { add(s.start..<s.end, .unmapped) }
        for section in sections {
            add(section.range, Category(section))
            add(section.range, .unmapped, -1)
        }
        // Overlays move bytes from their section's kind to their own.
        func overlay(_ range: Range<Address>, _ category: Category) {
            let base = sectionCategory(at: range.lowerBound) ?? .unmapped
            // Selector and class names are strings, but the band shows them as metadata.
            guard base != category, !(category == .strings && base == .metadata) else { return }
            add(range, category)
            add(range, base, -1)
        }
        for f in functions {
            let category: Category = f.kind == .normal ? .function : .imports
            for block in f.blocks where block.size > 0 { overlay(block.start..<block.end, category) }
        }
        for s in strings where s.length > 0 {
            let start = s.address
            overlay(start..<(start &+ UInt64(s.length)), .strings)
        }

        var buckets = [Category](repeating: .unmapped, count: n)
        for b in 0..<n {
            var best = Category.unmapped, bestWeight = 1e-9
            for c in Category.allCases where c != .unmapped {
                let w = weights[b * categories + Int(c.rawValue)]
                if w > bestWeight { best = c; bestWeight = w }
            }
            buckets[b] = best
        }
        return NavigationBandMap(spans: spans, total: total, buckets: buckets)
    }

    /// Sorted, merged ranges with their offsets in the gap-free band space.
    static func mergedSpans(_ ranges: [Range<Address>]) -> [Span] {
        var merged: [Range<Address>] = []
        for r in ranges.filter({ !$0.isEmpty }).sorted(by: { $0.lowerBound < $1.lowerBound }) {
            if let last = merged.last, r.lowerBound <= last.upperBound {
                merged[merged.count - 1] = last.lowerBound..<max(last.upperBound, r.upperBound)
            } else {
                merged.append(r)
            }
        }
        var offset: UInt64 = 0
        return merged.map { r in
            defer { offset += r.upperBound - r.lowerBound }
            return Span(start: r.lowerBound, length: r.upperBound - r.lowerBound, offset: offset)
        }
    }
}

extension NavigationBandMap.Category {
    /// Dynamic system colours, so the band follows light and dark mode.
    var color: Color {
        switch self {
        case .unmapped: Color(nsColor: .quaternaryLabelColor)
        case .function: Color(nsColor: .systemBlue)
        case .unexplored: Color(nsColor: .systemBrown)
        case .imports: Color(nsColor: .systemPink)
        case .data: Color(nsColor: .systemGray)
        case .strings: Color(nsColor: .systemGreen)
        case .metadata: Color(nsColor: .systemPurple)
        case .zeroFill: Color(nsColor: .tertiaryLabelColor)
        }
    }
}

/// Thin strip above the panes showing the whole address space. Click or drag to navigate;
/// hover for the address and section.
struct NavigationBand: View {
    /// `@AppStorage` key for View ▸ Show Navigation Band.
    static let visibilityKey = "showNavigationBand"
    let model: DocumentModel
    @State private var map: NavigationBandMap

    init(model: DocumentModel, map: NavigationBandMap = .empty) {
        self.model = model
        _map = State(initialValue: map)
    }
    @State private var hover: CGFloat?
    @State private var labelWidth: CGFloat = 0
    @State private var dragging = false

    private static let height: CGFloat = 12

    /// Rebuilds when the function set changes or analysis finishes.
    private struct BuildKey: Equatable {
        var functions: Int
        var complete: Bool
    }

    var body: some View {
        GeometryReader { geo in
            let width = geo.size.width
            NavigationBandStrip(map: map, selection: model.selection, coverage: model.debugCoverage)
                .contentShape(Rectangle())
                .gesture(DragGesture(minimumDistance: 0).onChanged { value in
                    navigate(x: value.location.x, width: width, first: !dragging)
                    dragging = true
                }.onEnded { _ in dragging = false })
                .onContinuousHover { phase in
                    switch phase {
                    case .active(let p): hover = p.x
                    case .ended: hover = nil
                    }
                }
                .overlay(alignment: .topLeading) { hoverLabel(width: width) }
        }
        .frame(height: Self.height)
        .padding(3)
        .glassEffect(.regular, in: .capsule)
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .task(id: BuildKey(functions: model.functionsRevision, complete: model.status.isComplete)) {
            // Analysis commits functions in rounds: wait for a pause before rebuilding.
            if !map.isEmpty { try? await Task.sleep(for: .milliseconds(400)) }
            guard !Task.isCancelled else { return }
            let program = model.program
            let built = await Background.run("navigation band") { NavigationBandMap.build(program: program) }
            guard !Task.isCancelled else { return }
            if built != map { map = built }
        }
        .zIndex(1)
        .accessibilityElement()
        .accessibilityLabel("Navigation band")
        .accessibilityValue(model.selection.map { "Cursor at \($0.hex)" } ?? "")
        .accessibilityAddTraits(.allowsDirectInteraction)
    }

    @ViewBuilder private func hoverLabel(width: CGFloat) -> some View {
        if let x = hover, width > 0, let address = map.address(atFraction: x / width) {
            let text = description(of: address, fraction: x / width)
            // Circle, spacing and padding around the text; the text scrolls if it is wider.
            let chrome: CGFloat = 8 + 6 + 20
            ZStack(alignment: .topLeading) {
                Rectangle()
                    .fill(Color.primary.opacity(0.6))
                    .frame(width: 1, height: Self.height)
                    .offset(x: x)
                HStack(spacing: 6) {
                    Circle().fill(map.category(atFraction: x / width).color).frame(width: 8, height: 8)
                    MarqueeText(text: text, font: .caption.monospaced(), maxWidth: max(40, width - chrome))
                }
                .padding(.horizontal, 10).padding(.vertical, 4)
                .glassEffect(.regular, in: .capsule)
                .onGeometryChange(for: CGFloat.self, of: { $0.size.width }) { labelWidth = $0 }
                .offset(x: min(max(x - labelWidth / 2, 0), max(width - labelWidth, 0)), y: Self.height + 8)
            }
            .allowsHitTesting(false)
        }
    }

    private func description(of address: Address, fraction: Double) -> String {
        var parts = [address.hex]
        if let s = model.program.image.section(containing: address) { parts.append(s.fullName) }
        else if let s = model.program.image.segment(containing: address) { parts.append(s.name) }
        parts.append(map.category(atFraction: fraction).title)
        if let f = model.program.function(containing: address) { parts.append(model.program.label(for: f.address)) }
        return parts.joined(separator: " · ")
    }

    /// Moves the cursor to the address under `x`.
    func navigate(x: CGFloat, width: CGFloat, first: Bool) {
        Self.navigate(model, map: map, x: x, width: width, first: first)
    }

    static func navigate(_ model: DocumentModel, map: NavigationBandMap, x: CGFloat, width: CGFloat, first: Bool) {
        guard width > 0, var address = map.address(atFraction: x / width) else { return }
        address = model.program.instructionStart(containing: address) ?? address
        // A click records history; the rest of a drag scrubs without filling it.
        model.go(to: address, origin: first ? .user : .history)
    }
}

/// The band's drawing: one colour run per pixel column, span dividers and the cursor marker.
struct NavigationBandStrip: View {
    let map: NavigationBandMap
    let selection: Address?
    /// Addresses executed by debugger traces, drawn as green ticks along the bottom edge.
    var coverage: Set<Address> = []

    var body: some View {
        GeometryReader { geo in
            Canvas(rendersAsynchronously: false) { ctx, size in draw(in: &ctx, size: size) }
                .overlay(alignment: .topLeading) { cursor(size: geo.size) }
                .clipShape(.capsule)
        }
    }

    private func draw(in ctx: inout GraphicsContext, size: CGSize) {
        guard !map.isEmpty, size.width > 0 else {
            ctx.fill(Path(CGRect(origin: .zero, size: size)), with: .color(Color(nsColor: .quaternaryLabelColor)))
            return
        }
        // One category per pixel column (bucket under its centre); runs drawn as one rect.
        let columns = max(Int(size.width.rounded(.up)), 1)
        var runStart = 0
        var runCategory = map.category(atFraction: 0.5 / Double(columns))
        for x in 1...columns {
            let c = x < columns ? map.category(atFraction: (Double(x) + 0.5) / Double(columns)) : runCategory
            if x == columns || c != runCategory {
                let rect = CGRect(x: CGFloat(runStart), y: 0, width: CGFloat(x - runStart), height: size.height)
                ctx.fill(Path(rect), with: .color(runCategory.color))
                runStart = x
                runCategory = c
            }
        }
        for f in map.spanBoundaries {
            let x = (CGFloat(f) * size.width).rounded()
            ctx.fill(Path(CGRect(x: x - 0.5, y: 0, width: 1, height: size.height)),
                     with: .color(Color(nsColor: .windowBackgroundColor).opacity(0.9)))
        }
        if !coverage.isEmpty {
            var hit = Set<Int>()
            for a in coverage { if let f = map.fraction(of: a) { hit.insert(min(Int(f * Double(columns)), columns - 1)) } }
            let h = max(3, size.height * 0.35)
            for x in hit {
                ctx.fill(Path(CGRect(x: CGFloat(x), y: size.height - h, width: 1, height: h)), with: .color(.green))
            }
        }
    }

    @ViewBuilder private func cursor(size: CGSize) -> some View {
        let width = size.width
        if let a = selection, let f = map.fraction(of: a) {
            let x = CGFloat(f) * width
            Rectangle()
                .fill(Color.primary)
                .frame(width: 2, height: size.height)
                .overlay { Rectangle().stroke(Color(nsColor: .windowBackgroundColor), lineWidth: 0.5) }
                .offset(x: min(max(x - 1, 0), width - 2))
                .allowsHitTesting(false)
        }
    }

}

/// One line of text that scrolls back and forth when it is wider than `maxWidth`, pausing at
/// each end, with faded edges while it overflows. It restarts from the start when `text` changes.
struct MarqueeText: View {
    var text: String
    var font: Font
    var maxWidth: CGFloat
    /// Points per second.
    var speed: Double = 40
    /// Seconds to rest at each end.
    var pause: Double = 1.2

    @State private var natural: CGFloat = 0
    @State private var start = Date()

    var body: some View {
        let overflow = max(0, natural - maxWidth)
        TimelineView(.animation(paused: overflow == 0)) { ctx in
            Text(text).font(font).lineLimit(1).fixedSize()
                .onGeometryChange(for: CGFloat.self, of: { $0.size.width }) { natural = $0 }
                .offset(x: -Self.position(elapsed: ctx.date.timeIntervalSince(start), overflow: overflow, speed: speed, pause: pause))
        }
        .frame(width: min(natural, maxWidth), alignment: .leading)
        .clipped()
        .mask {
            if overflow > 0 {
                LinearGradient(stops: [.init(color: .clear, location: 0), .init(color: .black, location: 0.04),
                                       .init(color: .black, location: 0.96), .init(color: .clear, location: 1)],
                               startPoint: .leading, endPoint: .trailing)
            } else {
                Rectangle()
            }
        }
        .onChange(of: text) { start = .now }
    }

    /// How far the text has scrolled `elapsed` seconds in: rest, scroll to the end, rest, scroll back.
    nonisolated static func position(elapsed: Double, overflow: CGFloat, speed: Double, pause: Double) -> CGFloat {
        guard overflow > 0, speed > 0 else { return 0 }
        let travel = Double(overflow) / speed
        let cycle = 2 * (pause + travel)
        let t = elapsed.truncatingRemainder(dividingBy: cycle)
        switch t {
        case ..<pause: return 0
        case ..<(pause + travel): return CGFloat((t - pause) * speed)
        case ..<(2 * pause + travel): return overflow
        default: return overflow - CGFloat((t - 2 * pause - travel) * speed)
        }
    }
}
