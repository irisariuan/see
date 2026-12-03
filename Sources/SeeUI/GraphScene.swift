import AppKit
import CoreText
import SeeCore
import SeeTools

/// A graph as drawn, independent of SwiftUI: boxes with text, cubic edges and group frames, at
/// layout scale. The graph views build one from their layout and draw their edges from it;
/// File ▸ Export Graph… writes it as SVG or PDF.
nonisolated struct GraphScene: Sendable, Equatable {
    struct RGB: Sendable, Equatable {
        var r: Double, g: Double, b: Double, a: Double = 1
        init(_ r: Double, _ g: Double, _ b: Double, _ a: Double = 1) { self.r = r; self.g = g; self.b = b; self.a = a }
        init(_ c: BlockColor, alpha: Double = 1) { let v = c.rgb; self.init(v.r, v.g, v.b, alpha) }
        var hex: String {
            func h(_ v: Double) -> String { let s = String(Int((min(1, max(0, v)) * 255).rounded()), radix: 16); return s.count == 1 ? "0" + s : s }
            return "#" + h(r) + h(g) + h(b)
        }
        var cg: CGColor { CGColor(srgbRed: r, green: g, blue: b, alpha: a) }

        static let text = RGB(0.1, 0.1, 0.12)
        static let secondary = RGB(0.45, 0.45, 0.5)
        static let border = RGB(0.72, 0.72, 0.76)
        static let fill = RGB(0.97, 0.97, 0.98)
        static let accent = RGB(0.0, 0.48, 1.0)
        static let taken = RGB(0.18, 0.62, 0.27)
        static let fallthrough_ = RGB(0.82, 0.24, 0.24)
        static let unconditional = RGB(0.23, 0.44, 0.85)
        static let back = RGB(0.91, 0.53, 0.12)
        static let exception = RGB(0.62, 0.32, 0.82)
    }

    struct Box: Sendable, Equatable {
        var frame: CGRect
        var lines: [String]
        var fill: RGB = .fill
        var stroke: RGB = .border
        var strokeWidth: CGFloat = 1
        var dashed = false
        /// The first line is a title (accent colour).
        var titled = false
        var cornerRadius: CGFloat = 8
    }

    struct Edge: Sendable, Equatable {
        var start: CGPoint, c1: CGPoint, c2: CGPoint, end: CGPoint
        var color: RGB
        var width: CGFloat = 1.5
        var dashed = false
        /// Direction of the arrowhead at `end` (unit-ish vector).
        var arrowDirection: CGVector = CGVector(dx: 0, dy: 1)
        var label: String?
        /// The nodes it joins, as `GraphChain.key`s (0: unknown): lets a hovered node's
        /// chain light its edges.
        var fromKey = 0, toKey = 0
    }

    struct Frame: Sendable, Equatable {
        var rect: CGRect
        var title: String
        var tint: RGB
    }

    var size: CGSize
    var frames: [Frame] = []
    var edges: [Edge] = []
    var boxes: [Box] = []
    var fontSize: CGFloat = 11
    var lineHeight: CGFloat = 15
    var padding: CGFloat = 10

    // MARK: SVG

    func svg() -> String {
        func n(_ v: CGFloat) -> String {
            let r = (Double(v) * 10).rounded() / 10
            return r == r.rounded() ? String(Int(r)) : String(r)
        }
        func esc(_ s: String) -> String {
            s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;")
                .replacingOccurrences(of: ">", with: "&gt;").replacingOccurrences(of: "\"", with: "&quot;")
        }
        func opacity(_ c: RGB) -> String { c.a < 1 ? " fill-opacity=\"\(n(c.a))\"" : "" }
        var o = """
        <?xml version="1.0" encoding="UTF-8"?>
        <svg xmlns="http://www.w3.org/2000/svg" width="\(n(size.width))" height="\(n(size.height))" viewBox="0 0 \(n(size.width)) \(n(size.height))" font-family="Menlo, monospace" font-size="\(n(fontSize))">
        <rect width="100%" height="100%" fill="#ffffff"/>

        """
        for f in frames {
            o += "<rect x=\"\(n(f.rect.minX))\" y=\"\(n(f.rect.minY))\" width=\"\(n(f.rect.width))\" height=\"\(n(f.rect.height))\" rx=\"12\" fill=\"\(f.tint.hex)\" fill-opacity=\"0.12\" stroke=\"\(f.tint.hex)\" stroke-dasharray=\"5 3\"/>\n"
            o += "<text x=\"\(n(f.rect.minX + 10))\" y=\"\(n(f.rect.minY + fontSize + 4))\" fill=\"\(f.tint.hex)\" font-weight=\"bold\">\(esc(f.title))</text>\n"
        }
        for e in edges {
            let dash = e.dashed ? " stroke-dasharray=\"6 4\"" : ""
            o += "<path d=\"M\(n(e.start.x)) \(n(e.start.y)) C\(n(e.c1.x)) \(n(e.c1.y)) \(n(e.c2.x)) \(n(e.c2.y)) \(n(e.end.x)) \(n(e.end.y))\" fill=\"none\" stroke=\"\(e.color.hex)\" stroke-width=\"\(n(e.width))\"\(dash)/>\n"
            let a = arrow(e)
            o += "<path d=\"M\(n(a[0].x)) \(n(a[0].y)) L\(n(a[1].x)) \(n(a[1].y)) L\(n(a[2].x)) \(n(a[2].y)) Z\" fill=\"\(e.color.hex)\"/>\n"
            if let l = e.label {
                let m = midpoint(e)
                o += "<text x=\"\(n(m.x + 4))\" y=\"\(n(m.y))\" fill=\"\(e.color.hex)\" font-size=\"\(n(fontSize - 2))\">\(esc(l))</text>\n"
            }
        }
        for b in boxes {
            let dash = b.dashed ? " stroke-dasharray=\"4 3\"" : ""
            o += "<rect x=\"\(n(b.frame.minX))\" y=\"\(n(b.frame.minY))\" width=\"\(n(b.frame.width))\" height=\"\(n(b.frame.height))\" rx=\"\(n(b.cornerRadius))\" fill=\"\(b.fill.hex)\"\(opacity(b.fill)) stroke=\"\(b.stroke.hex)\" stroke-width=\"\(n(b.strokeWidth))\"\(dash)/>\n"
            for (i, l) in b.lines.enumerated() {
                let y = b.frame.minY + padding + CGFloat(i) * lineHeight + fontSize
                let fill = (i == 0 && b.titled) ? RGB.accent : RGB.text
                o += "<text x=\"\(n(b.frame.minX + padding))\" y=\"\(n(y))\" fill=\"\(fill.hex)\" xml:space=\"preserve\">\(esc(l))</text>\n"
            }
        }
        return o + "</svg>\n"
    }

    private func arrow(_ e: Edge) -> [CGPoint] {
        let len = max(0.001, hypot(e.arrowDirection.dx, e.arrowDirection.dy))
        let ux = e.arrowDirection.dx / len, uy = e.arrowDirection.dy / len
        let back = CGPoint(x: e.end.x - ux * 8, y: e.end.y - uy * 8)
        return [e.end, CGPoint(x: back.x - uy * 4, y: back.y + ux * 4), CGPoint(x: back.x + uy * 4, y: back.y - ux * 4)]
    }

    private func midpoint(_ e: Edge) -> CGPoint {
        // Cubic Bézier at t = 0.5.
        CGPoint(x: (e.start.x + 3 * e.c1.x + 3 * e.c2.x + e.end.x) / 8, y: (e.start.y + 3 * e.c1.y + 3 * e.c2.y + e.end.y) / 8)
    }

    // MARK: PDF

    func pdf() -> Data {
        let data = NSMutableData()
        var box = CGRect(origin: .zero, size: CGSize(width: max(1, size.width), height: max(1, size.height)))
        guard let consumer = CGDataConsumer(data: data as CFMutableData),
              let ctx = CGContext(consumer: consumer, mediaBox: &box, nil) else { return Data() }
        ctx.beginPDFPage(nil)
        // Flip so drawing uses the layout's top-left origin.
        ctx.translateBy(x: 0, y: size.height)
        ctx.scaleBy(x: 1, y: -1)
        ctx.setFillColor(CGColor(gray: 1, alpha: 1))
        ctx.fill(box)
        let font = CTFontCreateWithName("Menlo" as CFString, fontSize, nil)
        let bold = CTFontCreateCopyWithSymbolicTraits(font, fontSize, nil, .traitBold, .traitBold) ?? font
        func text(_ s: String, at p: CGPoint, color: RGB, font f: CTFont) {
            let attr = NSAttributedString(string: s, attributes: [.init(kCTFontAttributeName as String): f,
                                                                    .init(kCTForegroundColorAttributeName as String): color.cg])
            let line = CTLineCreateWithAttributedString(attr)
            ctx.saveGState()
            ctx.textMatrix = CGAffineTransform(scaleX: 1, y: -1)
            ctx.textPosition = p
            CTLineDraw(line, ctx)
            ctx.restoreGState()
        }
        for f in frames {
            let path = CGPath(roundedRect: f.rect, cornerWidth: 12, cornerHeight: 12, transform: nil)
            ctx.addPath(path)
            ctx.setFillColor(RGB(f.tint.r, f.tint.g, f.tint.b, 0.12).cg)
            ctx.fillPath()
            ctx.addPath(path)
            ctx.setStrokeColor(f.tint.cg)
            ctx.setLineDash(phase: 0, lengths: [5, 3])
            ctx.strokePath()
            ctx.setLineDash(phase: 0, lengths: [])
            text(f.title, at: CGPoint(x: f.rect.minX + 10, y: f.rect.minY + fontSize + 4), color: f.tint, font: bold)
        }
        for e in edges {
            ctx.move(to: e.start)
            ctx.addCurve(to: e.end, control1: e.c1, control2: e.c2)
            ctx.setStrokeColor(e.color.cg)
            ctx.setLineWidth(e.width)
            ctx.setLineDash(phase: 0, lengths: e.dashed ? [6, 4] : [])
            ctx.strokePath()
            ctx.setLineDash(phase: 0, lengths: [])
            let a = arrow(e)
            ctx.move(to: a[0]); ctx.addLine(to: a[1]); ctx.addLine(to: a[2]); ctx.closePath()
            ctx.setFillColor(e.color.cg)
            ctx.fillPath()
            if let l = e.label {
                let m = midpoint(e)
                text(l, at: CGPoint(x: m.x + 4, y: m.y), color: e.color, font: font)
            }
        }
        for b in boxes {
            let path = CGPath(roundedRect: b.frame, cornerWidth: b.cornerRadius, cornerHeight: b.cornerRadius, transform: nil)
            ctx.addPath(path)
            ctx.setFillColor(b.fill.cg)
            ctx.fillPath()
            ctx.addPath(path)
            ctx.setStrokeColor(b.stroke.cg)
            ctx.setLineWidth(b.strokeWidth)
            ctx.setLineDash(phase: 0, lengths: b.dashed ? [4, 3] : [])
            ctx.strokePath()
            ctx.setLineDash(phase: 0, lengths: [])
            for (i, l) in b.lines.enumerated() {
                let y = b.frame.minY + padding + CGFloat(i) * lineHeight + fontSize
                text(l, at: CGPoint(x: b.frame.minX + padding, y: y), color: (i == 0 && b.titled) ? .accent : .text, font: font)
            }
        }
        ctx.endPDFPage()
        ctx.closePDF()
        return data as Data
    }
}
