import SwiftUI
import SeeCore
import SeeAnalysis
import SeeDecompiler

/// Toolbar activity button: a circular progress ring for whatever is running (auto-analysis
/// or a decompilation). Clicking it shows the work in progress and a log of recent work.
struct ActivityButton: View {
    var model: DocumentModel
    @State private var showing = false

    private var busy: Bool { !model.status.isComplete || model.decompileActivity != nil }

    var body: some View {
        Button { showing.toggle() } label: {
            HStack(spacing: 6) {
                if busy {
                    // Updates at 10 Hz only while work is running.
                    TimelineView(.periodic(from: .now, by: 0.1)) { ctx in
                        ActivityRing(fraction: fraction(at: ctx.date))
                    }
                } else {
                    Image(systemName: model.status.phase == .failed ? "exclamationmark.triangle" : "checkmark.circle")
                        .foregroundStyle(model.status.phase == .failed ? .red : .secondary)
                }
                Text(label).font(.callout).monospacedDigit().foregroundStyle(.secondary)
            }
            .padding(.horizontal, 6)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("Show activity")
        .accessibilityLabel("Activity: \(label)")
        .popover(isPresented: $showing, arrowEdge: .bottom) {
            ActivityPopover(model: model)
        }
    }

    private var label: String {
        if !model.status.isComplete { return model.status.phase.rawValue.capitalized }
        if let a = model.decompileActivity { return "Decompiling \(a.name)" }
        return "\(model.status.functionCount) functions"
    }

    private func fraction(at now: Date) -> Double {
        if !model.status.isComplete { return model.status.fraction }
        return model.decompileActivity?.fraction(at: now) ?? 1
    }
}

/// Determinate ring (the system circular ProgressView is indeterminate on macOS).
struct ActivityRing: View {
    var fraction: Double
    var body: some View {
        ZStack {
            Circle().stroke(Color.secondary.opacity(0.25), lineWidth: 2.5)
            Circle()
                .trim(from: 0, to: max(0.02, min(1, fraction)))
                .stroke(Color.accentColor, style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(.linear(duration: 0.1), value: fraction)
        }
        .frame(width: 15, height: 15)
    }
}

/// What is running now, with progress, followed by the recent activity log.
struct ActivityPopover: View {
    var model: DocumentModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Activity").font(.headline)
            TimelineView(.periodic(from: .now, by: 0.1)) { ctx in
                VStack(alignment: .leading, spacing: 10) {
                    let s = model.status
                    WorkRow(title: s.isComplete ? "Analysis complete" : "Analysing · \(s.phase.rawValue)",
                            detail: s.isComplete ? String(format: "%d functions in %.2f s", s.functionCount, s.elapsed) : s.message,
                            fraction: s.isComplete ? nil : s.fraction,
                            onCancel: s.isComplete ? nil : { model.cancelAnalysis() })
                    if let a = model.decompileActivity {
                        WorkRow(title: "Decompiling \(a.name)",
                                detail: DecompileWorkLine.text(a, now: ctx.date),
                                fraction: a.fraction(at: ctx.date))
                    }
                }
            }
            Divider()
            Text("Recent").font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 3) {
                        ForEach(model.activityLog) { e in
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text(e.date, format: .dateTime.hour().minute().second())
                                    .font(.caption.monospacedDigit()).foregroundStyle(.tertiary)
                                Text(e.text).font(.caption.monospaced())
                                    .foregroundStyle(e.isError ? Color.red : Color.primary)
                                    .textSelection(.enabled)
                            }
                            .id(e.id)
                        }
                    }
                }
                .frame(height: 220)
                .onAppear { if let last = model.activityLog.last { proxy.scrollTo(last.id, anchor: .bottom) } }
                .onChange(of: model.activityLog.count) { if let last = model.activityLog.last { proxy.scrollTo(last.id, anchor: .bottom) } }
            }
            .overlay { if model.activityLog.isEmpty { Text("No activity yet").foregroundStyle(.secondary) } }
        }
        .padding(16)
        .frame(width: 440)
    }
}

private struct WorkRow: View {
    var title: String
    var detail: String
    var fraction: Double?
    var onCancel: (() -> Void)? = nil
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(title).font(.callout.weight(.medium))
                Spacer()
                if let f = fraction { Text("\(Int(f * 100))%").font(.caption.monospacedDigit()).foregroundStyle(.secondary) }
                if let onCancel {
                    Button("Cancel", systemImage: "xmark.circle.fill", action: onCancel)
                        .labelStyle(.iconOnly).buttonStyle(.borderless).help("Cancel analysis")
                }
            }
            if let f = fraction { ProgressView(value: min(1, f)).progressViewStyle(.linear) }
            Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(2)
        }
    }
}

/// "main · 412 instructions · 18 blocks — Running decompiler actions… 0.8 s (~1.2 s)"
enum DecompileWorkLine {
    static func text(_ a: DecompileActivity, now: Date) -> String {
        let elapsed = now.timeIntervalSince(a.started)
        var s = "\(a.instructions) instructions · \(a.blocks) blocks — \(a.stage.title)…"
        s += String(format: " %.1f s", elapsed)
        if case .decompiling = a.stage { s += String(format: " (est. %.1f s)", a.expected) }
        return s
    }
}

/// Thin progress bar plus a one-line description of the work, shown at the top of a
/// pseudocode pane while it decompiles.
struct DecompileProgressStrip: View {
    var activity: DecompileActivity

    var body: some View {
        TimelineView(.periodic(from: .now, by: 0.05)) { ctx in
            VStack(alignment: .leading, spacing: 0) {
                GeometryReader { g in
                    Rectangle().fill(Color.accentColor)
                        .frame(width: g.size.width * min(1, activity.fraction(at: ctx.date)))
                        .animation(.linear(duration: 0.05), value: activity.fraction(at: ctx.date))
                }
                .frame(height: 2)
                HStack(spacing: 6) {
                    Text("Decompiling \(activity.name)").fontWeight(.medium)
                    Text(DecompileWorkLine.text(activity, now: ctx.date)).foregroundStyle(.secondary)
                }
                .font(.caption)
                .lineLimit(1)
                .padding(.horizontal, 10).padding(.vertical, 4)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.bar)
            }
        }
        .allowsHitTesting(false)
        .transition(.opacity)
    }
}
