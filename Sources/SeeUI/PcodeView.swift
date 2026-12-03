import SwiftUI
import SeeCore
import SeeAnalysis
import SeeDecompiler
import SeeTools

/// P-code pane: the current function's raw p-code (SLEIGH, per instruction), the native
/// decompiler's IR as three-address code (lifted, SSA or mid-level, per basic block), or the
/// Ghidra decompiler's high p-code (SSA, per basic block). Rows carry instruction addresses, so it
/// follows the shared cursor and clicking a row moves it.
struct PcodeView: View {
    let model: DocumentModel
    @AppStorage("pcode.mode") private var mode = Mode.raw
    @AppStorage("pcode.ilStage") private var stage = NILStage.mlil
    @State private var rows: [Row] = []
    @State private var message: String?
    @State private var loading = false

    enum Mode: String { case raw, mid, high }

    struct Row: Identifiable, Sendable {
        let id: Int
        let address: Address?
        let text: String
        let header: Bool
    }

    private struct Key: Hashable {
        var function: Address?
        var mode: Mode
        var stage: NILStage
        var revision: Int
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Picker("", selection: $mode) {
                    Text("Raw p-code").tag(Mode.raw)
                    Text("Mid-level IL").tag(Mode.mid)
                    Text("High p-code (SSA)").tag(Mode.high)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                if mode == .mid {
                    Picker("Stage", selection: $stage) {
                        Text("Lifted").tag(NILStage.lifted)
                        Text("SSA").tag(NILStage.ssa)
                        Text("Simplified").tag(NILStage.mlil)
                    }
                    .labelsHidden()
                    .fixedSize()
                    .help("Native decompiler IR stage: lifted p-code in blocks, after SSA, or after every IR pass (the input to structuring)")
                }
                Spacer()
                if loading { ProgressView().controlSize(.small) }
            }
            .padding(6)
            Divider()
            if let message, rows.isEmpty {
                ContentUnavailableView(message, systemImage: "cpu")
            } else {
                list
            }
        }
        .task(id: Key(function: model.observedFunction?.address, mode: mode, stage: stage, revision: model.annotationRevision)) { await load() }
    }

    private var list: some View {
        ScrollViewReader { proxy in
            List(rows) { r in
                Text(r.text)
                    .font(.system(.body, design: .monospaced).weight(r.header ? .semibold : .regular))
                    .foregroundStyle(r.header ? .primary : .secondary)
                    .padding(.leading, r.header ? 0 : 16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                    .listRowBackground(r.address != nil && r.address == current ? Color.accentColor.opacity(0.18) : Color.clear)
                    .onTapGesture { if let a = r.address { model.go(to: a) } }
                    .id(r.id)
            }
            .listStyle(.plain)
            .onChange(of: current) { _, a in
                if let a, let r = rows.first(where: { $0.address == a && $0.header }) ?? rows.first(where: { $0.address == a }) {
                    proxy.scrollTo(r.id, anchor: .center)
                }
            }
        }
    }

    /// The selection's instruction (start of the instruction containing the cursor).
    private var current: Address? {
        guard let s = model.selection else { return nil }
        let starts = rows.compactMap(\.address)
        return starts.last { $0 <= s }
    }

    private func load() async {
        guard let f = model.observedFunction, f.kind == .normal else {
            rows = []
            message = "No function"
            return
        }
        loading = true
        defer { loading = false }
        let session = model.session
        let mode = self.mode, stage = self.stage
        let result: Result<[Row], SeeError> = await Background.run("pcode") {
            switch mode {
            case .raw: Self.raw(f, program: session.program)
            case .mid: Self.mid(f.address, program: session.program, stage: stage)
            case .high: Self.high(f.address, decompiler: session.decompiler)
            }
        }
        if Task.isCancelled { return }
        switch result {
        case .success(let r): rows = r; message = r.isEmpty ? "No p-code" : nil
        case .failure(let e): rows = []; message = e.message
        }
    }

    nonisolated static func raw(_ f: FunctionInfo, program p: Program) -> Result<[Row], SeeError> {
        var rows: [Row] = []
        do {
            try p.engines.withEngine { e in
                for b in f.blocks.sorted(by: { $0.start < $1.start }) {
                    var a = b.start
                    while a < b.end, let i = e.decode(at: a) {
                        rows.append(Row(id: rows.count, address: a, text: "\(a.hex)  \(i.text)", header: true))
                        for op in i.pcode { rows.append(Row(id: rows.count, address: a, text: e.describe(op), header: false)) }
                        a += UInt64(max(i.length, 1))
                    }
                }
            }
        } catch { return .failure(.engine("\(error)")) }
        return .success(rows)
    }

    /// The native IR at `stage`, one three-address op per row; block headers are header rows.
    nonisolated static func mid(_ f: Address, program: Program, stage: NILStage) -> Result<[Row], SeeError> {
        let lines: [NILLine]
        do throws(SeeError) { lines = try NativeBackend(program: program).intermediateListing(function: f, stage: stage) } catch { return .failure(error) }
        return .success(lines.enumerated().map { i, l in
            Row(id: i, address: l.address, text: l.kind == .note ? "  " + l.text : l.text, header: l.kind == .block)
        })
    }

    /// Parses the high p-code dump: `block N @ 0xSTART -> succ…` headers and `0xADDR  op` lines.
    nonisolated static func high(_ f: Address, decompiler: Decompiler) -> Result<[Row], SeeError> {
        let d: DecompiledFunction
        do throws(SeeError) { d = try decompiler.decompile(f, options: .init(includeIR: true), backend: "ghidra") } catch { return .failure(error) }
        guard let ir = d.ir else { return .failure(.engine("the decompiler returned no p-code")) }
        var rows: [Row] = []
        for line in ir.split(separator: "\n", omittingEmptySubsequences: true) {
            let t = String(line)
            if t.hasPrefix("block ") {
                let at = t.range(of: "@ 0x").map { t[$0.upperBound...].prefix { $0.isHexDigit } }.flatMap { UInt64($0, radix: 16) }
                rows.append(Row(id: rows.count, address: at, text: t, header: true))
            } else {
                let trimmed = t.trimmingCharacters(in: .whitespaces)
                let at = trimmed.hasPrefix("0x") ? UInt64(trimmed.dropFirst(2).prefix { $0.isHexDigit }, radix: 16) : nil
                rows.append(Row(id: rows.count, address: at, text: trimmed, header: false))
            }
        }
        return .success(rows)
    }
}
