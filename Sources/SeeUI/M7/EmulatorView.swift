import SwiftUI
import SeeCore
import SeeAnalysis
import SeeEmulator

/// Emulator panel: run from the selected address (or a typed start) with argument values and
/// show the stop reason, changed registers, memory writes, calls and a short trace.
/// Not wired into the main UI yet.
struct EmulatorView: View {
    let model: DocumentModel
    @State private var startText = ""
    @State private var argsText = ""
    @State private var maxSteps = 100_000
    @State private var policy: CallPolicy = .skipImports
    @State private var lenient = false
    @State private var result: EmulationResult?
    @State private var error: String?
    @State private var running = false

    init(model: DocumentModel) { self.model = model }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Form {
                TextField("Start", text: $startText, prompt: Text(model.selection?.hex ?? "address or name"))
                TextField("Arguments", text: $argsText, prompt: Text("comma separated, e.g. 3, 0x1000"))
                Stepper("Max steps: \(maxSteps)", value: $maxSteps, in: 1_000...10_000_000, step: 10_000)
                Picker("Calls", selection: $policy) {
                    ForEach(CallPolicy.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                Toggle("Unmapped memory reads as zero", isOn: $lenient)
                Button(running ? "Running…" : "Run") { run() }.disabled(running).keyboardShortcut(.return, modifiers: .command)
            }
            if let error { Text(error).foregroundStyle(.red).textSelection(.enabled) }
            if let r = result { resultView(r) }
            Spacer(minLength: 0)
        }
        .padding()
    }

    @ViewBuilder private func resultView(_ r: EmulationResult) -> some View {
        List {
            Section("Result") {
                LabeledContent("Stop", value: r.stop.description)
                LabeledContent("Steps", value: "\(r.steps) (\(r.pcodeOps) p-code ops)")
                if let rv = r.returnValue { LabeledContent("Return \(rv.name)", value: rv.hex) }
                LabeledContent("Final PC") {
                    Button(model.program.label(for: r.finalPC)) { model.go(to: r.finalPC) }.buttonStyle(.link)
                }
            }
            Section("Changed registers") {
                ForEach(r.changedRegisters, id: \.name) { c in
                    LabeledContent(c.name) { Text("\(c.before.hex) → \(c.after.hex)").font(.body.monospaced()) }
                }
            }
            Section("Memory writes (\(r.memoryWriteBytes) bytes)") {
                ForEach(r.memoryWrites, id: \.address) { w in
                    LabeledContent("\(w.address.hex) [\(w.size)] \(w.region.rawValue)") {
                        Text(w.bytes.prefix(32).map { String(format: "%02x", $0) }.joined(separator: " ")).font(.caption.monospaced())
                    }
                }
            }
            Section("Calls (\(r.callCount))") {
                ForEach(Array(r.calls.enumerated()), id: \.offset) { _, c in
                    Text("\(c.site.hex) → \(c.name ?? c.target.hex) \(c.skipped ? "skipped" : "stepped in")").font(.caption.monospaced())
                }
            }
            Section("Trace (first \(r.trace.count))") {
                ForEach(r.trace, id: \.step) { e in
                    Button("\(e.address.hex)  \(e.text)") { model.go(to: e.address) }.buttonStyle(.plain).font(.caption.monospaced())
                }
            }
        }
    }

    private func run() {
        let p = model.program
        let text = startText.trimmingCharacters(in: .whitespaces)
        guard let start = text.isEmpty ? model.selection : p.resolve(text) else { error = "Unknown start address"; return }
        var args: [UInt64] = []
        for part in argsText.split(separator: ",") {
            let t = part.trimmingCharacters(in: .whitespaces)
            if let v = t.hasPrefix("-") ? Int64(t).map({ UInt64(bitPattern: $0) }) : (t.hasPrefix("0x") ? UInt64(t.dropFirst(2), radix: 16) : UInt64(t)) {
                args.append(v)
            } else { error = "Bad argument '\(t)'"; return }
        }
        var o = EmulatorOptions()
        o.maxSteps = maxSteps
        o.callPolicy = policy
        o.lenientMemory = lenient
        o.traceRange = 0..<500
        error = nil
        running = true
        let a = args
        Task.detached {
            let res = Result { () throws(SeeError) -> EmulationResult in
                try Emulator.run(program: p, start: start, options: o) { emu throws(SeeError) in emu.arguments = a }
            }
            await MainActor.run {
                running = false
                switch res {
                case .success(let r): result = r
                case .failure(let e): error = e.description
                }
            }
        }
    }
}
