import SwiftUI
import SeeCore
import SeeAnalysis
import SeeEmulator
import SeeSleigh

/// Emulator panel: run from the selected address (or a typed start) with argument values and
/// show the stop reason, changed registers, memory writes, calls and a short trace.
struct EmulatorView: View {
    @Bindable var model: DocumentModel
    @State private var argsText = ""
    @State private var maxSteps = 100_000
    @State private var policy: CallPolicy = .skipImports
    @State private var lenient = false
    /// Calling convention name ("" = the compiler spec's default).
    @State private var convention = ""
    @State private var result: EmulationResult?
    @State private var error: String?
    @State private var running = false
    @State private var job = LatestTask()

    init(model: DocumentModel) { self.model = model }

    var body: some View {
        HSplitView {
            Form {
                Section {
                    TextField("Start", text: $model.emulationStartText, prompt: Text(defaultStart?.hex ?? "Address or name"))
                    TextField("Arguments", text: $argsText, prompt: Text("e.g. 3, 0x1000"))
                    Stepper("Max steps: \(maxSteps)", value: $maxSteps, in: 1_000...10_000_000, step: 10_000)
                    Picker("Calls", selection: $policy) {
                        ForEach(CallPolicy.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    Picker("Convention", selection: $convention) {
                        Text("Default").tag("")
                        ForEach(conventions, id: \.self) { Text($0).tag($0) }
                    }
                    Toggle("Unmapped memory reads as zero", isOn: $lenient)
                    Button(running ? "Running…" : "Run") { run() }.disabled(running)
                        .keyboardShortcut(.return, modifiers: .command)
                    if let error { Text(error).foregroundStyle(.red).textSelection(.enabled) }
                }
                Section("Breakpoints") {
                    if model.codeBreakpoints.isEmpty {
                        Text("Click a code gutter to set a breakpoint.").foregroundStyle(.secondary)
                    }
                    ForEach(model.codeBreakpoints.sorted(), id: \.self) { address in
                        HStack {
                            Button(address.hex) { model.go(to: address) }.buttonStyle(.link).monospaced()
                            Spacer()
                            Button("Remove Breakpoint", systemImage: "minus.circle") {
                                model.toggleCodeBreakpoint(at: address)
                            }
                            .buttonStyle(.borderless).labelStyle(.iconOnly)
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .frame(minWidth: 240, idealWidth: 310, maxHeight: .infinity)
            Group {
                if let r = result { resultView(r) }
                else { ContentUnavailableView("No Emulation Results", systemImage: "cpu") }
            }
            .frame(minWidth: 180, maxWidth: .infinity, maxHeight: .infinity)
        }
        // HSplitView sizes to its children's ideal height unless they can grow.
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var defaultStart: Address? { model.currentFunction?.address ?? model.selection }

    /// Calling conventions of the binary's language (own compiler spec first).
    private var conventions: [String] {
        let lang = model.program.image.languageID
        let comp = CallingConventions.split(languageID: lang)?.1 ?? ""
        return CallingConventions.available(languageID: lang).map { $0.qualifiedName(relativeTo: comp) }
    }

    @ViewBuilder private func resultView(_ r: EmulationResult) -> some View {
        List {
            Section("Result") {
                LabeledContent("Stop", value: r.stop.description)
                LabeledContent("Steps", value: "\(r.steps) (\(r.pcodeOps) p-code ops)")
                if let rv = r.returnValue { LabeledContent("Return \(rv.name)", value: rv.hex) }
                if let cc = r.callingConvention { LabeledContent("Convention", value: cc) }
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
        let text = model.emulationStartText.trimmingCharacters(in: .whitespacesAndNewlines)
        let fallback = defaultStart
        if text.isEmpty, fallback == nil { error = "Unknown start address"; return }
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
        o.callingConvention = convention.isEmpty ? nil : convention
        o.stopAddresses = model.codeBreakpoints
        o.traceRange = 0..<500
        error = nil
        running = true
        let a = args
        // A new run supersedes the result of one still in flight.
        job.start(priority: .userInitiated) { isCurrent in
            // Name resolution can rebuild the program's name index: not on the main actor.
            guard let start = text.isEmpty ? fallback : await EngineAsync.resolve(p, text) else {
                if isCurrent() { running = false; error = "Unknown start address" }
                return
            }
            let res: Result<EmulationResult, SeeError>
            do throws(SeeError) { res = .success(try await EngineAsync.emulate(p, start: start, options: o, arguments: a)) }
            catch { res = .failure(error) }
            guard isCurrent() else { return }
            running = false
            switch res {
            case .success(let r):
                result = r
                if case .stopAddress(let address) = r.stop { model.go(to: address) }
            case .failure(let e): error = e.description
            }
        }
    }
}
