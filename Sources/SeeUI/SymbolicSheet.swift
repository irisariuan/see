import AppKit
import SwiftUI
import SeeCore
import SeeTools

/// "Find Path Here…" and "Possible Values…" from the listing's context menu: a sheet that
/// runs `symbolic_reach` / `symbolic_solve` (docs/symbolic.md) and shows the result.
enum SymbolicSheet {
    enum Mode { case findPath, values }

    static func menuItems(at address: Address, in model: DocumentModel) -> [NSMenuItem] {
        [
            ClosureMenuItem("Find Path Here…") { [weak model] in if let model { present(.findPath, at: address, model: model) } },
            ClosureMenuItem("Possible Values…") { [weak model] in if let model { present(.values, at: address, model: model) } },
        ]
    }

    static func present(_ mode: Mode, at address: Address, model: DocumentModel) {
        DecompilerControlsUI.presentSheet { dismiss in
            SymbolicSheetView(model: model, mode: mode, target: address, dismiss: dismiss)
        }
    }
}

struct SymbolicSheetView: View {
    let model: DocumentModel
    let mode: SymbolicSheet.Mode
    let target: Address
    let dismiss: () -> Void

    @State private var start = ""
    @State private var register = ""
    @State private var loopBound = 8
    @State private var running = false
    @State private var summary = ""
    @State private var rows: [Row] = []
    @State private var task: Task<Void, Never>?

    struct Row: Identifiable {
        let id = UUID()
        var label: String
        var value: String
        var address: Address?
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(mode == .findPath ? "Find Path to \(target.hex)" : "Possible Values at \(target.hex)").font(.headline)
            Form {
                TextField("Start function", text: $start)
                if mode == .values { TextField("Register", text: $register) }
                Stepper("Loop bound: \(loopBound)", value: $loopBound, in: 1...100)
            }
            HStack {
                Button(running ? "Running…" : "Run") { run() }.disabled(running).keyboardShortcut(.defaultAction)
                if running { ProgressView().controlSize(.small) }
                Spacer()
                Button("Close") { task?.cancel(); dismiss() }.keyboardShortcut(.cancelAction)
            }
            if !summary.isEmpty { Text(summary).textSelection(.enabled).font(.callout) }
            List(rows) { r in
                HStack {
                    Text(r.label).foregroundStyle(.secondary).frame(minWidth: 120, alignment: .leading)
                    Text(r.value).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    Spacer()
                    if let a = r.address { Button("Go") { model.go(to: a) }.buttonStyle(.link) }
                }
            }
        }
        .padding(16)
        .frame(minWidth: 520, minHeight: 380)
        .onAppear {
            if let f = model.program.function(containing: target) { start = f.address.hex }
            if register.isEmpty { register = defaultRegister() }
        }
    }

    private func defaultRegister() -> String {
        let lang = model.program.image.languageID.lowercased()
        if lang.hasPrefix("aarch64") { return "x0" }
        if lang.hasPrefix("x86:le:64") { return "rax" }
        if lang.hasPrefix("x86") { return "eax" }
        return "r0"
    }

    private func run() {
        running = true
        summary = ""
        rows = []
        var args: [String: JSONValue] = ["binary_id": .string(model.session.id), "loop_bound": .int(Int64(loopBound))]
        if !start.isEmpty { args["address"] = .string(start) }
        let tool: String
        if mode == .findPath {
            tool = "symbolic_reach"
            args["target"] = .string(target.hex)
        } else {
            tool = "symbolic_solve"
            args["at"] = .string(target.hex)
            args["register"] = .string(register)
        }
        task = Task {
            defer { running = false }
            do {
                let out = try await AppModel.shared.registry.call(tool, arguments: args)
                guard !Task.isCancelled else { return }
                summary = out.summary
                rows = mode == .findPath ? pathRows(out.structured) : valueRows(out.structured)
            } catch {
                summary = "\(error)"
            }
        }
    }

    private func pathRows(_ v: JSONValue) -> [Row] {
        guard let p = v["paths"]?.arrayValue?.first else { return [] }
        var out: [Row] = []
        for i in p["inputs"]?.arrayValue ?? [] where i["constrained"]?.boolValue == true || out.count < 8 {
            out.append(Row(label: i["name"]?.stringValue ?? "", value: i["value"]?.stringValue ?? "", address: nil))
        }
        for d in p["decisions"]?.arrayValue ?? [] {
            let at = d["address"]?.stringValue ?? ""
            let to = d["target"]?.stringValue ?? ""
            out.append(Row(label: at, value: "→ \(to) (\(d["kind"]?.stringValue ?? ""))", address: Address(to.dropFirst(2), radix: 16)))
        }
        return out
    }

    private func valueRows(_ v: JSONValue) -> [Row] {
        var out: [Row] = []
        for x in v["values"]?.arrayValue ?? [] { out.append(Row(label: "value", value: x.stringValue ?? "", address: nil)) }
        if v["complete"]?.boolValue == false {
            out.append(Row(label: "min", value: v["min"]?.stringValue ?? "?", address: nil))
            out.append(Row(label: "max", value: v["max"]?.stringValue ?? "?", address: nil))
        }
        for p in v["paths"]?.arrayValue ?? [] { out.append(Row(label: "expression", value: p["expression"]?.stringValue ?? "", address: nil)) }
        return out
    }
}
