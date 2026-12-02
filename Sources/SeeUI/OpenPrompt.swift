import AppKit
import SeeCore
import SeeLoaders
import SeeTools

/// Questions the app asks before loading a file that needs a choice: which member of a
/// container (archive, kernel collection, kernelcache), or which processor and base address
/// for firmware (Intel HEX, S-record) and unrecognised raw files.
enum OpenPrompt {
    enum Outcome { case load(LoadOptions), wasm(String) }

    /// nil options: load normally. Throws `NSUserCancelledError` when the user cancels.
    nonisolated static func options(for url: URL) throws -> Outcome? {
        guard let file = try? MappedFile(url: url) else { return nil }
        let buf = file.bytes
        if WasmModule.isWasm(buf) {
            let m = try wrap { () throws(SeeError) in try WasmModule.parse(buf) }
            return .wasm(m.functions.map { WasmDisassembler.listing($0, in: m, bytes: buf) }.joined(separator: "\n\n"))
        }
        if Containers.kind(of: buf) != nil {
            let listing = try wrap { () throws(SeeError) in try Containers.members(of: file) }
            let loadable = listing.members.filter(\.loadable)
            if loadable.isEmpty {
                if listing.kind == .img4 { return nil } // a single image payload
                throw NSError(domain: "See", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(url.lastPathComponent) has no member See can open."])
            }
            let names = loadable.map(\.name)
            let preferred = names.firstIndex(of: "com.apple.kernel") ?? 0
            let what = listing.kind == .archive || listing.kind == .universalArchive ? "archive member" : "kernel collection entry"
            guard let pick = onMain({ chooseMember(file: url.lastPathComponent, what: what, names: names, selected: preferred) }) else { throw cancelled }
            var o = LoadOptions()
            o.member = pick
            return .load(o)
        }
        if HexImage.detect(buf) != nil {
            guard let (arch, _) = onMain({ chooseProcessor(file: url.lastPathComponent, reason: "This firmware file names no processor.", askBase: false) }) else { throw cancelled }
            return .load(LoadOptions(architecture: arch))
        }
        if Loader.detectFormat(buf) == nil, !DyldSharedCache.isCache(file) {
            guard let (arch, base) = onMain({ chooseProcessor(file: url.lastPathComponent, reason: "The format is not recognised. Open it as raw code?", askBase: true) }) else { throw cancelled }
            return .load(LoadOptions(architecture: arch, rawBase: base))
        }
        return nil
    }

    nonisolated static var cancelled: NSError { NSError(domain: NSCocoaErrorDomain, code: NSUserCancelledError) }

    nonisolated static func wrap<T>(_ body: () throws(SeeError) -> T) throws -> T {
        do { return try body() } catch {
            throw NSError(domain: "See", code: 1, userInfo: [NSLocalizedDescriptionKey: error.message,
                                                             NSLocalizedRecoverySuggestionErrorKey: error.remediation ?? ""])
        }
    }

    nonisolated static func onMain<T: Sendable>(_ body: @MainActor @Sendable () -> T) -> T {
        if Thread.isMainThread { return MainActor.assumeIsolated { body() } }
        return DispatchQueue.main.sync { MainActor.assumeIsolated { body() } }
    }

    static func chooseMember(file: String, what: String, names: [String], selected: Int) -> String? {
        let alert = NSAlert()
        alert.messageText = "Open which \(what)?"
        alert.informativeText = "\(file) holds \(names.count) loadable item\(names.count == 1 ? "" : "s")."
        let popup = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 360, height: 26), pullsDown: false)
        popup.addItems(withTitles: names)
        popup.selectItem(at: selected)
        alert.accessoryView = popup
        alert.addButton(withTitle: "Open")
        alert.addButton(withTitle: "Cancel")
        return alert.runModal() == .alertFirstButtonReturn ? popup.titleOfSelectedItem : nil
    }

    static func chooseProcessor(file: String, reason: String, askBase: Bool) -> (CPUArchitecture, Address)? {
        let alert = NSAlert()
        alert.messageText = "Choose a processor for \(file)"
        alert.informativeText = reason
        let stack = NSStackView(frame: NSRect(x: 0, y: 0, width: 300, height: askBase ? 60 : 26))
        stack.orientation = .vertical
        stack.alignment = .leading
        let popup = NSPopUpButton(frame: .zero, pullsDown: false)
        popup.addItems(withTitles: CPUArchitecture.allCases.map(\.rawValue))
        stack.addArrangedSubview(popup)
        let base = NSTextField(string: "0x0")
        base.placeholderString = "Base address (hex)"
        if askBase { stack.addArrangedSubview(base) }
        alert.accessoryView = stack
        alert.addButton(withTitle: "Open")
        alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn,
              let arch = popup.titleOfSelectedItem.flatMap(CPUArchitecture.init(rawValue:)) else { return nil }
        return (arch, AddressParser.parse(base.stringValue) ?? 0)
    }
}
