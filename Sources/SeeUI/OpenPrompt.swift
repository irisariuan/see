import AppKit
import SeeCore
import SeeLoaders
import SeeTools

/// Questions the app asks before loading a file that needs a choice: which member of a
/// container (archive, kernel collection, kernelcache), or which processor and base address
/// for firmware (Intel HEX, S-record) and unrecognised raw files.
enum OpenPrompt {
    enum Outcome { case load(LoadOptions), wasm(String), electron(ElectronApp), needsLanguage }

    /// nil options: load normally. Throws `NSUserCancelledError` when the user cancels.
    nonisolated static func options(for url: URL) throws -> Outcome? {
        guard let file = try? MappedFile(url: url) else { return nil }
        let buf = file.bytes
        if WasmModule.isWasm(buf) {
            let m = try wrap { () throws(SeeError) in try WasmModule.parse(buf) }
            return .wasm(m.functions.map { WasmDisassembler.listing($0, in: m, bytes: buf) }.joined(separator: "\n\n"))
        }
        if Containers.kind(of: buf) == .asar {
            // Electron ASAR: browse files; native addons open from the navigator.
            return .electron(try wrap { () throws(SeeError) in try ElectronApp(url: url) })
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
            // Any bundled SLEIGH language; the base shifts the record addresses (0 = as recorded).
            guard let (arch, base) = onMain({ LanguagePicker.runModal(fileName: url.lastPathComponent,
                                                                     note: "This firmware file names no processor. Base is added to every record address (0 keeps them as recorded).") })
            else { throw cancelled }
            return .load(LoadOptions(architecture: arch, rawBase: base))
        }
        if Loader.detectFormat(buf) == nil, !DyldSharedCache.isCache(file) {
            return .needsLanguage // the language picker (LanguagePicker.swift) chooses processor and base; its Detect button ranks bases (BaseDetector)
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
        alert.messageText = L("Open which \(what)?")
        alert.informativeText = names.count == 1 ? L("\(file) holds 1 loadable item.") : L("\(file) holds \(names.count) loadable items.")
        let popup = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 360, height: 26), pullsDown: false)
        popup.addItems(withTitles: names)
        popup.selectItem(at: selected)
        alert.accessoryView = popup
        alert.addButton(withTitle: L("Open"))
        alert.addButton(withTitle: L("Cancel"))
        return alert.runModal() == .alertFirstButtonReturn ? popup.titleOfSelectedItem : nil
    }
}
