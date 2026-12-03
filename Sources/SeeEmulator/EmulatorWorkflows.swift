public import SeeCore
public import SeeAnalysis
import SeeLoaders
import SeeSleigh
import Foundation

// MARK: String decryption

/// Where a decryptor leaves its plaintext.
public enum DecryptOutput: Sendable, Hashable {
    /// The return value if it points at a string, else the first pointer argument whose
    /// memory changed.
    case auto
    /// The return value points at the plaintext.
    case returnValue
    /// Argument `n` (0-based) points at the buffer the plaintext is written to.
    case argument(Int)
}

public struct DecryptedString: Sendable {
    public var site: Address
    /// The function containing the call site.
    public var function: Address?
    /// Arguments at the call site (as recovered by emulating the caller up to it).
    public var arguments: [UInt64]
    /// "return" or "arg<N>".
    public var source: String?
    public var pointer: Address?
    /// Plaintext bytes (up to the terminator).
    public var bytes: [UInt8]
    public var text: String?
    /// "utf8", "utf16" or nil (not printable text).
    public var encoding: String?
    /// The plaintext is in the image (decrypted in place) rather than stack/heap memory.
    public var inImage: Bool
    public var steps: Int
    public var error: String?
}

public struct StringDecryptionOptions: Sendable {
    public var output: DecryptOutput = .auto
    /// Arguments recovered per call site.
    public var argumentCount = 4
    public var maxLength = 4096
    /// Instruction budget for the caller prelude and for the decryptor, each.
    public var maxSteps = 200_000
    /// Base emulator options (call policy, library model, calling convention, …).
    public var emulator: EmulatorOptions = {
        var o = EmulatorOptions()
        o.modelLibrary = true
        o.lenientMemory = true
        return o
    }()
    public init() {}
}

/// A dumped memory region.
public struct DumpRegion: Sendable {
    public enum Kind: String, Sendable { case image, heap, stack, other }
    public var address: Address
    public var bytes: [UInt8]
    public var kind: Kind
    /// Bytes inside the region that were written (the rest is page padding read back).
    public var writtenBytes: Int
    /// The run's final PC lies in this region (an OEP in unpacked code).
    public var containsFinalPC: Bool
    public var end: Address { address + UInt64(bytes.count) }
}

public struct DumpResult: Sendable {
    public var run: EmulationResult
    public var regions: [DumpRegion]
    /// Where unpacked code starts, when the run stopped on written code or a stop address.
    public var oep: Address?
}

public enum EmulatorWorkflows {
    static func withEmulator<R>(_ program: Program, _ options: EmulatorOptions, _ body: (SleighEngine) throws(SeeError) -> R) throws(SeeError) -> R {
        do {
            return try program.engines.withEngine { e -> R in try body(e) }
        } catch let e as SeeError {
            throw e
        } catch {
            throw .engine("\(error)")
        }
    }

    /// Run `decryptor` once per call site with the arguments that site passes. The arguments
    /// are recovered by emulating up to the call along the routes `preludeStarts` lists; then
    /// the call is executed into the decryptor until it returns, and the plaintext is read
    /// from the return value or an argument buffer.
    public static func decryptStrings(program: Program, decryptor: Address, sites: [Address],
                                      options: StringDecryptionOptions = .init()) throws(SeeError) -> [DecryptedString] {
        var out: [DecryptedString] = []
        for site in sites {
            out.append(try decrypt(program: program, decryptor: decryptor, site: site, options: options))
        }
        return out
    }

    /// Ways to reach a call site with its arguments in place, tried in order:
    /// 1. the containing function from its start, stepping into its calls (helpers that build
    ///    keys or buffers run; imports are modelled);
    /// 2. the same with every call skipped (helpers that would loop or fault are left out);
    /// 3. the site's basic block alone;
    /// 4. each caller of the containing function from its start, stepping into it, so
    ///    arguments the function receives (and forwards to the decryptor) are real;
    /// 5. the site with whatever state the emulator starts with.
    static func preludeStarts(_ program: Program, site: Address) -> [(start: Address, policy: CallPolicy)] {
        var starts: [(Address, CallPolicy)] = []
        if let f = program.function(containing: site) {
            if f.address != site { starts += [(f.address, .skipImports), (f.address, .skipAll)] }
            if let b = f.blocks.first(where: { site >= $0.start && site < $0.end }), b.start != site, b.start != f.address { starts.append((b.start, .skipAll)) }
            for c in program.callers(of: f.address).prefix(4) where c != f.address { starts.append((c, .skipImports)) }
        }
        return starts
    }

    static func decrypt(program: Program, decryptor: Address, site: Address, options: StringDecryptionOptions) throws(SeeError) -> DecryptedString {
        var result = DecryptedString(site: site, function: program.function(containing: site)?.address, arguments: [], source: nil,
                                     pointer: nil, bytes: [], text: nil, encoding: nil, inImage: false, steps: 0, error: nil)
        let starts = preludeStarts(program, site: site) + [(site, .skipAll)]
        var lastError = "did not reach the call site"
        var fallbackResult: DecryptedString?
        for (start, policy) in starts {
            let attempt: DecryptedString? = try withEmulator(program, options.emulator) { e throws(SeeError) -> DecryptedString? in
                var o = options.emulator
                o.maxSteps = options.maxSteps
                o.callPolicy = policy
                o.callHooks[decryptor] = .skip(returnValue: nil)    // earlier decryptor calls are not this site's
                o.stopAddresses = [site]
                let emu = try Emulator(program: program, engine: e, options: o)
                var r = result
                if start != site {
                    let pre = emu.run(from: start)
                    guard pre.stop == .stopAddress(site) else { lastError = "prelude from \(start.hex): \(pre.stop)"; return nil }
                    r.steps += pre.steps
                }
                r.arguments = (0..<options.argumentCount).map { emu.argument($0, atCallSite: true) }
                let before = r.arguments.map { emu.readMemory($0, count: options.maxLength) ?? [] }
                guard let next = emu.nextAddress(after: site) else { lastError = "cannot decode the call at \(site.hex)"; return nil }
                var o2 = options.emulator
                o2.maxSteps = options.maxSteps
                o2.stopAddresses = [next]
                o2.callHooks[decryptor] = .stepInto
                if o2.callPolicy == .skipAll { o2.callPolicy = .skipImports }
                emu.options = o2
                let run = emu.resume(from: site)
                r.steps += run.steps
                guard run.stop == .stopAddress(next) else {
                    r.error = "decryptor did not return: \(run.stop)"
                    return r
                }
                // Candidates: return pointer, then argument buffers that changed.
                var candidates: [(String, Address)] = []
                switch options.output {
                case .returnValue: if let rv = run.returnValue?.uint64 { candidates.append(("return", rv)) }
                case .argument(let n): if n < r.arguments.count { candidates.append(("arg\(n)", r.arguments[n])) }
                case .auto:
                    if let rv = run.returnValue?.uint64 { candidates.append(("return", rv)) }
                    for (i, a) in r.arguments.enumerated() where (emu.readMemory(a, count: options.maxLength) ?? []) != before[i] && !before[i].isEmpty {
                        candidates.append(("arg\(i)", a))
                    }
                }
                var fallback: (String, Address, [UInt8])?
                for (src, ptr) in candidates {
                    guard let raw = emu.readMemory(ptr, count: options.maxLength) ?? readPartial(emu, ptr, options.maxLength), !raw.isEmpty else { continue }
                    if let (text, enc, bytes) = decodeText(raw) {
                        r.source = src; r.pointer = ptr; r.text = text; r.encoding = enc; r.bytes = bytes
                        r.inImage = program.image.isMapped(ptr) && !emu.isStack(ptr) && !emu.isHeap(ptr)
                        return r
                    }
                    if fallback == nil, options.output != .auto || src != "return" { fallback = (src, ptr, Array(raw.prefix(while: { $0 != 0 }).prefix(256))) }
                }
                if let (src, ptr, bytes) = fallback {
                    r.source = src; r.pointer = ptr; r.bytes = bytes
                    r.inImage = program.image.isMapped(ptr) && !emu.isStack(ptr) && !emu.isHeap(ptr)
                    r.error = "output is not printable text"
                } else {
                    r.error = "no output found (return value is not a string pointer and no argument buffer changed)"
                }
                return r
            }
            guard let attempt else { continue }
            if attempt.text != nil { return attempt }
            if fallbackResult == nil { fallbackResult = attempt }     // reached the decryptor; keep looking for text
        }
        if let fallbackResult { return fallbackResult }
        result.error = lastError
        return result
    }

    static func readPartial(_ emu: Emulator, _ ptr: Address, _ max: Int) -> [UInt8]? {
        var n = max
        while n > 0 {
            n /= 2
            if let b = emu.readMemory(ptr, count: n) { return b }
        }
        return nil
    }

    /// Printable UTF-8 (or UTF-16LE) text up to the terminator.
    static func decodeText(_ raw: [UInt8]) -> (String, String, [UInt8])? {
        func printable(_ s: String) -> Bool {
            guard !s.isEmpty else { return false }
            let bad = s.unicodeScalars.filter { $0.value < 0x20 && $0 != "\n" && $0 != "\r" && $0 != "\t" || $0.value == 0xfffd || ($0.value >= 0x7f && $0.value < 0xa0) }.count
            return bad == 0
        }
        // UTF-16LE: second byte zero, first non-zero.
        if raw.count >= 4, raw[0] != 0, raw[1] == 0, raw[3] == 0 {
            var units: [UInt16] = []
            var i = 0
            while i + 1 < raw.count {
                let u = UInt16(raw[i]) | UInt16(raw[i + 1]) << 8
                if u == 0 { break }
                units.append(u)
                i += 2
            }
            let s = String(decoding: units, as: UTF16.self)
            if printable(s) { return (s, "utf16", Array(raw[0..<(units.count * 2)])) }
        }
        let bytes = Array(raw.prefix(while: { $0 != 0 }))
        guard let s = String(validating: bytes, as: UTF8.self), printable(s) else { return nil }
        return (s, "utf8", bytes)
    }

    // MARK: Dump

    /// Run from `start` until a stop condition (an OEP stop address, the jump into written
    /// code, a step limit) and collect the memory the program wrote, as page-aligned regions
    /// (`pageAligned`) or exact written ranges. The stack is left out unless `includeStack`.
    public static func dump(program: Program, start: Address, options: EmulatorOptions, arguments: [UInt64] = [],
                            pageAligned: Bool = true, includeStack: Bool = false,
                            setup: (Emulator) throws(SeeError) -> Void = { _ in }) throws(SeeError) -> DumpResult {
        try withEmulator(program, options) { e throws(SeeError) -> DumpResult in
            let emu = try Emulator(program: program, engine: e, options: options)
            try setup(emu)
            emu.arguments = arguments
            let run = emu.run(from: start)
            let pc = run.finalPC
            var oep: Address?
            switch run.stop {
            case .executedWrittenMemory(let a): oep = a
            case .stopAddress(let a): oep = a
            default: break
            }
            func kind(_ a: Address) -> DumpRegion.Kind {
                emu.isStack(a) ? .stack : emu.isHeap(a) ? .heap : program.image.isMapped(a) ? .image : .other
            }
            var ranges = emu.writtenRanges().filter { includeStack || !emu.isStack($0.lowerBound) }
            let written = ranges
            if pageAligned {
                let page = UInt64(PagedMemory.pageSize)
                var merged: [Range<Address>] = []
                for r in ranges {
                    let lo = r.lowerBound & ~(page - 1), hi = (r.upperBound + page - 1) & ~(page - 1)
                    if let last = merged.last, last.upperBound >= lo, kind(last.lowerBound) == kind(lo) {
                        merged[merged.count - 1] = last.lowerBound..<max(hi, last.upperBound)
                    } else {
                        merged.append(lo..<hi)
                    }
                }
                ranges = merged
            }
            var regions: [DumpRegion] = []
            for r in ranges {
                let n = Int(r.upperBound - r.lowerBound)
                let bytes = emu.readMemory(r.lowerBound, count: n) ?? readPartial(emu, r.lowerBound, n) ?? []
                let w = written.reduce(0) { acc, x in
                    let lo = max(x.lowerBound, r.lowerBound), hi = min(x.upperBound, r.upperBound)
                    return acc + (lo < hi ? Int(hi - lo) : 0)
                }
                regions.append(DumpRegion(address: r.lowerBound, bytes: bytes, kind: kind(r.lowerBound), writtenBytes: w,
                                          containsFinalPC: r.contains(pc)))
            }
            return DumpResult(run: run, regions: regions, oep: oep)
        }
    }
}
