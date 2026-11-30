import SeeCore
import SeeLoaders
import Foundation

/// Names and function seeds derived from Swift and Objective-C runtime metadata. Called once by
/// `Analyzer.run()` during seeding. Symbol-table names always win; metadata names only fill
/// addresses that have no better name, which is what makes stripped Swift binaries readable:
/// vtable implementations, override implementations, type metadata accessors, witness tables,
/// resilient witnesses and protocol default implementations all get names.
public enum MetadataNaming {
    /// Adds names into `names` (never replacing symbol-table names) and inserts the code
    /// addresses that metadata proves to be function entries into `functionSeeds`.
    static func seed(image: LoadedImage, names: inout [Address: NamedAddress], functionSeeds: inout Set<Address>) {
        func function(_ a: Address?, _ name: String) {
            guard let a, image.isExecutable(a) else { return }
            functionSeeds.insert(a)
            if let old = names[a], old.source == .symbolTable || old.source == .objc || old.source == .user { return }
            names[a] = NamedAddress(address: a, name: name, displayName: name, source: .objc, isFunction: true)
        }
        func data(_ a: Address?, _ name: String) {
            guard let a, names[a] == nil else { return }
            names[a] = NamedAddress(address: a, name: name, displayName: name, source: .auto, isFunction: false)
        }

        // Swift classes exposed to Objective-C: the class object is the Swift type metadata.
        for c in image.objc.classes where !c.isCategory {
            if let s = c.swiftName { data(c.address, "type metadata for \(s)") }
        }

        let swift = image.swift
        guard !swift.isEmpty else { return }
        for t in swift.types {
            switch t.kind {
            case .protocol:
                data(t.address, "protocol descriptor for \(t.fullName)")
                for r in t.protocolRequirements {
                    function(r.defaultImplementation, "default implementation of \(t.fullName).\(r.label)")
                }
            case .class, .struct, .enum:
                data(t.address, "nominal type descriptor for \(t.fullName)")
                function(t.accessFunction, "type metadata accessor for \(t.fullName)")
                for m in t.vtable { function(m.implementation, "\(t.fullName).\(m.label)") }
                for o in t.overrides { function(o.implementation, o.label) }
            default:
                break
            }
        }

        // Conformances: descriptor, witness table, and the witnesses we can attribute.
        var requirementsByProtocol: [Address: [SwiftProtocolRequirement]] = [:]
        for t in swift.types where t.kind == .protocol { requirementsByProtocol[t.address] = t.protocolRequirements }
        let ptrSize = UInt64(image.architecture.pointerSize)
        for c in swift.conformances {
            let pair = "\(c.typeName) : \(c.protocolName)"
            data(c.address, "protocol conformance descriptor for \(pair)")
            data(c.witnessTable, (c.hasGenericWitnessTable ? "protocol witness table pattern for " : "protocol witness table for ") + pair)
            for w in c.resilientWitnesses {
                function(w.implementation, "protocol witness for \(w.requirement) in conformance \(pair)")
            }
            // Non-resilient tables of local protocols: slot i+1 holds requirement i's witness.
            if c.resilientWitnesses.isEmpty, !c.hasGenericWitnessTable, let wt = c.witnessTable, let pd = c.protocolDescriptor,
               let reqs = requirementsByProtocol[pd] {
                for r in reqs where r.kind != .baseProtocol && r.kind != .associatedTypeAccessFunction && r.kind != .associatedConformanceAccessFunction {
                    let w = image.pointer(at: wt + UInt64(r.witnessTableSlot) * ptrSize)
                    function(w, "protocol witness for \(c.protocolName).\(r.label) in conformance \(pair)")
                }
            }
        }
    }
}
