// DWARF constants (DWARF 2–5 plus the GNU/Apple extensions See looks at).
// Only the values the reader interprets are named; everything else is skipped by form.

enum DW {
    // MARK: Tags
    enum TAG {
        static let array_type: UInt16 = 0x01, class_type: UInt16 = 0x02, entry_point: UInt16 = 0x03
        static let enumeration_type: UInt16 = 0x04, formal_parameter: UInt16 = 0x05, label: UInt16 = 0x0a
        static let lexical_block: UInt16 = 0x0b, member: UInt16 = 0x0d, pointer_type: UInt16 = 0x0f
        static let reference_type: UInt16 = 0x10, compile_unit: UInt16 = 0x11, structure_type: UInt16 = 0x13
        static let subroutine_type: UInt16 = 0x15, typedef: UInt16 = 0x16, union_type: UInt16 = 0x17
        static let unspecified_parameters: UInt16 = 0x18, variant: UInt16 = 0x19, inheritance: UInt16 = 0x1c
        static let inlined_subroutine: UInt16 = 0x1d, ptr_to_member_type: UInt16 = 0x1f, subrange_type: UInt16 = 0x21
        static let base_type: UInt16 = 0x24, const_type: UInt16 = 0x26, enumerator: UInt16 = 0x28
        static let subprogram: UInt16 = 0x2e, variable: UInt16 = 0x34, volatile_type: UInt16 = 0x35
        static let restrict_type: UInt16 = 0x37, namespace: UInt16 = 0x39, module: UInt16 = 0x1e, unspecified_type: UInt16 = 0x3b
        static let partial_unit: UInt16 = 0x3c, rvalue_reference_type: UInt16 = 0x42, type_unit: UInt16 = 0x41
        static let atomic_type: UInt16 = 0x47, call_site: UInt16 = 0x48, skeleton_unit: UInt16 = 0x4a
        static let immutable_type: UInt16 = 0x4b, generic_subrange: UInt16 = 0x45, dynamic_type: UInt16 = 0x46
        static let GNU_call_site: UInt16 = 0x4109
        static let APPLE_ptrauth_type: UInt16 = 0x4300
    }

    // MARK: Attributes
    enum AT {
        static let sibling: UInt16 = 0x01, location: UInt16 = 0x02, name: UInt16 = 0x03, byte_size: UInt16 = 0x0b
        static let stmt_list: UInt16 = 0x10, low_pc: UInt16 = 0x11, high_pc: UInt16 = 0x12, language: UInt16 = 0x13
        static let comp_dir: UInt16 = 0x1b, const_value: UInt16 = 0x1c, inline: UInt16 = 0x20
        static let producer: UInt16 = 0x25, prototyped: UInt16 = 0x27, lower_bound: UInt16 = 0x22
        static let bit_offset: UInt16 = 0x0c, bit_size: UInt16 = 0x0d, count: UInt16 = 0x37
        static let upper_bound: UInt16 = 0x2f, abstract_origin: UInt16 = 0x31, accessibility: UInt16 = 0x32
        static let artificial: UInt16 = 0x34, data_member_location: UInt16 = 0x38, decl_file: UInt16 = 0x3a
        static let decl_line: UInt16 = 0x3b, declaration: UInt16 = 0x3c, encoding: UInt16 = 0x3e
        static let external: UInt16 = 0x3f, frame_base: UInt16 = 0x40, specification: UInt16 = 0x47
        static let type: UInt16 = 0x49, ranges: UInt16 = 0x55, call_column: UInt16 = 0x57, call_file: UInt16 = 0x58
        static let call_line: UInt16 = 0x59, entry_pc: UInt16 = 0x52, data_bit_offset: UInt16 = 0x6b
        static let linkage_name: UInt16 = 0x6e, str_offsets_base: UInt16 = 0x72, addr_base: UInt16 = 0x73
        static let rnglists_base: UInt16 = 0x74, dwo_name: UInt16 = 0x76, loclists_base: UInt16 = 0x8c
        static let enum_class: UInt16 = 0x6d, decl_column: UInt16 = 0x39, containing_type: UInt16 = 0x1d, signature: UInt16 = 0x69
        static let MIPS_linkage_name: UInt16 = 0x2007, GNU_ranges_base: UInt16 = 0x2132, GNU_addr_base: UInt16 = 0x2133
        static let GNU_dwo_name: UInt16 = 0x2130, GNU_dwo_id: UInt16 = 0x2131
        static let APPLE_omit_frame_ptr: UInt16 = 0x3fe7
    }

    // MARK: Forms
    enum FORM {
        static let addr: UInt16 = 0x01, block2: UInt16 = 0x03, block4: UInt16 = 0x04, data2: UInt16 = 0x05
        static let data4: UInt16 = 0x06, data8: UInt16 = 0x07, string: UInt16 = 0x08, block: UInt16 = 0x09
        static let block1: UInt16 = 0x0a, data1: UInt16 = 0x0b, flag: UInt16 = 0x0c, sdata: UInt16 = 0x0d
        static let strp: UInt16 = 0x0e, udata: UInt16 = 0x0f, ref_addr: UInt16 = 0x10, ref1: UInt16 = 0x11
        static let ref2: UInt16 = 0x12, ref4: UInt16 = 0x13, ref8: UInt16 = 0x14, ref_udata: UInt16 = 0x15
        static let indirect: UInt16 = 0x16, sec_offset: UInt16 = 0x17, exprloc: UInt16 = 0x18
        static let flag_present: UInt16 = 0x19, strx: UInt16 = 0x1a, addrx: UInt16 = 0x1b, ref_sup4: UInt16 = 0x1c
        static let strp_sup: UInt16 = 0x1d, data16: UInt16 = 0x1e, line_strp: UInt16 = 0x1f, ref_sig8: UInt16 = 0x20
        static let implicit_const: UInt16 = 0x21, loclistx: UInt16 = 0x22, rnglistx: UInt16 = 0x23
        static let ref_sup8: UInt16 = 0x24, strx1: UInt16 = 0x25, strx2: UInt16 = 0x26, strx3: UInt16 = 0x27
        static let strx4: UInt16 = 0x28, addrx1: UInt16 = 0x29, addrx2: UInt16 = 0x2a, addrx3: UInt16 = 0x2b
        static let addrx4: UInt16 = 0x2c
        static let GNU_addr_index: UInt16 = 0x1f01, GNU_str_index: UInt16 = 0x1f02
        static let GNU_ref_alt: UInt16 = 0x1f20, GNU_strp_alt: UInt16 = 0x1f21
    }

    // MARK: Unit types (DWARF 5)
    enum UT {
        static let compile: UInt8 = 1, type: UInt8 = 2, partial: UInt8 = 3, skeleton: UInt8 = 4
        static let split_compile: UInt8 = 5, split_type: UInt8 = 6
    }

    // MARK: Line program
    enum LNS {
        static let copy: UInt8 = 1, advance_pc: UInt8 = 2, advance_line: UInt8 = 3, set_file: UInt8 = 4
        static let set_column: UInt8 = 5, negate_stmt: UInt8 = 6, set_basic_block: UInt8 = 7
        static let const_add_pc: UInt8 = 8, fixed_advance_pc: UInt8 = 9, set_prologue_end: UInt8 = 10
        static let set_epilogue_begin: UInt8 = 11, set_isa: UInt8 = 12
    }
    enum LNE { static let end_sequence: UInt8 = 1, set_address: UInt8 = 2, define_file: UInt8 = 3, set_discriminator: UInt8 = 4 }
    enum LNCT { static let path: UInt64 = 1, directory_index: UInt64 = 2, timestamp: UInt64 = 3, size: UInt64 = 4, MD5: UInt64 = 5 }

    // MARK: Range / location list entries (DWARF 5)
    enum RLE {
        static let end_of_list: UInt8 = 0, base_addressx: UInt8 = 1, startx_endx: UInt8 = 2, startx_length: UInt8 = 3
        static let offset_pair: UInt8 = 4, base_address: UInt8 = 5, start_end: UInt8 = 6, start_length: UInt8 = 7
    }
    enum LLE {
        static let end_of_list: UInt8 = 0, base_addressx: UInt8 = 1, startx_endx: UInt8 = 2, startx_length: UInt8 = 3
        static let offset_pair: UInt8 = 4, default_location: UInt8 = 5, base_address: UInt8 = 6, start_end: UInt8 = 7
        static let start_length: UInt8 = 8, GNU_view_pair: UInt8 = 9
    }

    // MARK: Expression opcodes (the subset decoded into simple locations)
    enum OP {
        static let addr: UInt8 = 0x03, const1u: UInt8 = 0x08, plus_uconst: UInt8 = 0x23, lit0: UInt8 = 0x30
        static let reg0: UInt8 = 0x50, reg31: UInt8 = 0x6f, breg0: UInt8 = 0x70, breg31: UInt8 = 0x8f
        static let regx: UInt8 = 0x90, fbreg: UInt8 = 0x91, bregx: UInt8 = 0x92, piece: UInt8 = 0x93
        static let stack_value: UInt8 = 0x9f, call_frame_cfa: UInt8 = 0x9c, implicit_value: UInt8 = 0x9e
        static let addrx: UInt8 = 0xa1, constu: UInt8 = 0x10, consts: UInt8 = 0x11, entry_value: UInt8 = 0xa3
        static let GNU_addr_index: UInt8 = 0xfb, GNU_entry_value: UInt8 = 0xf3
    }

    // MARK: Base type encodings
    static func encodingName(_ e: UInt64) -> String {
        switch e {
        case 0x01: "address"; case 0x02: "boolean"; case 0x03: "complex_float"; case 0x04: "float"
        case 0x05: "signed"; case 0x06: "signed_char"; case 0x07: "unsigned"; case 0x08: "unsigned_char"
        case 0x09: "imaginary_float"; case 0x0a: "packed_decimal"; case 0x0b: "numeric_string"; case 0x0c: "edited"
        case 0x0d: "signed_fixed"; case 0x0e: "unsigned_fixed"; case 0x0f: "decimal_float"; case 0x10: "UTF"
        case 0x11: "UCS"; case 0x12: "ASCII"
        default: String(format: "0x%02x", e)
        }
    }

    // MARK: Languages
    static func languageName(_ l: UInt64) -> String {
        switch l {
        case 0x01: "C89"; case 0x02: "C"; case 0x03: "Ada83"; case 0x04: "C++"; case 0x05: "Cobol74"
        case 0x06: "Cobol85"; case 0x07: "Fortran77"; case 0x08: "Fortran90"; case 0x09: "Pascal83"
        case 0x0a: "Modula2"; case 0x0b: "Java"; case 0x0c: "C99"; case 0x0d: "Ada95"; case 0x0e: "Fortran95"
        case 0x0f: "PLI"; case 0x10: "ObjC"; case 0x11: "ObjC++"; case 0x12: "UPC"; case 0x13: "D"
        case 0x14: "Python"; case 0x15: "OpenCL"; case 0x16: "Go"; case 0x17: "Modula3"; case 0x18: "Haskell"
        case 0x19: "C++03"; case 0x1a: "C++11"; case 0x1b: "OCaml"; case 0x1c: "Rust"; case 0x1d: "C11"
        case 0x1e: "Swift"; case 0x1f: "Julia"; case 0x20: "Dylan"; case 0x21: "C++14"; case 0x22: "Fortran03"
        case 0x23: "Fortran08"; case 0x24: "RenderScript"; case 0x25: "BLISS"; case 0x26: "Kotlin"; case 0x27: "Zig"
        case 0x28: "Crystal"; case 0x2a: "C++17"; case 0x2b: "C++20"; case 0x2c: "C17"; case 0x2d: "Fortran18"
        case 0x2e: "Ada2005"; case 0x2f: "Ada2012"; case 0x30: "HIP"; case 0x31: "Assembly"; case 0x32: "C#"
        case 0x33: "Mojo"; case 0x8001: "Mips_Assembler"; case 0x8e57: "GOOGLE_RenderScript"; case 0xb000: "BORLAND_Delphi"
        default: String(format: "0x%04x", l)
        }
    }
}

/// DWARF register names for the architectures See loads.
enum DWARFRegisters {
    static func name(_ reg: UInt64, architecture: String) -> String? {
        switch architecture {
        case "arm64", "arm64e":
            switch reg {
            case 0...28: return "x\(reg)"
            case 29: return "fp"
            case 30: return "lr"
            case 31: return "sp"
            case 32: return "pc"
            case 64...95: return "v\(reg - 64)"
            default: return nil
            }
        case "x86_64":
            let n = ["rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip"]
            if reg < n.count { return n[Int(reg)] }
            if (17...32).contains(reg) { return "xmm\(reg - 17)" }
            return nil
        case "x86":
            let n = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip"]
            return reg < n.count ? n[Int(reg)] : nil
        case "arm":
            switch reg {
            case 0...12: return "r\(reg)"
            case 13: return "sp"
            case 14: return "lr"
            case 15: return "pc"
            case 256...287: return "d\(reg - 256)"
            default: return nil
            }
        default:
            return nil
        }
    }
}
