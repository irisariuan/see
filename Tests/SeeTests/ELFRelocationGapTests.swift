import Testing
import Foundation
@testable import SeeCore
@testable import SeeLoaders
@testable import SeeSleigh
@testable import SeeAnalysis

/// ET_REL GOT-relative, rare and TLS relocation types for x86-64, i386, AArch64 and ARM,
/// indirect `blx rN` mode switches, and Android `DT_ANDROID_RELR`.
@Suite(.serialized) struct ELFRelocationGapTests {
    typealias Fx = ELFObjectFixture
    static let tdata: (name: String, bytes: [UInt8], relocs: [Fx.Reloc]) = (".tdata", [1, 2, 3, 4, 5, 6, 7, 8], [])

    func u32(_ img: LoadedImage, _ a: Address) -> UInt32? { img.readInteger(UInt32.self, at: a) }
    func bytes(_ img: LoadedImage, _ a: Address, _ n: Int) -> [UInt8] { img.bytes(at: a, count: n).map(Array.init) ?? [] }

    @Test func i386GOTAndTLS() throws {
        var o = Fx(arch: .i386)
        o.text = [0x81, 0xc3, 2, 0, 0, 0,                 // 0x00 add ebx, _GLOBAL_OFFSET_TABLE_ (GOTPC, A = 2 in place)
                  0x8b, 0x83, 0, 0, 0, 0,                 // 0x06 mov eax, [ebx+counter@GOTOFF]
                  0x8b, 0x8b, 0, 0, 0, 0,                 // 0x0c mov ecx, [ebx+ext_var@GOT] (GOT32X)
                  0x8d, 0x04, 0x1d, 0, 0, 0, 0,           // 0x12 lea eax, tv@tlsgd(,ebx,1)
                  0xe8, 0xfc, 0xff, 0xff, 0xff,           // 0x19 call ___tls_get_addr
                  0x8b, 0x83, 0, 0, 0, 0,                 // 0x1e mov eax, [ebx+tv@gotntpoff]
                  0xc3]
        o.data = Enc.le32(7)
        o.extra = [Self.tdata]
        o.extraFlags = [".tdata": 0x403]
        o.symbols = [
            .init(name: "f", section: ".text", value: 0, size: 0x25),
            .init(name: "counter", section: ".data", value: 0, size: 4, type: 1),
            .init(name: "tv", section: ".tdata", value: 4, size: 4, type: 6),
            .init(name: "_GLOBAL_OFFSET_TABLE_", section: nil),
            .init(name: "ext_var", section: nil),
            .init(name: "___tls_get_addr", section: nil),
        ]
        o.textRelocs = [
            .init(offset: 0x02, type: 10, symbol: "_GLOBAL_OFFSET_TABLE_"),
            .init(offset: 0x08, type: 9, symbol: "counter"),
            .init(offset: 0x0e, type: 43, symbol: "ext_var"),
            .init(offset: 0x15, type: 18, symbol: "tv"),
            .init(offset: 0x1a, type: 4, symbol: "___tls_get_addr"),
            .init(offset: 0x20, type: 16, symbol: "tv"),
        ]
        let img = try o.load("got-i386.o")
        let layout = try #require(img.objectLayout)
        let got = try #require(layout.gotBase)
        let text = try #require(img.sections.first { $0.name == ".text" }).address
        let counter = try #require(img.symbols.first { $0.name == "counter" }).address
        let ext = try #require(layout.externalAddress["ext_var"])
        let slot = try #require(layout.gotAddress[ext])
        #expect(!img.imports.contains { $0.name == "_GLOBAL_OFFSET_TABLE_" })
        #expect(u32(img, text + 2) == UInt32(truncatingIfNeeded: got &+ 2 &- (text + 2)))
        #expect(u32(img, text + 8) == UInt32(truncatingIfNeeded: counter &- got))
        #expect(u32(img, text + 0x0e) == UInt32(truncatingIfNeeded: slot &- got))
        #expect(img.boundImport(at: slot) == "ext_var")
        // TLS block: 8 bytes, tv at 4 → TP offset −4 (variant II); GD relaxed to
        // movl %gs:0,%eax; subl $4,%eax and the call left alone.
        #expect(bytes(img, text + 0x12, 12) == [0x65, 0xa1, 0, 0, 0, 0, 0x81, 0xe8, 4, 0, 0, 0])
        // GOTIE relaxed to movl $-4, %eax.
        #expect(bytes(img, text + 0x1e, 6) == [0xc7, 0xc0, 0xfc, 0xff, 0xff, 0xff])
    }

    @Test func x86_64GOTOriginAndTLS() throws {
        var o = Fx(arch: .x86_64)
        o.text = [0x66, 0x48, 0x8d, 0x3d, 0, 0, 0, 0, 0x66, 0x66, 0x48, 0xe8, 0, 0, 0, 0, // 0x00 GD
                  0x48, 0x8d, 0x3d, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0,                       // 0x10 LD
                  0x48, 0x8b, 0x80, 0, 0, 0, 0,                                         // 0x1c mov rax, [rax+tv@dtpoff]
                  0x48, 0x8d, 0x05, 0, 0, 0, 0,                                         // 0x23 lea rax, tv@tlsdesc(%rip)
                  0xff, 0x10,                                                           // 0x2a call *(%rax)
                  0x48, 0x8d, 0x05, 0, 0, 0, 0,                                         // 0x2c lea rax, [rip+_GLOBAL_OFFSET_TABLE_]
                  0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0,                                   // 0x33 movabs rax, counter@GOTOFF
                  0x66, 0xb8, 0, 0,                                                     // 0x3d mov ax, imm16 (R_X86_64_16)
                  0xc3]
        o.data = Enc.le32(7) + Enc.le32(0)
        o.extra = [Self.tdata]
        o.extraFlags = [".tdata": 0x403]
        o.symbols = [
            .init(name: "f", section: ".text", value: 0, size: 0x42),
            .init(name: "counter", section: ".data", value: 0, size: 4, type: 1),
            .init(name: "tv", section: ".tdata", value: 4, size: 4, type: 6),
            .init(name: "_GLOBAL_OFFSET_TABLE_", section: nil),
            .init(name: "__tls_get_addr", section: nil),
        ]
        o.textRelocs = [
            .init(offset: 0x04, type: 19, symbol: "tv", addend: -4),
            .init(offset: 0x0c, type: 4, symbol: "__tls_get_addr", addend: -4),
            .init(offset: 0x13, type: 20, symbol: "tv", addend: -4),
            .init(offset: 0x18, type: 4, symbol: "__tls_get_addr", addend: -4),
            .init(offset: 0x1f, type: 21, symbol: "tv"),
            .init(offset: 0x26, type: 34, symbol: "tv", addend: -4),
            .init(offset: 0x2a, type: 35, symbol: "tv"),
            .init(offset: 0x2f, type: 26, symbol: "_GLOBAL_OFFSET_TABLE_", addend: -4),
            .init(offset: 0x35, type: 25, symbol: "counter"),
            .init(offset: 0x3f, type: 12, symbol: "counter", addend: 0),
        ]
        let img = try o.load("got-x64.o")
        let layout = try #require(img.objectLayout)
        let got = try #require(layout.gotBase)
        let text = try #require(img.sections.first { $0.name == ".text" }).address
        let counter = try #require(img.symbols.first { $0.name == "counter" }).address
        // GD → movq %fs:0,%rax; leaq -4(%rax),%rax (the call's PLT32 is not applied over it).
        #expect(bytes(img, text, 16) == [0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, 0x48, 0x8d, 0x80, 0xfc, 0xff, 0xff, 0xff])
        // LD → padded movq %fs:0,%rax; the DTPOFF32 that follows becomes a TP offset.
        #expect(bytes(img, text + 0x10, 12) == [0x66, 0x66, 0x66, 0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0])
        #expect(img.readInteger(Int32.self, at: text + 0x1f) == -4)
        // TLSDESC → movq $-4,%rax; xchg %ax,%ax.
        #expect(bytes(img, text + 0x23, 9) == [0x48, 0xc7, 0xc0, 0xfc, 0xff, 0xff, 0xff, 0x66, 0x90])
        // GOTPC32 (rip-relative to the GOT) and GOTOFF64.
        #expect(img.readInteger(Int32.self, at: text + 0x2f).map { Int64(text + 0x33) + Int64($0) } == Int64(got))
        #expect(img.readInteger(UInt64.self, at: text + 0x35) == counter &- got)
        #expect(img.readInteger(UInt16.self, at: text + 0x3f) == UInt16(truncatingIfNeeded: counter))
    }

    @Test func aarch64MOVWGOTAndTLS() throws {
        var o = Fx(arch: .aarch64)
        o.text = Enc.words([0xd2e0_0000,   // 0x00 movz x0, #:abs_g3:counter
                            0xf2c0_0000,   // 0x04 movk x0, #:abs_g2_nc:
                            0xf2a0_0000,   // 0x08 movk x0, #:abs_g1_nc:
                            0xf280_0000,   // 0x0c movk x0, #:abs_g0_nc:
                            0xd280_0001,   // 0x10 movz x1, #:prel_g0:f (negative → movn)
                            0x5800_0002,   // 0x14 ldr x2, :got:ext_var (literal)
                            0x9000_0003,   // 0x18 adrp x3, :gottprel:tv
                            0xf940_0063,   // 0x1c ldr x3, [x3, #:gottprel_lo12:tv]
                            0x9000_0000,   // 0x20 adrp x0, :tlsdesc:tv
                            0xf940_0001,   // 0x24 ldr x1, [x0, #:tlsdesc_lo12:tv]
                            0x9100_0000,   // 0x28 add x0, x0, #:tlsdesc_lo12:tv
                            0xd63f_0020,   // 0x2c blr x1
                            0xd65f_03c0])  // 0x30 ret
        o.data = Enc.le32(7) + Enc.le32(0)
        o.extra = [Self.tdata]
        o.extraFlags = [".tdata": 0x403]
        o.symbols = [
            .init(name: "f", section: ".text", value: 0, size: 0x34),
            .init(name: "counter", section: ".data", value: 0, size: 4, type: 1),
            .init(name: "tv", section: ".tdata", value: 4, size: 4, type: 6),
            .init(name: "ext_var", section: nil),
        ]
        o.textRelocs = [
            .init(offset: 0x00, type: 269, symbol: "counter"),
            .init(offset: 0x04, type: 268, symbol: "counter"),
            .init(offset: 0x08, type: 266, symbol: "counter"),
            .init(offset: 0x0c, type: 264, symbol: "counter"),
            .init(offset: 0x10, type: 287, symbol: "f"),
            .init(offset: 0x14, type: 309, symbol: "ext_var"),
            .init(offset: 0x18, type: 541, symbol: "tv"),
            .init(offset: 0x1c, type: 542, symbol: "tv"),
            .init(offset: 0x20, type: 562, symbol: "tv"),
            .init(offset: 0x24, type: 563, symbol: "tv"),
            .init(offset: 0x28, type: 564, symbol: "tv"),
            .init(offset: 0x2c, type: 569, symbol: "tv"),
        ]
        let img = try o.load("got-a64.o")
        let layout = try #require(img.objectLayout)
        let text = try #require(img.sections.first { $0.name == ".text" }).address
        let counter = try #require(img.symbols.first { $0.name == "counter" }).address
        var composed: UInt64 = 0
        for (k, shift) in [(0, 48), (1, 32), (2, 16), (3, 0)] {
            let insn = try #require(u32(img, text + UInt64(4 * k)))
            composed |= UInt64((insn >> 5) & 0xffff) << UInt64(shift)
        }
        #expect(composed == counter)
        // f − 0x10 = −16 → movn x1, #15.
        #expect(u32(img, text + 0x10) == 0x9280_01e1)
        // ldr literal reaches the GOT slot of ext_var, which binds it.
        let extVar = try #require(layout.externalAddress["ext_var"])
        let slot = try #require(layout.gotAddress[extVar])
        let ldr = try #require(u32(img, text + 0x14))
        #expect(text + 0x14 + UInt64((ldr >> 5) & 0x7ffff) * 4 == slot)
        #expect(img.boundImport(at: slot) == "ext_var")
        // TP offset (variant I, 16-byte TCB): 16 + 4 = 20. IE → movz/movk x3; TLSDESC → movz/movk x0; nop; nop.
        #expect(u32(img, text + 0x18) == 0xd2a0_0003)
        #expect(u32(img, text + 0x1c) == 0xf280_0283)
        #expect(u32(img, text + 0x20) == 0xd2a0_0000)
        #expect(u32(img, text + 0x24) == 0xf280_0280)
        #expect(u32(img, text + 0x28) == 0xd503_201f && u32(img, text + 0x2c) == 0xd503_201f)
    }

    @Test func armGOTRelocations() throws {
        var o = Fx(arch: .arm)
        o.text = Enc.words([0xe12f_ff1e]) // bx lr
        o.data = Enc.words([0, 0, 0, 0, 7])
        o.symbols = [
            .init(name: "$a", section: ".text", value: 0, type: 0, global: false),
            .init(name: "f", section: ".text", value: 0, size: 4),
            .init(name: "counter", section: ".data", value: 16, size: 4, type: 1),
            .init(name: "_GLOBAL_OFFSET_TABLE_", section: nil),
            .init(name: "ext_fn", section: nil),
        ]
        o.dataRelocs = [
            .init(offset: 0, type: 96, symbol: "ext_fn"),                  // GOT_PREL
            .init(offset: 4, type: 26, symbol: "counter"),                 // GOT_BREL
            .init(offset: 8, type: 24, symbol: "counter"),                 // GOTOFF32
            .init(offset: 12, type: 25, symbol: "_GLOBAL_OFFSET_TABLE_"),  // BASE_PREL
        ]
        let img = try o.load("got-arm.o")
        let layout = try #require(img.objectLayout)
        let got = try #require(layout.gotBase)
        let data = try #require(img.sections.first { $0.name == ".data" }).address
        let counter = data + 16
        let extFn = try #require(layout.externalAddress["ext_fn"])
        let extSlot = try #require(layout.gotAddress[extFn])
        let counterSlot = try #require(layout.gotAddress[counter])
        #expect(u32(img, data) == UInt32(truncatingIfNeeded: extSlot &- data))
        #expect(u32(img, data + 4) == UInt32(truncatingIfNeeded: counterSlot &- got))
        #expect(u32(img, data + 8) == UInt32(truncatingIfNeeded: counter &- got))
        #expect(u32(img, data + 12) == UInt32(truncatingIfNeeded: got &- (data + 12)))
        #expect(img.boundImport(at: extSlot) == "ext_fn")
        #expect(img.fixups[counterSlot] == .rebase(target: counter))
    }

    /// `ldr r3, =thumb+1; blx r3` in ARM code: the target sits in an ARM range (no symbol, no
    /// mapping symbol) and is switched to Thumb by tracking r3.
    @Test func armIndirectBLXSwitchesMode() throws {
        var o = Fx(arch: .arm)
        o.text = Enc.words([0xe92d_4800,   // 0x00 push {r11, lr}
                            0xe59f_3004,   // 0x04 ldr r3, [pc, #4] → 0x10
                            0xe12f_ff33,   // 0x08 blx r3
                            0xe8bd_8800,   // 0x0c pop {r11, pc}
                            0x15])         // 0x10 .word .text + 0x15 (R_ARM_ABS32, A in place)
        o.text += [0x07, 0x20, 0x70, 0x47] // 0x14 movs r0, #7; bx lr
        o.symbols = [
            .init(name: "$a", section: ".text", value: 0, type: 0, global: false),
            .init(name: "$d", section: ".text", value: 0x10, type: 0, global: false),
            .init(name: "arm_fn", section: ".text", value: 0, size: 0x10),
        ]
        o.textRelocs = [.init(offset: 0x10, type: 2, symbol: ".text")]
        let img = try o.load("blx-reg.o")
        let text = try #require(img.sections.first { $0.name == ".text" }).address
        #expect(u32(img, text + 0x10).map(Address.init) == text + 0x15)
        #expect(img.processorContext.value("TMode", at: text + 0x14) == 0)
        let p = ELFTests.analysed(img)
        let hidden = text + 0x14
        #expect(img.processorContext.value("TMode", at: hidden) == 1)
        let fn = try #require(p.function(at: hidden))
        #expect(fn.blocks.first?.lengths == [2, 2], "\(fn.blocks)")
    }

    @Test func androidRELR() throws {
        var e = MiniELF()
        e.sections = [.init(name: ".text", type: 1, flags: 6, align: 16, data: [0xc3]),
                      .init(name: ".data", type: 1, flags: 3, data: []),
                      .init(name: ".relr.dyn", type: 0x6fff_ff00, flags: 2, entsize: 8, data: []),
                      .init(name: ".dynamic", type: 6, flags: 3, entsize: 16, data: [])]
        let text = e.addr(".text"), data = e.addr(".data")
        var d = Bytes()
        for k in 0..<3 { d.u64(text + UInt64(k)) }
        e.sections[1].data = d.b
        var relr = Bytes(); relr.u64(data); relr.u64(0b111) // data, then a bitmap for data+8, data+16
        e.sections[2].data = relr.b
        var dyn = Bytes()
        for (t, v) in [(Int64(0x6fff_e000), e.addr(".relr.dyn")), (0x6fff_e001, UInt64(relr.count)), (0x6fff_e003, 8), (0, 0)] {
            dyn.u64(UInt64(bitPattern: t)); dyn.u64(v)
        }
        e.sections[3].data = dyn.b
        e.entry = text
        let img = try Loader.load(url: try GapFx.write("android-relr.elf", e.build()))
        #expect(img.fixups[data] == .rebase(target: text))
        #expect(img.fixups[data + 8] == .rebase(target: text + 1))
        #expect(img.fixups[data + 16] == .rebase(target: text + 2))
    }
}
