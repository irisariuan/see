import Foundation

/// Rule sets that ship with See (`yara_scan` with `bundled`, `see yara --bundled`). Each set is
/// one namespace. They are identification hints, not malware verdicts. See docs/yara.md.
public enum YARABundledRules {
    public struct RuleSet: Sendable, Identifiable {
        public var id: String { name }
        public var name: String
        public var summary: String
        public var source: String
    }

    public static let sets: [RuleSet] = [
        RuleSet(name: "packers", summary: "Executable packers and protectors (UPX, ASPack, MPRESS, Themida, VMProtect, PECompact, …) and high entropy", source: packers),
        RuleSet(name: "compilers", summary: "Compilers, languages and installers (MSVC, GCC, Clang, Go, Rust, Delphi, .NET, Nim, PyInstaller, NSIS, …)", source: compilers),
        RuleSet(name: "crypto", summary: "Crypto library and API usage (OpenSSL, mbed TLS, libsodium, Windows CryptoAPI/CNG, CommonCrypto)", source: crypto),
    ]

    public static func set(_ name: String) -> RuleSet? { sets.first { $0.name == name } }

    /// Compile some bundled sets (all of them when `names` is empty).
    public static func sources(_ names: [String]) throws(YARAError) -> [(namespace: String, source: String)] {
        let chosen = names.isEmpty || names.contains("all") ? sets.map(\.name) : names
        return try chosen.map { n throws(YARAError) in
            guard let s = set(n) else { throw YARAError("unknown bundled rule set '\(n)' (have: \(sets.map(\.name).joined(separator: ", ")))") }
            return (s.name, s.source)
        }
    }

    static let packers = #"""
    import "pe"
    import "math"

    rule UPX : packer
    {
        meta:
            description = "UPX packed executable (PE, ELF or Mach-O)"
        strings:
            $upx0 = "UPX0" ascii
            $upx1 = "UPX1" ascii
            $magic = "UPX!" ascii
            $info = "$Info: This file is packed with the UPX executable packer" ascii
            $id = "$Id: UPX " ascii
        condition:
            ($upx0 and $upx1) or ($magic and filesize < 64MB) or $info or $id
    }

    rule ASPack : packer
    {
        meta:
            description = "ASPack packed PE"
        strings:
            $s = ".aspack" ascii
            $a = ".adata" ascii
        condition:
            for any i in (0..pe.number_of_sections - 1) : (pe.sections[i].name == ".aspack") or ($s and $a)
    }

    rule MPRESS : packer
    {
        meta:
            description = "MPRESS packed PE"
        condition:
            for any i in (0..pe.number_of_sections - 1) : (pe.sections[i].name == ".MPRESS1" or pe.sections[i].name == ".MPRESS2")
    }

    rule Themida_WinLicense : protector
    {
        meta:
            description = "Themida / WinLicense protected PE"
        strings:
            $t = ".themida" ascii
            $w = ".winlice" ascii
        condition:
            for any i in (0..pe.number_of_sections - 1) : (pe.sections[i].name == ".themida" or pe.sections[i].name == ".winlice")
            or (pe.is_pe == 1 and ($t in (0..4096) or $w in (0..4096)))
    }

    rule VMProtect : protector
    {
        meta:
            description = "VMProtect protected PE"
        condition:
            for any i in (0..pe.number_of_sections - 1) : (pe.sections[i].name startswith ".vmp")
    }

    rule PECompact : packer
    {
        meta:
            description = "PECompact packed PE"
        strings:
            $a = "PEC2" ascii
            $b = "PECompact2" ascii
        condition:
            pe.is_pe == 1 and ($a in (0..1024) or $b)
    }

    rule Petite : packer
    {
        meta:
            description = "Petite packed PE"
        condition:
            for any i in (0..pe.number_of_sections - 1) : (pe.sections[i].name == ".petite")
    }

    rule NsPack : packer
    {
        meta:
            description = "NsPack packed PE"
        condition:
            for any i in (0..pe.number_of_sections - 1) : (pe.sections[i].name == ".nsp0" or pe.sections[i].name == ".nsp1" or pe.sections[i].name == "nsp0")
    }

    rule Enigma : protector
    {
        meta:
            description = "Enigma Protector"
        condition:
            for any i in (0..pe.number_of_sections - 1) : (pe.sections[i].name == ".enigma1" or pe.sections[i].name == ".enigma2")
    }

    rule MEW : packer
    {
        meta:
            description = "MEW packed PE"
        strings:
            $mew = "MEW" ascii
        condition:
            pe.is_pe == 1 and $mew in (0..0x200) and pe.number_of_sections == 2
    }

    rule kkrunchy : packer
    {
        meta:
            description = "kkrunchy packed PE (demoscene packer)"
        strings:
            $k = "kkrunchy" ascii nocase
        condition:
            pe.is_pe == 1 and $k
    }

    rule Obsidium : protector
    {
        meta:
            description = "Obsidium protected PE"
        strings:
            $o = "Obsidium" ascii
        condition:
            pe.is_pe == 1 and $o
    }

    rule FSG : packer
    {
        meta:
            description = "FSG packed PE (entry stub)"
        strings:
            $ep = { 87 25 ?? ?? ?? ?? 61 94 55 A4 B6 80 FF 13 }
        condition:
            pe.is_pe == 1 and $ep at pe.entry_point
    }

    rule High_Entropy_Executable : packer
    {
        meta:
            description = "Whole file entropy above 7.2 bits/byte (compressed or encrypted payload)"
        condition:
            filesize > 4KB and math.entropy(0, filesize) > 7.2
    }
    """#

    static let compilers = #"""
    import "pe"

    rule MSVC_Rich_Header : compiler
    {
        meta:
            description = "Linked with the Microsoft linker (Rich header present)"
        strings:
            $rich = "Rich" ascii
        condition:
            uint16(0) == 0x5A4D and $rich in (0x80..uint32(0x3C))
    }

    rule MSVC_Runtime : compiler
    {
        meta:
            description = "Microsoft Visual C++ runtime"
        strings:
            $a = /MSVCP[0-9]{2,3}D?\.dll/ nocase
            $b = /VCRUNTIME[0-9]{3}D?\.dll/ nocase
            $c = "Microsoft Visual C++ Runtime Library" ascii wide
            $d = "__CxxFrameHandler" ascii
        condition:
            any of them
    }

    rule GCC : compiler
    {
        meta:
            description = "Built with GCC"
        strings:
            $a = "GCC: (" ascii
        condition:
            $a
    }

    rule Clang : compiler
    {
        meta:
            description = "Built with Clang / LLVM"
        strings:
            $a = "clang version " ascii
            $b = "Apple clang version" ascii
            $c = "Apple LLVM version" ascii
        condition:
            any of them
    }

    rule MinGW : compiler
    {
        meta:
            description = "MinGW / MinGW-w64 runtime"
        strings:
            $a = "Mingw-w64 runtime failure" ascii
            $b = "Mingw runtime failure" ascii
            $c = "libgcc_s_dw2-1.dll" ascii
        condition:
            any of them
    }

    rule Go : language
    {
        meta:
            description = "Go binary"
        strings:
            $buildid = "Go build ID: \"" ascii
            $buildinf = { FF 20 47 6F 20 62 75 69 6C 64 69 6E 66 3A }
            $runtime = "runtime.morestack" ascii
            $gopclntab = "gopclntab" ascii
        condition:
            $buildid or $buildinf or ($runtime and $gopclntab)
    }

    rule Rust : language
    {
        meta:
            description = "Rust binary"
        strings:
            $a = "/rustc/" ascii
            $b = "called `Option::unwrap()` on a `None` value" ascii
            $c = "RUST_BACKTRACE" ascii
            $d = ".cargo/registry" ascii
        condition:
            2 of them
    }

    rule Swift : language
    {
        meta:
            description = "Swift code"
        strings:
            $a = "swift_retain" ascii
            $b = "__swift5_" ascii
            $c = "libswiftCore" ascii
        condition:
            2 of them
    }

    rule Nim : language
    {
        meta:
            description = "Nim binary"
        strings:
            $a = "fatal.nim" ascii
            $b = "@nim" ascii
            $c = "NimMain" ascii
            $d = "system.nim" ascii
        condition:
            2 of them
    }

    rule Delphi : compiler
    {
        meta:
            description = "Borland / Embarcadero Delphi"
        strings:
            $a = "SOFTWARE\\Borland\\Delphi\\RTL" ascii wide
            $b = "Borland" ascii
            $c = "FastMM Borland Edition" ascii
            $d = "TObject" ascii
            $e = "Embarcadero" ascii
        condition:
            pe.is_pe == 1 and ($a or $c or ($d and ($b or $e)))
    }

    rule DotNet : language
    {
        meta:
            description = ".NET assembly (CLR header and mscoree import)"
        strings:
            $a = "mscoree.dll" ascii nocase
            $b = "_CorExeMain" ascii
            $c = "_CorDllMain" ascii
            $bsjb = "BSJB" ascii
        condition:
            uint16(0) == 0x5A4D and $a and ($b or $c) and $bsjb
    }

    rule Visual_Basic_6 : compiler
    {
        meta:
            description = "Visual Basic 5/6 runtime"
        strings:
            $a = "MSVBVM60.DLL" ascii nocase
            $b = "MSVBVM50.DLL" ascii nocase
        condition:
            pe.is_pe == 1 and any of them
    }

    rule PyInstaller : packager
    {
        meta:
            description = "PyInstaller bundle"
        strings:
            $magic = { 4D 45 49 0C 0B 0A 0B 0E }
            $a = "PyInstaller" ascii
            $b = "_MEIPASS" ascii
        condition:
            $magic or ($a and $b)
    }

    rule AutoIt : packager
    {
        meta:
            description = "Compiled AutoIt script"
        strings:
            $a = "AU3!EA06" ascii
            $b = "AutoIt v3" ascii wide
        condition:
            any of them
    }

    rule NSIS_Installer : installer
    {
        meta:
            description = "Nullsoft Scriptable Install System installer"
        strings:
            $a = "Nullsoft Install System" ascii wide
            $b = "NullsoftInst" ascii
        condition:
            any of them
    }

    rule Inno_Setup : installer
    {
        meta:
            description = "Inno Setup installer"
        strings:
            $a = "Inno Setup Setup Data" ascii
            $b = "Inno Setup Messages" ascii
            $c = "JR.Inno.Setup" ascii
        condition:
            any of them
    }

    rule Electron : framework
    {
        meta:
            description = "Electron application"
        strings:
            $a = "electron.asar" ascii
            $b = "ELECTRON_RUN_AS_NODE" ascii
        condition:
            any of them
    }
    """#

    static let crypto = #"""
    import "pe"

    rule OpenSSL : crypto
    {
        meta:
            description = "OpenSSL / LibreSSL / BoringSSL library code"
        strings:
            $a = /OpenSSL [0-9]\.[0-9]+\.[0-9]+/ ascii
            $b = "LibreSSL" ascii
            $c = "BoringSSL" ascii
            $d = "crypto/evp/" ascii
            $e = "ssl/statem/" ascii
        condition:
            any of them
    }

    rule mbedTLS : crypto
    {
        meta:
            description = "mbed TLS / PolarSSL"
        strings:
            $a = "mbedtls" ascii
            $b = "PolarSSL" ascii
            $c = "MBEDTLS_ERR_" ascii
        condition:
            any of them
    }

    rule libsodium : crypto
    {
        meta:
            description = "libsodium"
        strings:
            $a = "sodium_init" ascii
            $b = "crypto_secretbox_xsalsa20poly1305" ascii
            $c = "libsodium" ascii
        condition:
            any of them
    }

    rule Windows_CryptoAPI : crypto
    {
        meta:
            description = "Imports Windows CryptoAPI or CNG encryption functions"
        condition:
            pe.imports("advapi32.dll", "CryptEncrypt") or pe.imports("advapi32.dll", "CryptDecrypt")
            or pe.imports("advapi32.dll", "CryptGenKey") or pe.imports("advapi32.dll", "CryptAcquireContextW")
            or pe.imports("advapi32.dll", "CryptAcquireContextA")
            or pe.imports("bcrypt.dll", "BCryptEncrypt") or pe.imports("bcrypt.dll", "BCryptDecrypt")
            or pe.imports("bcrypt.dll", "BCryptOpenAlgorithmProvider")
    }

    rule CommonCrypto : crypto
    {
        meta:
            description = "Apple CommonCrypto / CryptoKit usage"
        strings:
            $a = "CCCrypt" ascii
            $b = "CCCryptorCreate" ascii
            $c = "SecKeyCreateEncryptedData" ascii
            $d = "CryptoKit" ascii
        condition:
            any of them
    }

    rule Crypto_Algorithm_Names : crypto
    {
        meta:
            description = "Several cipher names in strings (cipher suites, algorithm tables)"
        strings:
            $a = "AES-256-GCM" ascii nocase
            $b = "ChaCha20-Poly1305" ascii nocase
            $c = "aes-128-cbc" ascii nocase
            $d = "TLS_AES_128_GCM_SHA256" ascii
            $e = "ECDHE-RSA" ascii
        condition:
            2 of them
    }
    """#
}
