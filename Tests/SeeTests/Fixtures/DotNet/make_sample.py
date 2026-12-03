#!/usr/bin/env python3
"""Builds SeeSample.dll, a minimal .NET assembly (PE32, ILONLY) used by DotNetTests.

No C# compiler ships with macOS, so the assembly is laid out by hand from ECMA-335:
CLI header, metadata root, #~/#Strings/#US/#Blob/#GUID streams and method bodies.
It is the IL a compiler would emit for:

    namespace Sample {
        public class Greeter {
            int count;
            public string Greet(string name) {          // fat header, locals, try/catch
                count = count + 1;
                string s = "Hello, " + name;
                try { new List<int>().Add(42); }
                catch (Exception e) { s = e.Message; }
                return s;
            }
            public static void Main() =>                 // entry point, tiny header
                Console.WriteLine(new Greeter().Greet("World"));
            [DllImport("user32.dll")]
            public static extern int MessageBoxW(nint h, string text, string caption, uint type);
            public class Inner {
                public static int Twice(int x) => x switch { 0 => 0, 1 => 2, _ => x * 2 };
            }
        }

        [Serializable]
        public class Counter<T> where T : class, IDisposable, new() {
            int total;
            public int Total { get => total; set => total = value; }
            public event EventHandler Changed;               // add/remove bodies are just `ret`
            [Obsolete("use Sum2", true, DiagnosticId = "SEE001")]
            public static int Sum(int n) {                   // for loop, if/else
                int s = 0;
                for (int i = 0; i < n; i++) { if (i % 2 == 0) s += i; else s -= 1; }
                return s;
            }
            public static int Digits(int n) {                // do-while
                int c = 0;
                do { c++; n /= 10; } while (n != 0);
                return c;
            }
            public void Run() {                              // try/finally, while + break, properties
                try { while (Total < 10) { Total = Total + 1; if (Total == 5) break; } }
                finally { Console.WriteLine("done"); }
            }
        }
    }
    [assembly: AssemblyTitle("See sample")]
    // Manifest resources: Sample.Data.txt (embedded, public), Other.resources (in System.Runtime).

Usage: make_sample.py OUTPUT.dll [--enc] [--pdb OUTPUT.pdb] [--embed-pdb]

  --enc        uncompressed `#-` table stream with FieldPtr/MethodPtr: the Field and MethodDef
               rows are stored in reverse order and the Ptr tables give the logical order
               (SeeSampleEnc.dll).
  --pdb FILE   also write a standalone Portable PDB (document, sequence points for Greet and
               Sum, local scopes naming `s`, `e`, `i`) (SeeSamplePdb.dll + SeeSamplePdb.pdb).
  --embed-pdb  embed the same Portable PDB in the image (debug directory entry 17, MPDB +
               DEFLATE) (SeeSampleEmbedded.dll).
  --extras     add Constant, FieldMarshal, DeclSecurity, File and ExportedType rows and a
               custom attribute `[Lib.Mode(Lib.Mode.B, 7)]` whose enum lives in SeeSampleLib.dll
               and is `short`-backed (SeeSampleExtras.dll).
  --lib        name the assembly SeeSampleLib and add `enum Lib.Mode : short` (SeeSampleLib.dll).
"""
import struct
import sys
import zlib

ENC = "--enc" in sys.argv
EMBED_PDB = "--embed-pdb" in sys.argv
EXTRAS = "--extras" in sys.argv
LIB = "--lib" in sys.argv
PDB_OUT = sys.argv[sys.argv.index("--pdb") + 1] if "--pdb" in sys.argv else None


def u8(v): return struct.pack("<B", v)
def u16(v): return struct.pack("<H", v)
def u32(v): return struct.pack("<I", v)


def compressed(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return bytes([0x80 | (n >> 8), n & 0xFF])
    return bytes([0xC0 | (n >> 24), (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])


def align(b, n):
    return b + b"\0" * (-len(b) % n)


class Heap:
    def __init__(self, first=b"\0"):
        self.data = bytearray(first)
        self.seen = {}

    def add(self, key, encoded):
        if key in self.seen:
            return self.seen[key]
        off = len(self.data)
        self.data += encoded
        self.seen[key] = off
        return off


strings = Heap()
blobs = Heap()
us = Heap()


def s(text):
    return 0 if text == "" else strings.add(text, text.encode() + b"\0")


def blob(b):
    return 0 if not b else blobs.add(b, compressed(len(b)) + b)


def userstring(text):
    raw = text.encode("utf-16-le")
    special = any(ord(c) >= 0x7F or ord(c) in range(1, 9) or ord(c) in range(0x0E, 0x20) or c in "'-" for c in text)
    return us.add(text, compressed(len(raw) + 1) + raw + bytes([1 if special else 0]))


MVID = bytes(range(0x10, 0x20))
US_HELLO = userstring("Hello, ")
US_WORLD = userstring("World")
US_UNUSED = userstring("café ✓")
US_DONE = userstring("done")

# Tokens
TR_OBJECT, TR_CONSOLE, TR_STRING, TR_EXCEPTION, TR_LIST = 1, 2, 3, 4, 5
TR_EVENTHANDLER, TR_IDISPOSABLE, TR_OBSOLETE, TR_SERIALIZABLE, TR_TITLE = 6, 7, 8, 9, 10
MR_OBJ_CTOR, MR_WRITELINE, MR_CONCAT, MR_LIST_CTOR, MR_LIST_ADD, MR_GET_MESSAGE = 1, 2, 3, 4, 5, 6
MR_OBSOLETE_CTOR, MR_SERIALIZABLE_CTOR, MR_TITLE_CTOR = 7, 8, 9
FIELD_COUNT = 0x04000000 | (3 - 1 if "--enc" in sys.argv else 1)
FIELD_TOTAL = 0x04000000 | (3 - 2 if "--enc" in sys.argv else 2)
MD_CTOR, MD_GREET, MD_MAIN, MD_MSGBOX, MD_TWICE = 1, 2, 3, 4, 5
MD_GET_TOTAL, MD_SET_TOTAL, MD_ADD_CHANGED, MD_REMOVE_CHANGED, MD_SUM, MD_DIGITS, MD_RUN = 6, 7, 8, 9, 10, 11, 12


def md(row):
    """Physical MethodDef row of logical method `row` (reversed with --enc)."""
    return 13 - row if ENC else row


def fd(row):
    """Physical Field row of logical field `row` (reversed with --enc)."""
    return 3 - row if ENC else row


def tok(table, row):
    if table == 0x06:
        row = md(row)
    return u32((table << 24) | row)


# --- Method bodies (RVA assigned below) ---
ctor_il = b"\x02" + b"\x28" + tok(0x0A, MR_OBJ_CTOR) + b"\x2A"
ctor_body = bytes([(len(ctor_il) << 2) | 2]) + ctor_il

greet_il = (
    b"\x02"                                         # 0000 ldarg.0
    + b"\x02"                                       # 0001 ldarg.0
    + b"\x7B" + u32(FIELD_COUNT)                    # 0002 ldfld count
    + b"\x17"                                       # 0007 ldc.i4.1
    + b"\x58"                                       # 0008 add
    + b"\x7D" + u32(FIELD_COUNT)                    # 0009 stfld count
    + b"\x72" + u32(0x70000000 | US_HELLO)          # 000E ldstr "Hello, "
    + b"\x03"                                       # 0013 ldarg.1
    + b"\x28" + tok(0x0A, MR_CONCAT)                # 0014 call String::Concat
    + b"\x0A"                                       # 0019 stloc.0
    + b"\x73" + tok(0x0A, MR_LIST_CTOR)             # 001A newobj List<int>::.ctor   (try)
    + b"\x1F\x2A"                                   # 001F ldc.i4.s 42
    + b"\x6F" + tok(0x0A, MR_LIST_ADD)              # 0021 callvirt List<int>::Add
    + b"\xDE\x0A"                                   # 0026 leave.s IL_0032
    + b"\x0B"                                       # 0028 stloc.1                  (catch)
    + b"\x07"                                       # 0029 ldloc.1
    + b"\x6F" + tok(0x0A, MR_GET_MESSAGE)           # 002A callvirt get_Message
    + b"\x0A"                                       # 002F stloc.0
    + b"\xDE\x00"                                   # 0030 leave.s IL_0032
    + b"\x06"                                       # 0032 ldloc.0
    + b"\x2A"                                       # 0033 ret
)
assert len(greet_il) == 0x34
greet_header = u16(0x3000 | 0x10 | 0x08 | 0x3) + u16(3) + u32(len(greet_il)) + tok(0x11, 1)
greet_eh = u8(0x01) + u8(16) + u16(0) + u16(0) + u16(0x1A) + u8(0x0E) + u16(0x28) + u8(0x0A) + tok(0x01, TR_EXCEPTION)
greet_body = align(greet_header + greet_il, 4) + greet_eh

main_il = (
    b"\x73" + tok(0x06, MD_CTOR)
    + b"\x72" + u32(0x70000000 | US_WORLD)
    + b"\x6F" + tok(0x06, MD_GREET)
    + b"\x28" + tok(0x0A, MR_WRITELINE)
    + b"\x2A"
)
main_body = bytes([(len(main_il) << 2) | 2]) + main_il

twice_il = (
    b"\x02"                                         # 0000 ldarg.0
    + b"\x45" + u32(2) + u32(4) + u32(6)            # 0001 switch (IL_0012, IL_0014)
    + b"\x02\x18\x5A\x2A"                           # 000E ldarg.0 ldc.i4.2 mul ret
    + b"\x16\x2A"                                   # 0012 ldc.i4.0 ret
    + b"\x18\x2A"                                   # 0014 ldc.i4.2 ret
)
twice_body = bytes([(len(twice_il) << 2) | 2]) + twice_il

def tiny(il): return bytes([(len(il) << 2) | 2]) + il


get_total_body = tiny(b"\x02\x7B" + u32(FIELD_TOTAL) + b"\x2A")
set_total_body = tiny(b"\x02\x03\x7D" + u32(FIELD_TOTAL) + b"\x2A")
ret_body = tiny(b"\x2A")

sum_il = (
    b"\x16\x0A"                                     # 0000 ldc.i4.0; stloc.0        s = 0
    + b"\x16\x0B"                                   # 0002 ldc.i4.0; stloc.1        i = 0
    + b"\x2B\x13"                                   # 0004 br.s IL_0019
    + b"\x07\x18\x5D"                               # 0006 ldloc.1; ldc.i4.2; rem
    + b"\x2D\x06"                                   # 0009 brtrue.s IL_0011
    + b"\x06\x07\x58\x0A"                           # 000B s += i
    + b"\x2B\x04"                                   # 000F br.s IL_0015
    + b"\x06\x17\x59\x0A"                           # 0011 s -= 1
    + b"\x07\x17\x58\x0B"                           # 0015 i++
    + b"\x07\x02\x32\xE9"                           # 0019 ldloc.1; ldarg.0; blt.s IL_0006
    + b"\x06\x2A"                                   # 001D ldloc.0; ret
)
assert len(sum_il) == 0x1F
sum_body = u16(0x3000 | 0x10 | 0x3) + u16(2) + u32(len(sum_il)) + tok(0x11, 2) + sum_il

digits_il = (
    b"\x16\x0A"                                     # 0000 c = 0
    + b"\x06\x17\x58\x0A"                           # 0002 c++
    + b"\x02\x1F\x0A\x5B\x10\x00"                   # 0006 n /= 10 (starg.s 0)
    + b"\x02\x2D\xF3"                               # 000C ldarg.0; brtrue.s IL_0002
    + b"\x06\x2A"                                   # 000F ldloc.0; ret
)
assert len(digits_il) == 0x11
digits_body = u16(0x3000 | 0x10 | 0x3) + u16(2) + u32(len(digits_il)) + tok(0x11, 3) + digits_il

run_il = (
    b"\x2B\x17"                                     # 0000 br.s IL_0019                 (try)
    + b"\x02\x02\x28" + tok(0x06, MD_GET_TOTAL)      # 0002 ldarg.0; ldarg.0; call get_Total
    + b"\x17\x58"                                   # 0009 ldc.i4.1; add
    + b"\x28" + tok(0x06, MD_SET_TOTAL)              # 000B call set_Total
    + b"\x02\x28" + tok(0x06, MD_GET_TOTAL)          # 0010 ldarg.0; call get_Total
    + b"\x1B\x2E\x0A"                               # 0016 ldc.i4.5; beq.s IL_0023
    + b"\x02\x28" + tok(0x06, MD_GET_TOTAL)          # 0019 ldarg.0; call get_Total
    + b"\x1F\x0A\x32\xDF"                           # 001F ldc.i4.s 10; blt.s IL_0002
    + b"\xDE\x0B"                                   # 0023 leave.s IL_0030
    + b"\x72" + u32(0x70000000 | US_DONE)            # 0025 ldstr "done"             (finally)
    + b"\x28" + tok(0x0A, MR_WRITELINE)              # 002A call WriteLine
    + b"\xDC"                                       # 002F endfinally
    + b"\x2A"                                       # 0030 ret
)
assert len(run_il) == 0x31
run_header = u16(0x3000 | 0x08 | 0x3) + u16(3) + u32(len(run_il)) + u32(0)
run_eh = u8(0x01) + u8(16) + u16(0) + u16(0x0002) + u16(0) + u8(0x25) + u16(0x25) + u8(0x0B) + u32(0)
run_body = align(run_header + run_il, 4) + run_eh

TEXT_RVA = 0x2000
CLI_HEADER_SIZE = 72
code = bytearray()
rvas = {}
for name, body in [("ctor", ctor_body), ("greet", greet_body), ("main", main_body), ("twice", twice_body),
                   ("get_total", get_total_body), ("set_total", set_total_body), ("add", ret_body), ("remove", ret_body),
                   ("sum", sum_body), ("digits", digits_body), ("run", run_body)]:
    if name in ("sum", "digits", "run"):
        while (CLI_HEADER_SIZE + len(code)) % 4:
            code += b"\0"
    if body is ret_body and name == "remove":
        code += b"\0"  # distinct body from add_Changed
    while (CLI_HEADER_SIZE + len(code)) % 4:
        code += b"\0"
    rvas[name] = TEXT_RVA + CLI_HEADER_SIZE + len(code)
    code += body
code = align(bytes(code), 4)
RESOURCE_DATA = b"hello resource"
resources = align(u32(len(RESOURCE_DATA)) + RESOURCE_DATA, 4)
RESOURCES_RVA = TEXT_RVA + CLI_HEADER_SIZE + len(code)
METADATA_RVA = RESOURCES_RVA + len(resources)

# --- Tables ---
SIG_DEFAULT_CTOR = blob(b"\x20\x00\x01")
tables = {}
tables[0x00] = [u16(0) + u16(s("SeeSample.dll")) + u16(1) + u16(0) + u16(0)]
scope_asmref = (1 << 2) | 2
tables[0x01] = [
    u16(scope_asmref) + u16(s("Object")) + u16(s("System")),
    u16(scope_asmref) + u16(s("Console")) + u16(s("System")),
    u16(scope_asmref) + u16(s("String")) + u16(s("System")),
    u16(scope_asmref) + u16(s("Exception")) + u16(s("System")),
    u16(scope_asmref) + u16(s("List`1")) + u16(s("System.Collections.Generic")),
    u16(scope_asmref) + u16(s("EventHandler")) + u16(s("System")),
    u16(scope_asmref) + u16(s("IDisposable")) + u16(s("System")),
    u16(scope_asmref) + u16(s("ObsoleteAttribute")) + u16(s("System")),
    u16(scope_asmref) + u16(s("SerializableAttribute")) + u16(s("System")),
    u16(scope_asmref) + u16(s("AssemblyTitleAttribute")) + u16(s("System.Reflection")),
]
extends_object = (TR_OBJECT << 2) | 1
tables[0x02] = [
    u32(0) + u16(s("<Module>")) + u16(0) + u16(0) + u16(1) + u16(1),
    u32(0x00100001) + u16(s("Greeter")) + u16(s("Sample")) + u16(extends_object) + u16(1) + u16(MD_CTOR),
    u32(0x00100002) + u16(s("Inner")) + u16(0) + u16(extends_object) + u16(2) + u16(MD_TWICE),
    u32(0x00102001) + u16(s("Counter`1")) + u16(s("Sample")) + u16(extends_object) + u16(2) + u16(MD_GET_TOTAL),
]
tables[0x04] = [u16(0x0001) + u16(s("count")) + u16(blob(b"\x06\x08")),
                u16(0x0001) + u16(s("total")) + u16(blob(b"\x06\x08"))]
if ENC:  # physical rows reversed; FieldPtr lists them in logical order
    tables[0x04].reverse()
    tables[0x03] = [u16(fd(r)) for r in (1, 2)]
tables[0x06] = [
    u32(rvas["ctor"]) + u16(0) + u16(0x1886) + u16(s(".ctor")) + u16(SIG_DEFAULT_CTOR) + u16(1),
    u32(rvas["greet"]) + u16(0) + u16(0x0086) + u16(s("Greet")) + u16(blob(b"\x20\x01\x0e\x0e")) + u16(1),
    u32(rvas["main"]) + u16(0) + u16(0x0096) + u16(s("Main")) + u16(blob(b"\x00\x00\x01")) + u16(2),
    u32(0) + u16(0x0080) + u16(0x2096) + u16(s("MessageBoxW")) + u16(blob(b"\x00\x04\x08\x18\x0e\x0e\x09")) + u16(2),
    u32(rvas["twice"]) + u16(0) + u16(0x0096) + u16(s("Twice")) + u16(blob(b"\x00\x01\x08\x08")) + u16(2),
    u32(rvas["get_total"]) + u16(0) + u16(0x0886) + u16(s("get_Total")) + u16(blob(b"\x20\x00\x08")) + u16(3),
    u32(rvas["set_total"]) + u16(0) + u16(0x0886) + u16(s("set_Total")) + u16(blob(b"\x20\x01\x01\x08")) + u16(3),
    u32(rvas["add"]) + u16(0) + u16(0x0886) + u16(s("add_Changed")) + u16(blob(b"\x20\x01\x01\x12" + bytes([(TR_EVENTHANDLER << 2) | 1]))) + u16(4),
    u32(rvas["remove"]) + u16(0) + u16(0x0886) + u16(s("remove_Changed")) + u16(blob(b"\x20\x01\x01\x12" + bytes([(TR_EVENTHANDLER << 2) | 1]))) + u16(5),
    u32(rvas["sum"]) + u16(0) + u16(0x0096) + u16(s("Sum")) + u16(blob(b"\x00\x01\x08\x08")) + u16(6),
    u32(rvas["digits"]) + u16(0) + u16(0x0096) + u16(s("Digits")) + u16(blob(b"\x00\x01\x08\x08")) + u16(7),
    u32(rvas["run"]) + u16(0) + u16(0x0086) + u16(s("Run")) + u16(blob(b"\x20\x00\x01")) + u16(8),
]
if ENC:
    tables[0x06].reverse()
    tables[0x05] = [u16(md(r)) for r in range(1, 13)]
tables[0x08] = [
    u16(0) + u16(1) + u16(s("name")),
    u16(0) + u16(1) + u16(s("x")),
    u16(0) + u16(1) + u16(s("value")),
    u16(0) + u16(1) + u16(s("value")),
    u16(0) + u16(1) + u16(s("value")),
    u16(0) + u16(1) + u16(s("n")),
    u16(0) + u16(1) + u16(s("n")),
]
LIST_INT_SPEC = 1


def parent(table_tag, row): return u16((row << 3) | table_tag)


tables[0x0A] = [
    parent(1, TR_OBJECT) + u16(s(".ctor")) + u16(SIG_DEFAULT_CTOR),
    parent(1, TR_CONSOLE) + u16(s("WriteLine")) + u16(blob(b"\x00\x01\x01\x0e")),
    parent(1, TR_STRING) + u16(s("Concat")) + u16(blob(b"\x00\x02\x0e\x0e\x0e")),
    parent(4, LIST_INT_SPEC) + u16(s(".ctor")) + u16(SIG_DEFAULT_CTOR),
    parent(4, LIST_INT_SPEC) + u16(s("Add")) + u16(blob(b"\x20\x01\x01\x13\x00")),
    parent(1, TR_EXCEPTION) + u16(s("get_Message")) + u16(blob(b"\x20\x00\x0e")),
    parent(1, TR_OBSOLETE) + u16(s(".ctor")) + u16(blob(b"\x20\x02\x01\x0e\x02")),
    parent(1, TR_SERIALIZABLE) + u16(s(".ctor")) + u16(SIG_DEFAULT_CTOR),
    parent(1, TR_TITLE) + u16(s(".ctor")) + u16(blob(b"\x20\x01\x01\x0e")),
]


def serstring(text): return compressed(len(text.encode())) + text.encode()


# CustomAttribute rows, sorted by the HasCustomAttribute coded parent.
def ca_type(mr): return u16((mr << 3) | 3)


tables[0x0C] = [
    u16((1 << 5) | 14) + ca_type(MR_TITLE_CTOR) + u16(blob(b"\x01\x00" + serstring("See sample") + u16(0))),
    u16((4 << 5) | 3) + ca_type(MR_SERIALIZABLE_CTOR) + u16(blob(b"\x01\x00" + u16(0))),
    u16((md(MD_SUM) << 5) | 0) + ca_type(MR_OBSOLETE_CTOR)
    + u16(blob(b"\x01\x00" + serstring("use Sum2") + b"\x01" + u16(1) + b"\x54\x0e" + serstring("DiagnosticId") + serstring("SEE001"))),
]
tables[0x0C].sort(key=lambda row: struct.unpack("<H", row[:2])[0])
tables[0x11] = [u16(blob(b"\x07\x02\x0e\x12" + bytes([(TR_EXCEPTION << 2) | 1]))),
                u16(blob(b"\x07\x02\x08\x08")),
                u16(blob(b"\x07\x01\x08"))]
tables[0x12] = [u16(4) + u16(1)]                                                       # EventMap
tables[0x14] = [u16(0) + u16(s("Changed")) + u16((TR_EVENTHANDLER << 2) | 1)]           # Event
tables[0x15] = [u16(4) + u16(1)]                                                       # PropertyMap
tables[0x17] = [u16(0) + u16(s("Total")) + u16(blob(b"\x28\x00\x08"))]                # Property
tables[0x18] = [                                                                       # MethodSemantics
    u16(0x0008) + u16(md(MD_ADD_CHANGED)) + u16((1 << 1) | 0),
    u16(0x0010) + u16(md(MD_REMOVE_CHANGED)) + u16((1 << 1) | 0),
    u16(0x0002) + u16(md(MD_GET_TOTAL)) + u16((1 << 1) | 1),
    u16(0x0001) + u16(md(MD_SET_TOTAL)) + u16((1 << 1) | 1),
]
tables[0x1A] = [u16(s("user32.dll"))]
tables[0x1B] = [u16(blob(b"\x15\x12" + bytes([(TR_LIST << 2) | 1]) + b"\x01\x08"))]
tables[0x1C] = [u16(0x0106) + u16((md(MD_MSGBOX) << 1) | 1) + u16(s("MessageBoxW")) + u16(1)]
tables[0x20] = [u32(0x8004) + u16(1) + u16(2) + u16(3) + u16(4) + u32(0) + u16(0) + u16(s("SeeSample")) + u16(0)]
tables[0x23] = [u16(8) + u16(0) + u16(0) + u16(0) + u32(0) + u16(blob(bytes.fromhex("b03f5f7f11d50a3a")))
                + u16(s("System.Runtime")) + u16(0) + u16(0)]
tables[0x28] = [                                                                       # ManifestResource
    u32(0) + u32(1) + u16(s("Sample.Data.txt")) + u16(0),
    u32(0) + u32(2) + u16(s("Other.resources")) + u16((1 << 2) | 1),
]
tables[0x29] = [u16(3) + u16(2)]
tables[0x2A] = [u16(0) + u16(0x0004 | 0x0010) + u16((4 << 1) | 0) + u16(s("T"))]         # GenericParam: class, new()
tables[0x2C] = [u16(1) + u16((TR_IDISPOSABLE << 2) | 1)]                               # GenericParamConstraint

if EXTRAS:
    tables[0x23].append(u16(1) + u16(0) + u16(0) + u16(0) + u32(0) + u16(0) + u16(s("SeeSampleLib")) + u16(0) + u16(0))
    scope_lib = (2 << 2) | 2
    tables[0x01] += [u16(scope_lib) + u16(s("ModeAttribute")) + u16(s("Lib")),         # TypeRef 11
                     u16(scope_lib) + u16(s("Mode")) + u16(s("Lib"))]                  # TypeRef 12
    tables[0x0A].append(parent(1, 11) + u16(s(".ctor")) + u16(blob(b"\x20\x02\x01\x11" + bytes([(12 << 2) | 1]) + b"\x08")))
    # [Lib.Mode(Lib.Mode.B /* short 3 */, 7)] on Greeter: decodes only when Mode's width is known.
    tables[0x0C].append(u16((2 << 5) | 3) + ca_type(10) + u16(blob(b"\x01\x00" + u16(3) + u32(7) + u16(0))))
    tables[0x0C].sort(key=lambda row: struct.unpack("<H", row[:2])[0])
    tables[0x0B] = [u8(0x08) + u8(0) + u16((1 << 2) | 0) + u16(blob(u32(0xFFFFFFFF))),  # Constant: field count = -1
                    u8(0x0E) + u8(0) + u16((2 << 2) | 1) + u16(blob("hi".encode("utf-16-le")))]  # param x = "hi"
    tables[0x0D] = [u16((1 << 1) | 0) + u16(blob(b"\x1E\x10\x07")),                   # count: ByValArray[16] of I4
                    u16((2 << 1) | 1) + u16(blob(b"\x15"))]                            # x: LPWStr
    perm = (compressed(1) + b"\x54\x08" + serstring("Flags") + u32(2))
    tables[0x0E] = [u16(2) + u16((MD_RUN << 2) | 1)                                     # DeclSecurity: Demand on Run
                    + u16(blob(b"." + compressed(1) + serstring("System.Security.Permissions.SecurityPermissionAttribute, mscorlib")
                               + compressed(len(perm)) + perm))]
    tables[0x26] = [u32(1) + u16(s("data.bin")) + u16(blob(b"\xde\xad\xbe\xef"))]  # File
    tables[0x27] = [u32(0x00200000) + u32(0) + u16(s("Mode")) + u16(s("Lib")) + u16((2 << 2) | 1)]  # forwarder to SeeSampleLib
if LIB:
    tables[0x20][0] = tables[0x20][0][:-4] + u16(s("SeeSampleLib")) + u16(0)
    tables[0x01].append(u16(scope_asmref) + u16(s("Enum")) + u16(s("System")))         # TypeRef 11
    tables[0x02].append(u32(0x101) + u16(s("Mode")) + u16(s("Lib")) + u16((11 << 2) | 1) + u16(3) + u16(13))
    tables[0x04].append(u16(0x0606) + u16(s("value__")) + u16(blob(b"\x06\x06")))   # short value__

valid = 0
for t in tables:
    valid |= 1 << t
sorted_mask = 0x000016003301FA00
tilde = u32(0) + u8(2) + u8(0) + u8(0) + u8(1) + struct.pack("<Q", valid) + struct.pack("<Q", sorted_mask)
for t in sorted(tables):
    tilde += u32(len(tables[t]))
for t in sorted(tables):
    for row in tables[t]:
        tilde += row
tilde = align(tilde, 4)

streams = [
    ("#-" if ENC else "#~", tilde),
    ("#Strings", align(bytes(strings.data), 4)),
    ("#US", align(bytes(us.data), 4)),
    ("#GUID", MVID),
    ("#Blob", align(bytes(blobs.data), 4)),
]
version = align(b"v4.0.30319\0", 4)
root = b"BSJB" + u16(1) + u16(1) + u32(0) + u32(len(version)) + version + u16(0) + u16(len(streams))
headers_size = sum(8 + len(align(n.encode() + b"\0", 4)) for n, _ in streams)
offset = len(root) + headers_size
headers = b""
body = b""
for name, data in streams:
    headers += u32(offset + len(body)) + u32(len(data)) + align(name.encode() + b"\0", 4)
    body += data
metadata = root + headers + body

cli_header = (u32(CLI_HEADER_SIZE) + u16(2) + u16(5) + u32(METADATA_RVA) + u32(len(metadata))
              + u32(0x1) + tok(0x06, MD_MAIN) + u32(RESOURCES_RVA) + u32(len(resources)) + b"\0" * 40)
assert len(cli_header) == CLI_HEADER_SIZE
text = cli_header + code + resources + metadata


# --- Portable PDB (--pdb / --embed-pdb) ---
def scompressed(v):
    """ECMA-335 II.23.2 signed compressed integer (sign rotated into bit 0)."""
    if -0x40 <= v < 0x40:
        return compressed(((v << 1) & 0x7E) | (v < 0))
    if -0x2000 <= v < 0x2000:
        return compressed(((v << 1) & 0x3FFE) | (v < 0))
    return compressed(((v << 1) & 0x1FFFFFFE) | (v < 0))


def portable_pdb():
    pstrings, pblobs = Heap(), Heap()

    def ps(text): return pstrings.add(text, text.encode() + b"\0")
    def pb(b): return 0 if not b else pblobs.add(b, compressed(len(b)) + b)

    # Document "/src/Sample.cs": separator '/', parts "", "src", "Sample.cs".
    doc_name = b"/" + b"".join(compressed(pb(part.encode())) for part in ["", "src", "Sample.cs"])
    # Greet: line 9 (IL 0), line 10 (IL 0x0E), hidden (IL 0x1A), line 14 (IL 0x32).
    greet_sp = (compressed(1)                                                    # local signature (StandAloneSig 1)
                + compressed(0) + compressed(0) + compressed(26) + compressed(9) + compressed(13)
                + compressed(0x0E) + compressed(0) + compressed(30) + scompressed(1) + scompressed(0)
                + compressed(0x0C) + compressed(0) + compressed(0)
                + compressed(0x18) + compressed(0) + compressed(9) + scompressed(4) + scompressed(0))
    # Sum: line 25 (IL 0), line 26 col 14 (IL 0x04), then line 24 col 9 (IL 0x1D).
    sum_sp = (compressed(2)
              + compressed(0) + compressed(0) + compressed(10) + compressed(25) + compressed(13)
              + compressed(4) + compressed(1) + scompressed(-8) + scompressed(1) + scompressed(1)
              + compressed(0x19) + compressed(0) + compressed(9) + scompressed(-2) + scompressed(-5))
    method_points = {MD_GREET: greet_sp, MD_SUM: sum_sp}
    t = {}
    t[0x30] = [u16(pb(doc_name)) + u16(0) + u16(0) + u16(1)]                      # Document (language GUID 1)
    t[0x31] = [(u16(1) + u16(pb(method_points[r]))) if r in method_points else u16(0) + u16(0)
               for r in range(1, 13)]                                            # MethodDebugInformation per MethodDef
    t[0x32] = [                                                                  # LocalScope: method, import, vars, consts, start, length
        u16(MD_GREET) + u16(0) + u16(1) + u16(1) + u32(0) + u32(0x34),
        u16(MD_GREET) + u16(0) + u16(2) + u16(1) + u32(0x28) + u32(0x0A),
        u16(MD_SUM) + u16(0) + u16(3) + u16(1) + u32(0) + u32(0x1F),
    ]
    t[0x33] = [u16(0) + u16(0) + u16(ps("s")), u16(0) + u16(1) + u16(ps("e")),   # LocalVariable: attributes, slot, name
               u16(0) + u16(0) + u16(ps("s")), u16(0) + u16(1) + u16(ps("i"))]
    pvalid = sum(1 << k for k in t)
    ptilde = u32(0) + u8(2) + u8(0) + u8(0) + u8(1) + struct.pack("<Q", pvalid) + struct.pack("<Q", 1 << 0x32 | 1 << 0x31 | 1 << 0x30)
    ptilde += b"".join(u32(len(t[k])) for k in sorted(t)) + b"".join(row for k in sorted(t) for row in t[k])
    # #Pdb: id, entry point, the assembly's tables and row counts (sizes of indexes into them).
    ref_mask = sum(1 << k for k in tables)
    pdb_stream = MVID + u32(0) + tok(0x06, MD_MAIN) + struct.pack("<Q", ref_mask) + b"".join(u32(len(tables[k])) for k in sorted(tables))
    csharp = bytes.fromhex("f862513fc607d311905300c04fa302a1")
    pstreams = [("#Pdb", pdb_stream), ("#~", align(ptilde, 4)), ("#Strings", align(bytes(pstrings.data), 4)),
                ("#US", align(b"\0", 4)), ("#GUID", csharp), ("#Blob", align(bytes(pblobs.data), 4))]
    pversion = align(b"PDB v1.0\0", 4)
    proot = b"BSJB" + u16(1) + u16(1) + u32(0) + u32(len(pversion)) + pversion + u16(0) + u16(len(pstreams))
    off = len(proot) + sum(8 + len(align(n.encode() + b"\0", 4)) for n, _ in pstreams)
    heads, data = b"", b""
    for n, d in pstreams:
        heads += u32(off + len(data)) + u32(len(d)) + align(n.encode() + b"\0", 4)
        data += d
    return proot + heads + data


debug_dir = (0, 0)
if PDB_OUT or EMBED_PDB:
    pdb = portable_pdb()
    if PDB_OUT:
        with open(PDB_OUT, "wb") as f:
            f.write(pdb)
    if EMBED_PDB:
        deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
        mpdb = b"MPDB" + u32(len(pdb)) + deflate.compress(pdb) + deflate.flush()
        text = align(text, 4)
        dir_rva = TEXT_RVA + len(text)
        data_rva = dir_rva + 28
        entry = u32(0) + u32(0) + u16(0x0100) + u16(0x0100) + u32(17) + u32(len(mpdb)) + u32(data_rva) + u32(0x200 + data_rva - TEXT_RVA)
        text += entry + mpdb
        debug_dir = (dir_rva, 28)

# --- PE32 image ---
FILE_ALIGN, SECT_ALIGN = 0x200, 0x2000
raw_text = align(text, FILE_ALIGN)
dos = bytearray(0x80)
dos[0:2] = b"MZ"
dos[0x3C:0x40] = u32(0x80)
coff = u16(0x14C) + u16(1) + u32(0) + u32(0) + u32(0) + u16(224) + u16(0x2102)
dirs = [(0, 0)] * 16
dirs[14] = (TEXT_RVA, CLI_HEADER_SIZE)
dirs[6] = debug_dir
opt = (u16(0x10B) + u8(48) + u8(0) + u32(len(raw_text)) + u32(0) + u32(0) + u32(0) + u32(TEXT_RVA) + u32(0x4000)
       + u32(0x10000000) + u32(SECT_ALIGN) + u32(FILE_ALIGN) + u16(4) + u16(0) + u16(0) + u16(0) + u16(4) + u16(0) + u32(0)
       + u32(TEXT_RVA + SECT_ALIGN) + u32(0x200) + u32(0) + u16(3) + u16(0x8560)
       + u32(0x100000) + u32(0x1000) + u32(0x100000) + u32(0x1000) + u32(0) + u32(16)
       + b"".join(u32(r) + u32(n) for r, n in dirs))
assert len(opt) == 224
section = (b".text\0\0\0" + u32(len(text)) + u32(TEXT_RVA) + u32(len(raw_text)) + u32(0x200) + u32(0) + u32(0)
           + u16(0) + u16(0) + u32(0x60000020))
headers_blob = align(bytes(dos) + b"PE\0\0" + coff + opt + section, FILE_ALIGN)
image = headers_blob + raw_text

with open(sys.argv[1], "wb") as f:
    f.write(image)
print(f"wrote {sys.argv[1]}: {len(image)} bytes, metadata at RVA 0x{METADATA_RVA:x} ({len(metadata)} bytes)")
