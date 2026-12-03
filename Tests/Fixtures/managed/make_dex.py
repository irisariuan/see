#!/usr/bin/env python3
"""Writes the DEX/APK test fixtures: classes.dex, classes2.dex, hello.apk, flow.dex and debug.dex.

A tiny DEX assembler (no Android SDK needed). The methods mirror src/com/example/Hello.java
and src/com/example/extra/Util.java, hand-written in Dalvik bytecode. classes2.dex holds Util,
so hello.apk is a multidex APK whose classes.dex calls into classes2.dex. flow.dex holds
com.example.Flow (the control-flow shapes of src/com/example/Flow.java, plus an irreducible loop);
debug.dex holds com.example.Debug, whose method carries a debug_info_item (parameter and local names).

Usage: python3 make_dex.py [output-directory]
"""
import hashlib
import os
import struct
import sys
import zipfile
import zlib

# ----------------------------------------------------------------------------- items

class S(str):
    """A string constant."""

class T(str):
    """A type descriptor."""

class F:
    def __init__(self, cls, name, typ): self.key = (cls, name, typ)

class M:
    def __init__(self, cls, name, ret, params=()): self.key = (cls, name, ret, tuple(params))

def shorty(t): return 'L' if t[0] in 'L[' else t

class Dex:
    def __init__(self):
        self.strings, self.types, self.protos, self.fields, self.methods = set(), set(), set(), set(), set()
        self.classes = []

    def need_type(self, t):
        self.types.add(t); self.strings.add(t)

    def need_proto(self, ret, params):
        self.need_type(ret)
        for p in params: self.need_type(p)
        sh = shorty(ret) + ''.join(shorty(p) for p in params)
        self.strings.add(sh)
        self.protos.add((sh, ret, tuple(params)))

    def need(self, item):
        if isinstance(item, S): self.strings.add(str(item))
        elif isinstance(item, T): self.need_type(str(item))
        elif isinstance(item, F):
            c, n, t = item.key; self.need_type(c); self.need_type(t); self.strings.add(n); self.fields.add(item.key)
        elif isinstance(item, M):
            c, n, r, ps = item.key; self.need_type(c); self.strings.add(n); self.need_proto(r, ps); self.methods.add(item.key)

    def add_class(self, name, sup, fields, methods, source):
        """fields: [(name, type, access)], methods: [(name, ret, params, access, regs, ins, outs, code, tries)]"""
        self.need_type(name); self.need_type(sup); self.strings.add(source)
        for fn, ft, _ in fields: self.need(F(name, fn, ft))
        for m in methods:
            self.need(M(name, m[0], m[1], m[2]))
            for ins in m[7]:
                for a in ins[1:]:
                    if isinstance(a, (S, T, F, M)): self.need(a)
            for t in m[8]:
                for typ, _ in t[2]:
                    if typ: self.need_type(typ)
            if len(m) > 9:  # debug info: (parameter names, [(reg, name, type, start label, end label)])
                for n in m[9][0]: self.strings.add(n)
                for _, n, t, _, _ in m[9][1]: self.strings.add(n); self.need_type(t)
        self.classes.append((name, sup, fields, methods, source))

    # ------------------------------------------------------------------------- layout

    def build(self):
        u16 = lambda s: s.encode('utf-16-be')
        strings = sorted(self.strings, key=u16)
        sidx = {s: i for i, s in enumerate(strings)}
        types = sorted(self.types, key=lambda t: sidx[t])
        tidx = {t: i for i, t in enumerate(types)}
        protos = sorted(self.protos, key=lambda p: (tidx[p[1]], [tidx[x] for x in p[2]]))
        pidx = {(p[1], p[2]): i for i, p in enumerate(protos)}
        fields = sorted(self.fields, key=lambda f: (tidx[f[0]], sidx[f[1]], tidx[f[2]]))
        fidx = {f: i for i, f in enumerate(fields)}
        methods = sorted(self.methods, key=lambda m: (tidx[m[0]], sidx[m[1]], pidx[(m[2], m[3])]))
        midx = {m: i for i, m in enumerate(methods)}
        self.index = lambda a: (sidx[str(a)] if isinstance(a, S) else tidx[str(a)] if isinstance(a, T)
                                else fidx[a.key] if isinstance(a, F) else midx[a.key])

        n_header = 0x70
        off = n_header
        sec = {}
        sec['string_ids'] = off; off += 4 * len(strings)
        sec['type_ids'] = off; off += 4 * len(types)
        sec['proto_ids'] = off; off += 12 * len(protos)
        sec['field_ids'] = off; off += 8 * len(fields)
        sec['method_ids'] = off; off += 8 * len(methods)
        sec['class_defs'] = off; off += 32 * len(self.classes)
        data_start = off
        data = bytearray()

        def pad4():
            while (data_start + len(data)) % 4: data.append(0)

        # code items
        code_off = {}
        pad4(); sec['code'] = data_start + len(data); n_code = 0
        debug_items = []
        for cname, _, _, methods_, _ in self.classes:
            for (mn, ret, params, acc, regs, ins, outs, code, tries, *extra) in methods_:
                if code is None: continue
                pad4()
                code_off[(cname, mn)] = data_start + len(data)
                units, labels = assemble(code, self.index)
                if extra: debug_items.append((len(data) + 8, extra[0], labels))
                data += struct.pack('<HHHHII', regs, ins, outs, len(tries), 0, len(units))
                for w in units: data += struct.pack('<H', w)
                if tries:
                    if len(units) % 2: data += b'\0\0'
                    handlers = bytearray(uleb(len(tries)))
                    hoffs = []
                    for (_, _, catches) in tries:
                        hoffs.append(len(handlers))
                        typed = [c for c in catches if c[0]]
                        catch_all = [c for c in catches if not c[0]]
                        handlers += sleb(-len(typed) if catch_all else len(typed))
                        for typ, lab in typed: handlers += uleb(tidx[typ]) + uleb(labels[lab])
                        for _, lab in catch_all: handlers += uleb(labels[lab])
                    for (start, end, _), h in zip(tries, hoffs):
                        data += struct.pack('<IHH', labels[start], labels[end] - labels[start], h)
                    data += handlers
                n_code += 1
        # debug info items (the code item's debug_info_off is patched in)
        sec['debug'] = data_start + len(data)
        for patch, (pnames, locals_), labels in debug_items:
            struct.pack_into('<I', data, patch, data_start + len(data))
            data += uleb(1) + uleb(len(pnames)) + b''.join(uleb(sidx[n] + 1) for n in pnames)
            events = sorted([(labels[st], 1, r, n, t) for r, n, t, st, _ in locals_] + [(labels[en], 0, r, n, t) for r, n, t, _, en in locals_])
            pc = 0
            for at, start, r, n, t in events:
                if at > pc: data += b'\x01' + uleb(at - pc); pc = at
                data += (b'\x03' + uleb(r) + uleb(sidx[n] + 1) + uleb(tidx[t] + 1)) if start else (b'\x05' + uleb(r))
            data += b'\x00'
        # type lists
        pad4(); sec['type_list'] = data_start + len(data)
        tl_off = {}
        lists = sorted({p[2] for p in protos if p[2]})
        for l in lists:
            pad4()
            tl_off[l] = data_start + len(data)
            data += struct.pack('<I', len(l)) + b''.join(struct.pack('<H', tidx[t]) for t in l)
        # string data
        sec['string_data'] = data_start + len(data)
        s_off = []
        for s in strings:
            s_off.append(data_start + len(data))
            data += uleb(len(s.encode('utf-16-le')) // 2) + mutf8(s) + b'\0'
        # class data
        sec['class_data'] = data_start + len(data)
        cd_off = []
        for cname, _, fields_, methods_, _ in self.classes:
            cd_off.append(data_start + len(data))
            sf = sorted([f for f in fields_ if f[2] & 8], key=lambda f: fidx[(cname, f[0], f[1])])
            inf = sorted([f for f in fields_ if not f[2] & 8], key=lambda f: fidx[(cname, f[0], f[1])])
            direct = sorted([m for m in methods_ if m[3] & (8 | 2 | 0x10000)], key=lambda m: midx[(cname, m[0], m[1], tuple(m[2]))])
            virt = sorted([m for m in methods_ if not m[3] & (8 | 2 | 0x10000)], key=lambda m: midx[(cname, m[0], m[1], tuple(m[2]))])
            data += uleb(len(sf)) + uleb(len(inf)) + uleb(len(direct)) + uleb(len(virt))
            for group in (sf, inf):
                prev = 0
                for fn, ft, acc in group:
                    i = fidx[(cname, fn, ft)]; data += uleb(i - prev) + uleb(acc); prev = i
            for group in (direct, virt):
                prev = 0
                for m in group:
                    i = midx[(cname, m[0], m[1], tuple(m[2]))]
                    data += uleb(i - prev) + uleb(m[3]) + uleb(code_off.get((cname, m[0]), 0)); prev = i
        # map list
        pad4()
        map_off = data_start + len(data)
        entries = [(0x0000, 1, 0), (0x0001, len(strings), sec['string_ids']), (0x0002, len(types), sec['type_ids']),
                   (0x0003, len(protos), sec['proto_ids']), (0x0004, len(fields), sec['field_ids']),
                   (0x0005, len(methods), sec['method_ids']), (0x0006, len(self.classes), sec['class_defs']),
                   (0x2001, n_code, sec['code']), (0x1001, len(lists), sec['type_list']),
                   (0x2003, len(debug_items), sec['debug']), (0x2002, len(strings), sec['string_data']), (0x2000, len(self.classes), sec['class_data']),
                   (0x1000, 1, map_off)]
        entries = [e for e in entries if e[1]]
        data += struct.pack('<I', len(entries))
        for t, n, o in entries: data += struct.pack('<HHII', t, 0, n, o)

        # tables
        tables = bytearray()
        for o in s_off: tables += struct.pack('<I', o)
        for t in types: tables += struct.pack('<I', sidx[t])
        for sh, r, ps in protos: tables += struct.pack('<III', sidx[sh], tidx[r], tl_off.get(ps, 0))
        for c, n, t in fields: tables += struct.pack('<HHI', tidx[c], tidx[t], sidx[n])
        for c, n, r, ps in methods: tables += struct.pack('<HHI', tidx[c], pidx[(r, ps)], sidx[n])
        for k, (cname, sup, _, _, src) in enumerate(self.classes):
            tables += struct.pack('<IIIIIIII', tidx[cname], 1, tidx[sup], 0, sidx[src], 0, cd_off[k], 0)
        assert n_header + len(tables) == data_start
        size = data_start + len(data)
        header = bytearray(b'dex\n035\0' + b'\0' * (0x70 - 8))
        struct.pack_into('<III', header, 32, size, 0x70, 0x12345678)
        struct.pack_into('<II', header, 44, 0, 0)  # link
        struct.pack_into('<I', header, 52, map_off)
        for k, (n, o) in enumerate([(len(strings), sec['string_ids']), (len(types), sec['type_ids']),
                                     (len(protos), sec['proto_ids']), (len(fields), sec['field_ids']),
                                     (len(methods), sec['method_ids']), (len(self.classes), sec['class_defs']),
                                     (len(data), data_start)]):
            struct.pack_into('<II', header, 56 + 8 * k, n, o)
        out = header + tables + data
        out[12:32] = hashlib.sha1(out[32:]).digest()
        struct.pack_into('<I', out, 8, zlib.adler32(bytes(out[12:])) & 0xffffffff)
        return bytes(out)

def uleb(v):
    out = bytearray()
    while True:
        b = v & 0x7f; v >>= 7
        if v: out.append(b | 0x80)
        else: out.append(b); return bytes(out)

def sleb(v):
    out = bytearray()
    while True:
        b = v & 0x7f; v >>= 7
        if (v == 0 and not b & 0x40) or (v == -1 and b & 0x40): out.append(b); return bytes(out)
        out.append(b | 0x80)

def mutf8(s):
    out = bytearray()
    for ch in s.encode('utf-16-le').decode('utf-16-le'):
        c = ord(ch)
        if 0 < c < 0x80: out.append(c)
        elif c < 0x800: out += bytes([0xc0 | c >> 6, 0x80 | c & 0x3f])
        else: out += bytes([0xe0 | c >> 12, 0x80 | (c >> 6) & 0x3f, 0x80 | c & 0x3f])
    return bytes(out)

# ----------------------------------------------------------------------------- assembler

OPS = {
    'nop': (0x00, '10x'), 'move-result': (0x0a, '11x'), 'move-result-wide': (0x0b, '11x'),
    'move-result-object': (0x0c, '11x'), 'move-exception': (0x0d, '11x'), 'return-void': (0x0e, '10x'),
    'return': (0x0f, '11x'), 'return-wide': (0x10, '11x'), 'return-object': (0x11, '11x'),
    'const/4': (0x12, '11n'), 'const/16': (0x13, '21s'), 'const-wide/16': (0x16, '21s'),
    'const-string': (0x1a, '21c'), 'array-length': (0x21, '12x'), 'new-instance': (0x22, '21c'),
    'goto': (0x28, '10t'), 'packed-switch': (0x2b, '31t'), 'if-ge': (0x35, '22t'), 'if-nez': (0x39, '21t'),
    'if-eq': (0x32, '22t'), 'if-ne': (0x33, '22t'), 'if-lt': (0x34, '22t'), 'if-gt': (0x36, '22t'), 'if-le': (0x37, '22t'),
    'if-eqz': (0x38, '21t'), 'if-gtz': (0x3c, '21t'), 'if-lez': (0x3d, '21t'), 'move': (0x01, '12x'), 'throw': (0x27, '11x'),
    'iget-object': (0x54, '22c'), 'iput-object': (0x5b, '22c'), 'sget': (0x60, '21c'), 'sget-object': (0x62, '21c'),
    'sput': (0x67, '21c'), 'invoke-virtual': (0x6e, '35c'), 'invoke-direct': (0x70, '35c'),
    'invoke-static': (0x71, '35c'), 'int-to-long': (0x81, '12x'), 'add-int': (0x90, '23x'),
    'mul-long': (0x9d, '23x'), 'add-int/2addr': (0xb0, '12x'), 'add-int/lit8': (0xd8, '22b'), 'rem-int/lit8': (0xdc, '22b'),
}
SIZE = {'10x': 1, '11x': 1, '11n': 1, '12x': 1, '10t': 1, '21s': 2, '21c': 2, '21t': 2, '22t': 2, '22c': 2,
        '23x': 2, '22b': 2, '31t': 3, '35c': 3}

def assemble(code, index):
    """code: list of tuples (op, args...) and label strings; ('packed-switch-payload', first, [labels])."""
    labels, pc, sized = {}, 0, []
    for ins in code:
        if isinstance(ins, str): labels[ins] = pc; continue
        if ins[0] == 'packed-switch-payload':
            if pc % 2: sized.append(('nop',)); pc += 1
            labels[ins[1]] = pc
            sized.append(ins); pc += 4 + 2 * len(ins[3]); continue
        sized.append(ins); pc += SIZE[OPS[ins[0]][1]]
    units, pc = [], 0
    for ins in sized:
        if ins[0] == 'packed-switch-payload':
            _, _, first, targets, switch_pc = ins
            units += [0x0100, len(targets), first & 0xffff, (first >> 16) & 0xffff]
            for t in targets:
                d = (labels[t] - labels[switch_pc]) & 0xffffffff
                units += [d & 0xffff, d >> 16]
            pc = len(units); continue
        op, fmt = OPS[ins[0]]
        a = ins[1:]
        rel = lambda l: (labels[l] - pc)
        if fmt == '10x': w = [op]
        elif fmt == '11x': w = [op | a[0] << 8]
        elif fmt == '11n': w = [op | a[0] << 8 | (a[1] & 0xf) << 12]
        elif fmt == '12x': w = [op | a[0] << 8 | a[1] << 12]
        elif fmt == '10t': w = [op | (rel(a[0]) & 0xff) << 8]
        elif fmt == '21s': w = [op | a[0] << 8, a[1] & 0xffff]
        elif fmt == '21c': w = [op | a[0] << 8, index(a[1])]
        elif fmt == '21t': w = [op | a[0] << 8, rel(a[1]) & 0xffff]
        elif fmt == '22t': w = [op | a[0] << 8 | a[1] << 12, rel(a[2]) & 0xffff]
        elif fmt == '22c': w = [op | a[0] << 8 | a[1] << 12, index(a[2])]
        elif fmt == '23x': w = [op | a[0] << 8, a[1] | a[2] << 8]
        elif fmt == '22b': w = [op | a[0] << 8, a[1] | (a[2] & 0xff) << 8]
        elif fmt == '31t':
            d = rel(a[1]) & 0xffffffff; w = [op | a[0] << 8, d & 0xffff, d >> 16]
        elif fmt == '35c':
            regs = list(a[0]) + [0] * (5 - len(a[0]))
            w = [op | regs[4] << 8 | len(a[0]) << 12, index(a[1]), regs[0] | regs[1] << 4 | regs[2] << 8 | regs[3] << 12]
        units += w; pc += len(w)
    return units, labels

# ----------------------------------------------------------------------------- program

HELLO, UTIL, OBJ, STR = 'Lcom/example/Hello;', 'Lcom/example/extra/Util;', 'Ljava/lang/Object;', 'Ljava/lang/String;'
SB, PS = 'Ljava/lang/StringBuilder;', 'Ljava/io/PrintStream;'
PUB, PRIV, STATIC, CTOR = 0x1, 0x2, 0x8, 0x10000

def hello_dex():
    d = Dex()
    counter, name = F(HELLO, 'counter', 'I'), F(HELLO, 'name', STR)
    append = M(SB, 'append', SB, [STR])
    methods = [
        ('<init>', 'V', [STR], PUB | CTOR, 2, 2, 1, [
            ('invoke-direct', [0], M(OBJ, '<init>', 'V')),
            ('iput-object', 1, 0, name),
            ('return-void',)], []),
        ('<clinit>', 'V', [], STATIC | CTOR, 1, 0, 0, [
            ('const/4', 0, 7), ('sput', 0, counter), ('return-void',)], []),
        ('add', 'I', ['I', 'I'], PUB | STATIC, 3, 2, 0, [
            ('add-int', 0, 1, 2), ('return', 0)], []),
        ('sum', 'I', ['I'], PUB, 5, 2, 0, [
            ('const/4', 0, 0), ('const/4', 1, 0),
            'loop', ('if-ge', 1, 4, 'end'),
            ('rem-int/lit8', 2, 1, 2), ('if-nez', 2, 'odd'),
            ('add-int/2addr', 0, 1), ('goto', 'next'),
            'odd', ('add-int/lit8', 0, 0, -1),
            'next', ('add-int/lit8', 1, 1, 1), ('goto', 'loop'),
            'end', ('return', 0)], []),
        ('greet', STR, [], PUB, 3, 1, 2, [
            ('new-instance', 0, T(SB)), ('invoke-direct', [0], M(SB, '<init>', 'V')),
            ('const-string', 1, S('Hello, ')), ('invoke-virtual', [0, 1], append), ('move-result-object', 0),
            ('iget-object', 1, 2, name), ('invoke-virtual', [0, 1], append), ('move-result-object', 0),
            ('invoke-virtual', [0], M(SB, 'toString', STR)), ('move-result-object', 0),
            ('return-object', 0)], []),
        ('kind', STR, ['I'], STATIC, 2, 1, 0, [
            'sw', ('packed-switch', 1, 'table'),
            ('const-string', 0, S('many')), ('return-object', 0),
            'c1', ('const-string', 0, S('one')), ('return-object', 0),
            'c2', ('const-string', 0, S('two')), ('return-object', 0),
            'c3', ('const-string', 0, S('three')), ('return-object', 0),
            ('packed-switch-payload', 'table', 1, ['c1', 'c2', 'c3'], 'sw')], []),
        ('parse', 'I', [STR], STATIC, 2, 1, 1, [
            'try', ('invoke-static', [1], M('Ljava/lang/Integer;', 'parseInt', 'I', [STR])), ('move-result', 0),
            'tryend', ('return', 0),
            'catch', ('move-exception', 0), ('const/4', 0, -1), ('return', 0)],
            [('try', 'tryend', [('Ljava/lang/NumberFormatException;', 'catch')])]),
        ('main', 'V', ['[' + STR], PUB | STATIC, 6, 1, 2, [
            ('new-instance', 0, T(HELLO)), ('const-string', 1, S('world')),
            ('invoke-direct', [0, 1], M(HELLO, '<init>', 'V', [STR])),
            ('sget-object', 1, F('Ljava/lang/System;', 'out', PS)),
            ('invoke-virtual', [0], M(HELLO, 'greet', STR)), ('move-result-object', 2),
            ('invoke-virtual', [1, 2], M(PS, 'println', 'V', [STR])),
            ('sget', 2, counter), ('const/16', 3, 10),
            ('invoke-virtual', [0, 3], M(HELLO, 'sum', 'I', ['I'])), ('move-result', 3),
            ('invoke-static', [2, 3], M(HELLO, 'add', 'I', ['I', 'I'])), ('move-result', 2),
            ('sput', 2, counter),
            ('array-length', 2, 5), ('invoke-static', [2], M(HELLO, 'kind', STR, ['I'])), ('move-result-object', 2),
            ('invoke-virtual', [1, 2], M(PS, 'println', 'V', [STR])),
            ('sget', 2, counter), ('int-to-long', 2, 2),
            ('invoke-static', [2, 3], M(UTIL, 'twice', 'J', ['J'])), ('move-result-wide', 2),
            ('invoke-static', [], M(UTIL, 'tag', STR)), ('move-result-object', 4),
            ('invoke-virtual', [1, 4], M(PS, 'println', 'V', [STR])),
            ('return-void',)], []),
    ]
    d.add_class(HELLO, OBJ, [('counter', 'I', STATIC), ('name', STR, PRIV)], methods, 'Hello.java')
    return d.build()

def util_dex():
    d = Dex()
    d.add_class(UTIL, OBJ, [], [
        ('twice', 'J', ['J'], PUB | STATIC, 4, 2, 0, [
            ('const-wide/16', 0, 2), ('mul-long', 0, 2, 0), ('return-wide', 0)], []),
        ('tag', STR, [], PUB | STATIC, 1, 0, 0, [
            ('const-string', 0, S('util-tag')), ('return-object', 0)], []),
    ], 'Util.java')
    return d.build()

FLOW = 'Lcom/example/Flow;'

def flow_dex():
    d = Dex()
    I = 'I'
    out = F('Ljava/lang/System;', 'out', PS)
    println = M(PS, 'println', 'V', [STR])
    def done(): return [('sget-object', 2, out), ('const-string', 3, S('done')), ('invoke-virtual', [2, 3], println)]
    methods = [
        # for (i = 0; i < n; i++) { if (i == 3) continue; if (i > 10) break; total += i; }
        # j = n; while (j > 0) j -= 2;  do { total--; } while (total > 100);  return total + j;
        ('loops', I, [I], STATIC, 4, 1, 0, [
            ('const/4', 0, 0), ('const/4', 1, 0),
            'loop', ('if-ge', 1, 3, 'end'),
            ('const/4', 2, 3), ('if-eq', 1, 2, 'next'),
            ('const/16', 2, 10), ('if-gt', 1, 2, 'end'),
            ('add-int/2addr', 0, 1),
            'next', ('add-int/lit8', 1, 1, 1), ('goto', 'loop'),
            'end', ('move', 1, 3),
            'w', ('if-lez', 1, 'wd'),
            ('add-int/lit8', 1, 1, -2), ('goto', 'w'),
            'wd', ('add-int/lit8', 0, 0, -1),
            ('const/16', 2, 100), ('if-gt', 0, 2, 'wd'),
            ('add-int', 0, 0, 1), ('return', 0)], []),
        ('nested', STR, [I, I], STATIC, 3, 2, 0, [
            ('if-lez', 1, 'else'),
            ('if-lez', 2, 'a'),
            ('const-string', 0, S('both')), ('return-object', 0),
            'a', ('const-string', 0, S('a')), ('return-object', 0),
            'else', ('if-lez', 2, 'none'),
            ('const-string', 0, S('b')), ('return-object', 0),
            'none', ('const-string', 0, S('none')), ('return-object', 0)], []),
        # switch (k) { case 1: r = 10; break; case 2: case 3: r = 20; break; case 4: r = 30; case 5: r = 40; break; default: r = -1; }
        ('sw', I, [I], STATIC, 2, 1, 0, [
            'sw', ('packed-switch', 1, 'table'),
            ('const/4', 0, -1), ('goto', 'out'),
            'c1', ('const/16', 0, 10), ('goto', 'out'),
            'c2', ('const/16', 0, 20), ('goto', 'out'),
            'c4', ('const/16', 0, 30),
            'c5', ('const/16', 0, 40), ('goto', 'out'),
            'out', ('return', 0),
            ('packed-switch-payload', 'table', 1, ['c1', 'c2', 'c2', 'c4', 'c5'], 'sw')], []),
        # try { v = parseInt(s); } catch (NumberFormatException) { v = -1; } catch (RuntimeException) { v = -2; }
        # finally { System.out.println("done"); } return v;
        ('guarded', I, [STR], STATIC, 5, 1, 2, [
            'ts', ('invoke-static', [4], M('Ljava/lang/Integer;', 'parseInt', 'I', [STR])), ('move-result', 0),
            'te', *done(), ('goto', 'ret'),
            'c1', ('move-exception', 1), ('const/4', 0, -1), *done(), ('goto', 'ret'),
            'c2', ('move-exception', 1), ('const/4', 0, -2), *done(), ('goto', 'ret'),
            'ca', ('move-exception', 1), *done(), ('throw', 1),
            'ret', ('return', 0)],
            [('ts', 'te', [('Ljava/lang/NumberFormatException;', 'c1'), ('Ljava/lang/RuntimeException;', 'c2'), (None, 'ca')])]),
        # if (a > 0 && b < 5 || a == -1) return 1; return 0;
        ('cond', I, [I, I], STATIC, 3, 2, 0, [
            ('if-lez', 1, 'l2'),
            ('const/4', 0, 5), ('if-lt', 2, 0, 'l1'),
            'l2', ('const/4', 0, -1), ('if-ne', 1, 0, 'l3'),
            'l1', ('const/4', 0, 1), ('return', 0),
            'l3', ('const/4', 0, 0), ('return', 0)], []),
        # A loop entered in the middle: no structured form.
        ('irreducible', I, [I], STATIC, 2, 1, 0, [
            ('const/4', 0, 0), ('if-eqz', 1, 'b'),
            'a', ('add-int/lit8', 0, 0, 1),
            'b', ('add-int/lit8', 0, 0, 2), ('if-lt', 0, 1, 'a'),
            ('return', 0)], []),
    ]
    d.add_class(FLOW, OBJ, [], methods, 'Flow.java')
    return d.build()

DEBUG = 'Lcom/example/Debug;'

def debug_dex():
    """A method with a debug_info_item: parameter name and a named local."""
    d = Dex()
    d.add_class(DEBUG, OBJ, [], [
        # static int scale(int factor) { int base = 3; base = base + factor; return base; }
        ('scale', 'I', ['I'], STATIC, 2, 1, 0, [
            ('const/4', 0, 3), 'b', ('add-int', 0, 0, 1), ('return', 0), 'e'], [],
         (['factor'], [(0, 'base', 'I', 'b', 'e')])),
    ], 'Debug.java')
    return d.build()

def main():
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(out, 'debug.dex'), 'wb') as f: f.write(debug_dex())
    with open(os.path.join(out, 'flow.dex'), 'wb') as f: f.write(flow_dex())
    one, two = hello_dex(), util_dex()
    with open(os.path.join(out, 'classes.dex'), 'wb') as f: f.write(one)
    with open(os.path.join(out, 'classes2.dex'), 'wb') as f: f.write(two)
    with zipfile.ZipFile(os.path.join(out, 'hello.apk'), 'w') as z:
        def add(name, data, method):
            info = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
            info.compress_type = method
            z.writestr(info, data)
        add('AndroidManifest.xml', b'\x03\x00\x08\x00' + b'\0' * 4, zipfile.ZIP_STORED)
        add('classes.dex', one, zipfile.ZIP_DEFLATED)
        add('classes2.dex', two, zipfile.ZIP_DEFLATED)
        add('res/raw/readme.txt', b'not code', zipfile.ZIP_DEFLATED)

if __name__ == '__main__':
    main()
