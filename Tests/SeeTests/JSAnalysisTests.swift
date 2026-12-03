import Testing
import Foundation
@testable import SeeJS

/// Bundle recovery, module graph, source maps, symbols, xrefs, Electron IPC map and sinks.
@Suite struct JSAnalysisTests {
    static let webpack5 = #"""
    (()=>{var e={123:(e,t,n)=>{"use strict";n.r(t),n.d(t,{default:()=>o,helper:()=>i});var r=n(456);function o(){return(0,r.x)()}function i(){}},456:(e,t,n)=>{e.exports={x:function(){return n(789)}}},789:e=>{e.exports="leaf"}},t={};function n(r){var o=t[r];if(void 0!==o)return o.exports;var i=t[r]={exports:{}};return e[r](i,i.exports,n),i.exports}n.d=(e,t)=>{},n.r=e=>{};var r=n(123)})();
    """#

    static let webpack4 = #"""
    !function(e){var t={};function n(r){if(t[r])return t[r].exports;var o=t[r]={i:r,l:!1,exports:{}};return e[r].call(o.exports,o,o.exports,n),o.l=!0,o.exports}n(n.s=0)}([function(e,t,n){var r=n(1);e.exports=function(){return r}},function(e,t){t.answer=42}]);
    """#

    static let webpackChunk = #"""
    (self.webpackChunkapp=self.webpackChunkapp||[]).push([[179],{"./src/page.js":(e,t,n)=>{const r=n("./src/util.js");r.go()},"./src/util.js":(e,t)=>{t.go=()=>1}}]);
    """#

    static let esbuild = #"""
    var __commonJS = (cb, mod) => function __require() { return mod || (0, cb[Object.keys(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports; };
    var require_util = __commonJS({ "src/util.js"(exports, module) { module.exports = { add: (a, b) => a + b }; } });
    var require_main = __commonJS({ "src/main.js"(exports) { const util = require_util(); exports.run = () => util.add(1, 2); require("fs"); } });
    // src/a.ts
    var a = 1;
    function useA() { return a; }
    // src/b.ts
    var b = useA() + 1;
    require_main();
    """#

    static let browserify = #"""
    (function(){function r(e,n,t){return e}return r})()({1:[function(require,module,exports){var b=require("./b");module.exports=b+1},{"./b":2}],2:[function(require,module,exports){module.exports=1},{}]},{},[1]);
    """#

    @Test func webpack5Bundle() throws {
        let p = JSProject.open(MemoryFileProvider(["dist/main.js": Self.webpack5]))
        let f = try #require(p.file("dist/main.js"))
        #expect(f.format == .webpack5)
        let ids = f.modules.compactMap(\.key)
        #expect(ids == ["123", "456", "789"])
        let m123 = try #require(p.module(named: "dist/main.js#123"))
        #expect(m123.dependencies.map(\.specifier) == ["456"])
        #expect(m123.dependencies.first?.resolved == "dist/main.js#456")
        #expect(m123.exports == ["default", "helper"])
        let m456 = try #require(p.module(named: "dist/main.js#456"))
        #expect(m456.exports == ["x"] && m456.dependents == ["dist/main.js#123"])
        #expect(p.module(named: "dist/main.js#789")?.exports == ["default"])
        // The runtime's own n(123) is a dependency of the file module.
        #expect(f.modules[0].key == nil)
    }

    @Test func webpack4Bundle() throws {
        let p = JSProject.open(MemoryFileProvider(["b.js": Self.webpack4]))
        let f = try #require(p.file("b.js"))
        #expect(f.format == .webpack4)
        #expect(f.modules.compactMap(\.key) == ["0", "1"])
        #expect(p.module(named: "b.js#0")?.dependencies.first?.resolved == "b.js#1")
        #expect(p.module(named: "b.js#1")?.exports == ["answer"])
    }

    @Test func webpackChunkNames() throws {
        let p = JSProject.open(MemoryFileProvider(["179.js": Self.webpackChunk]))
        let f = try #require(p.file("179.js"))
        #expect(f.format == .webpackChunk)
        let page = try #require(p.module(named: "src/page.js"))
        #expect(page.dependencies.first?.resolved == "179.js#./src/util.js")
        #expect(p.module(named: "src/util.js")?.exports == ["go"])
    }

    @Test func esbuildBundle() throws {
        let p = JSProject.open(MemoryFileProvider(["out.js": Self.esbuild]))
        let f = try #require(p.file("out.js"))
        #expect(f.format == .esbuild)
        let names = Set(f.modules.dropFirst().map(\.name))
        #expect(names == ["src/util.js", "src/main.js", "src/a.ts", "src/b.ts"])
        let main = try #require(p.module(named: "src/main.js"))
        #expect(main.exports == ["run"])
        #expect(main.dependencies.contains { $0.resolved == "out.js#src/util.js" })
        #expect(main.dependencies.contains { $0.specifier == "fs" && $0.external })
        #expect(p.module(named: "src/util.js")?.exports == ["add"])
        #expect(p.module(named: "src/b.ts")?.dependencies.contains { $0.resolved == "out.js#src/main.js" } == true)
    }

    @Test func browserifyBundle() throws {
        let p = JSProject.open(MemoryFileProvider(["bundle.js": Self.browserify]))
        let f = try #require(p.file("bundle.js"))
        #expect(f.format == .browserify)
        let one = try #require(p.module(named: "bundle.js#1"))
        #expect(one.dependencies.first?.resolved == "bundle.js#2")
        #expect(p.module(named: "bundle.js#2")?.name == "./b")
    }

    @Test func plainFilesAndResolution() throws {
        let p = JSProject.open(MemoryFileProvider([
            "package.json": #"{"name":"app","main":"src/main.js"}"#,
            "src/main.js": "const u = require('./util'); const lib = require('lib'); const { app } = require('electron'); module.exports.start = () => u;",
            "src/util/index.js": "exports.helper = 1;",
            "node_modules/lib/package.json": #"{"main":"dist/lib.js"}"#,
            "node_modules/lib/dist/lib.js": "export const v = 1; export default function f() {}",
        ]))
        #expect(p.mainEntry == "src/main.js")
        let main = try #require(p.module(named: "src/main.js"))
        #expect(main.format == .commonjs)
        #expect(main.dependencies.map(\.resolved) == ["src/util/index.js", "node_modules/lib/dist/lib.js", nil])
        #expect(main.exports == ["start"])
        #expect(p.module(named: "node_modules/lib/dist/lib.js")?.format == .esm)
        #expect(p.module(named: "node_modules/lib/dist/lib.js")?.exports == ["v", "default"])
    }

    @Test func sourceMaps() throws {
        // Generated "var a=1;function b(){}" from "src/x.ts" with names ["alpha", "beta"].
        let map = #"{"version":3,"sources":["src/x.ts"],"sourcesContent":["let alpha = 1;\nfunction beta() {}"],"names":["alpha","beta"],"mappings":"AAAA,IAAIA,EAAE,CACN,SAASC"}"#
        let inline = "var a=1;function b(){}\n//# sourceMappingURL=data:application/json;base64," + Data(map.utf8).base64EncodedString()
        let p = JSProject.open(MemoryFileProvider(["a.js": inline, "b.js": "var q=1;\n//# sourceMappingURL=b.js.map", "b.js.map": map]))
        let a = try #require(p.file("a.js"))
        let m = try #require(a.sourceMap)
        #expect(m.origin == "inline" && m.sources == ["src/x.ts"] && m.sourcesContent.first??.hasPrefix("let alpha") == true)
        #expect(m.originalPosition(line: 1, column: 4) == .init(source: "src/x.ts", line: 1, column: 4, name: "alpha"))
        let b = try #require(p.file("b.js"))
        #expect(b.sourceMap?.origin == "b.js.map")
        let fn = JSSymbols.definitions(a).first { $0.name == "b" }
        #expect(fn?.originalName == "beta")
        #expect(fn?.original?.hasPrefix("src/x.ts:2") == true)
    }

    @Test func vlqDecoding() {
        let ms = JSSourceMap.decodeMappings("AAAA;AACA,EAAE;;gBAAgB")
        #expect(ms.count == 4)
        #expect(ms[1].generatedLine == 1 && ms[1].originalLine == 1)
        #expect(ms[2].generatedColumn == 2 && ms[2].originalColumn == 2)
        #expect(ms[3].generatedLine == 3 && ms[3].generatedColumn == 16 && ms[3].originalColumn == 18)
    }

    @Test func symbolsAndXrefs() throws {
        let src = """
        class Store extends Base { get size() { return this.items.length } add(x) { this.items.push(x) } }
        const api = { load() {}, save: async (data) => data };
        function helper(a, ...rest) { return a }
        module.exports.run = function () { return helper(1) + helper(2) };
        const s = "a long string literal";
        """
        let p = JSProject.open(MemoryFileProvider(["s.js": src]))
        let f = try #require(p.file("s.js"))
        let names = Set(JSSymbols.definitions(f).map(\.name))
        #expect(names.isSuperset(of: ["Store", "Store#get size", "Store#add", "api.load", "api.save", "helper", "module.exports.run"]))
        #expect(JSSymbols.strings(f, minLength: 5).map(\.name) == ["a long string literal"])
        // xrefs at the declaration of `helper`.
        let off = Array(src.utf8).firstRange(of: Array("helper(a".utf8))!.lowerBound
        let x = try #require(JSXRefs.at(off, in: f, project: p))
        #expect(x.kind == "function" && x.definitions.count == 1 && x.references.count == 2)
        #expect(x.references.allSatisfy { $0.context == "module.exports.run" })
        // Property xrefs for `items` (member uses).
        let items = JSXRefs.property("items", project: p)
        #expect(items.references.count == 2)
    }

    static let electronApp: [String: String] = [
        "package.json": #"{"main":"main.js"}"#,
        "main.js": """
        const { app, BrowserWindow, ipcMain: ipc, shell } = require('electron');
        const cp = require('child_process');
        const CH = { OPEN: 'file:open' };
        function createWindow() {
          const win = new BrowserWindow({ webPreferences: { preload: 'preload.js', nodeIntegration: true, contextIsolation: !1 } });
          win.webContents.send('app:ready', 1);
        }
        ipc.handle(CH.OPEN, async (event, p) => readFile(p));
        ipc.on('log', (e, msg) => { e.reply('log:ack'); });
        ipc.handle('orphan', () => 0);
        ipcMainLike.handle('not-electron', () => 0);
        shell.openExternal(url);
        cp.exec('ls ' + dir);
        eval(code);
        """,
        "preload.js": """
        const { contextBridge, ipcRenderer } = require('electron');
        contextBridge.exposeInMainWorld('api', {
          open: (p) => ipcRenderer.invoke('file:open', p),
          log: (m) => ipcRenderer.send('log', m),
          onReady: (cb) => ipcRenderer.on('app:ready', cb),
        });
        """,
        "renderer.js": """
        window.api.open('/tmp/x');
        const el = document.getElementById('x'); el.innerHTML = userText;
        """,
    ]

    @Test func ipcMap() throws {
        let p = JSProject.open(MemoryFileProvider(Self.electronApp))
        let ipc = p.ipc
        #expect(ipc.processes["main.js"] == "main" && ipc.processes["preload.js"] == "preload")
        let open = try #require(ipc.channels.first { $0.channel == "file:open" })
        #expect(open.linked && open.handlers.count == 1 && open.callers.contains { $0.role == "invoke" && $0.process == "preload" })
        #expect(open.callers.contains { $0.role == "bridge-call" && $0.location.file == "renderer.js" })
        let log = try #require(ipc.channels.first { $0.channel == "log" })
        #expect(log.linked)
        let ready = try #require(ipc.channels.first { $0.channel == "app:ready" })
        #expect(ready.linked && ready.directions == ["main→renderer"])
        #expect(ipc.channels.first { $0.channel == "orphan" }?.linked == false)
        #expect(ipc.channels.first { $0.channel == "log:ack" }?.callers.first?.role == "reply")
        #expect(!ipc.channels.contains { $0.channel == "not-electron" })
        #expect(ipc.exposed.first?.key == "api" && ipc.exposed.first?.members.map(\.name) == ["open", "log", "onReady"])
        let kinds = Set(ipc.sinks.map(\.kind))
        #expect(kinds.isSuperset(of: ["webPreferences", "shell.openExternal", "child_process", "eval", "html-injection"]))
        #expect(ipc.sinks.filter { $0.kind == "webPreferences" }.count == 2)
        #expect(ipc.sinks.first?.severity == "high")
    }

    @Test func ipcInMinifiedWebpack() throws {
        let src = #"(()=>{var e={1:e=>{e.exports=require("electron")},2:(e,t,n)=>{const r=n(1);r.ipcMain.handle("get-version",()=>r.app.getVersion());const o="set-title";r.ipcMain.on(o,(e,t)=>{})}},t={};function n(r){var o=t[r];if(void 0!==o)return o.exports;var i=t[r]={exports:{}};return e[r](i,i.exports,n),i.exports}n(2)})();"#
        let p = JSProject.open(MemoryFileProvider(["main.js": src]))
        let chans = p.ipc.channels.map(\.channel)
        #expect(chans == ["get-version", "set-title"])
        #expect(p.ipc.endpoints.allSatisfy { $0.location.module == "main.js#2" })
    }
}
