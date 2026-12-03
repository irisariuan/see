public import Foundation

/// One IPC call site.
public struct JSIPCEndpoint: Sendable, Codable, Hashable {
    /// Constant channel name, or nil when it is computed at run time.
    public var channel: String?
    /// Source text of a computed channel argument.
    public var channelExpression: String?
    /// main, renderer, preload
    public var process: String
    /// handle, handleOnce, on, once, invoke, send, sendSync, postMessage, webContents.send, reply, removeHandler, bridge-call…
    public var role: String
    /// The API as written: "ipcMain.handle", "ipcRenderer.invoke", "webContents.send".
    public var api: String
    public var location: JSLocation
    /// For handlers: the handler function's name; for bridge calls: the exposed member.
    public var target: String?
}

/// Calls and handlers sharing a channel name.
public struct JSIPCChannel: Sendable, Codable {
    public var channel: String
    /// Main-process handlers (handle/on) and renderer listeners (on/once for main→renderer events).
    public var handlers: [JSIPCEndpoint]
    /// Renderer invoke/send and main webContents.send/reply.
    public var callers: [JSIPCEndpoint]
    /// renderer→main (invoke/send) and/or main→renderer (webContents.send).
    public var directions: [String]
    /// Every caller has a matching handler and vice versa.
    public var linked: Bool
}

/// `contextBridge.exposeInMainWorld(key, api)`.
public struct JSExposedAPI: Sendable, Codable {
    public struct Member: Sendable, Codable {
        public var name: String
        public var channels: [String]
        public var calls: [String]
    }
    public var key: String
    public var members: [Member]
    public var location: JSLocation
}

/// A dangerous API use.
public struct JSSink: Sendable, Codable, Hashable {
    /// eval, function-constructor, string-timer, child_process, shell.openExternal, webPreferences, remote, executeJavaScript, vm, html-injection, dynamic-require
    public var kind: String
    /// high, medium, low
    public var severity: String
    public var message: String
    public var location: JSLocation
}

public struct JSIPCMap: Sendable, Codable {
    public var endpoints: [JSIPCEndpoint]
    public var channels: [JSIPCChannel]
    public var exposed: [JSExposedAPI]
    public var sinks: [JSSink]
    /// Files classified by process (main, renderer, preload) from the APIs they use.
    public var processes: [String: String]
    /// Endpoints whose channel could not be resolved to a constant.
    public var dynamicChannels: Int
}

extension JSIPCMap {
    static let mainMethods: Set<String> = ["handle", "handleOnce", "on", "once", "addListener", "removeHandler", "removeListener", "removeAllListeners", "off"]
    static let rendererMethods: Set<String> = ["invoke", "send", "sendSync", "sendTo", "sendToHost", "postMessage", "on", "once", "addListener",
                                               "removeListener", "removeAllListeners", "off"]
    static let electronObjects: Set<String> = ["ipcMain", "ipcRenderer", "contextBridge", "shell", "webContents", "BrowserWindow", "app", "remote",
                                               "child_process", "vm", "electron", "session", "protocol", "webFrame", "dialog"]

    public static func build(_ project: JSProject) -> JSIPCMap {
        var b = Builder(project: project)
        for f in project.files { b.scan(f) }
        return b.finish()
    }
}

struct Builder {
    let project: JSProject
    var endpoints: [JSIPCEndpoint] = []
    var exposed: [JSExposedAPI] = []
    var sinks: [JSSink] = []
    var processes: [String: String] = [:]

    init(project: JSProject) { self.project = project }

    // MARK: Object identity

    /// What an expression refers to, if it is an Electron or Node object: "ipcMain", "child_process"…
    func electronObject(_ e: JSNode?, _ file: JSFile, depth: Int = 0) -> String? {
        guard let e, depth < 6 else { return nil }
        switch e.kind {
        case .identifier:
            if let b = file.scopes.binding(for: e) { return bindingObject(b, file, depth: depth) }
            if let n = e.name, JSIPCMap.electronObjects.contains(n), n != "app", n != "session", n != "protocol", n != "dialog" { return n }
            return nil
        case .memberExpression:
            guard let name = e.memberName else { return nil }
            if JSIPCMap.electronObjects.contains(name) { return name }
            // `win.webContents`, `event.sender` are webContents.
            if name == "sender" { return "webContents" }
            return nil
        case .callExpression:
            if let spec = e.requireSpecifier { return moduleObject(spec) }
            // `(0, x.default)(…)`-style wrappers are not objects.
            return nil
        case .sequenceExpression:
            return electronObject(e.list.last, file, depth: depth + 1)
        case .awaitExpression, .chainExpression:
            return electronObject(e.a, file, depth: depth + 1)
        default:
            return nil
        }
    }

    func moduleObject(_ spec: String) -> String? {
        switch spec {
        case "electron", "electron/main", "electron/renderer", "electron/common": return "electron"
        case "child_process", "node:child_process": return "child_process"
        case "vm", "node:vm": return "vm"
        case "@electron/remote", "@electron/remote/main": return "remote"
        default: return nil
        }
    }

    func bindingObject(_ b: JSBinding, _ file: JSFile, depth: Int) -> String? {
        guard let decl = b.declaringNode else { return nil }
        switch decl.kind {
        case .variableDeclarator:
            // `const { ipcMain: o } = require("electron")`
            if let pat = decl.a, pat.kind == .objectPattern, let id = b.declarations.first {
                for p in pat.list where p.kind == .property {
                    let target = p.b?.kind == .assignmentPattern ? p.b?.a : p.b
                    if target === id, let k = p.keyName, JSIPCMap.electronObjects.contains(k) { return k }
                }
                return nil
            }
            return electronObject(decl.b, file, depth: depth + 1)
        case .importSpecifier:
            if let src = decl.parent?.a?.staticString, moduleObject(src) != nil, let k = decl.a?.name ?? decl.a?.staticString,
               JSIPCMap.electronObjects.contains(k) { return k }
            return nil
        case .importDefaultSpecifier, .importNamespaceSpecifier:
            return decl.parent?.a?.staticString.flatMap(moduleObject)
        default:
            return nil
        }
    }

    // MARK: Constant channels

    /// Resolve a channel argument to a string: literals, constant templates, `const X = "…"`, `C.KEY` of a constant object.
    func constantString(_ e: JSNode?, _ file: JSFile, depth: Int = 0) -> String? {
        guard let e, depth < 5 else { return nil }
        if let s = e.staticString { return s }
        switch e.kind {
        case .identifier:
            guard let b = file.scopes.binding(for: e), b.kind == .const || b.kind == .let || b.kind == .var,
                  !b.references.contains(where: \.isWrite) else { return nil }
            return constantString(b.initialValue, file, depth: depth + 1)
        case .memberExpression:
            guard let key = e.memberName, let obj = e.a, obj.kind == .identifier, let b = file.scopes.binding(for: obj),
                  let o = b.initialValue, o.kind == .objectExpression else { return nil }
            for p in o.list where p.kind == .property && p.keyName == key { return constantString(p.b, file, depth: depth + 1) }
            return nil
        case .binaryExpression where e.name == "+":
            guard let l = constantString(e.a, file, depth: depth + 1), let r = constantString(e.b, file, depth: depth + 1) else { return nil }
            return l + r
        default:
            return nil
        }
    }

    // MARK: Scan

    mutating func scan(_ file: JSFile) {
        var usesMain = false, usesRenderer = false, usesBridge = false
        file.parse.program.walk { n in
            switch n.kind {
            case .callExpression: self.call(n, file, &usesMain, &usesRenderer, &usesBridge)
            case .newExpression: self.newExpr(n, file)
            case .property: self.property(n, file)
            case .assignmentExpression: self.assignment(n, file)
            case .jsxAttribute:
                if n.name == "dangerouslySetInnerHTML" { self.sink("html-injection", "low", "dangerouslySetInnerHTML in JSX", n, file) }
            default: break
            }
            return true
        }
        processes[file.path] = usesBridge ? "preload" : usesMain ? "main" : usesRenderer ? "renderer" : nil
    }

    mutating func sink(_ kind: String, _ severity: String, _ message: String, _ n: JSNode, _ file: JSFile) {
        sinks.append(JSSink(kind: kind, severity: severity, message: message, location: JSXRefs.location(file, n, access: "call")))
    }

    func isDynamic(_ e: JSNode?) -> Bool {
        guard let e else { return false }
        return !(e.kind == .literal || e.staticString != nil)
    }

    mutating func call(_ n: JSNode, _ file: JSFile, _ usesMain: inout Bool, _ usesRenderer: inout Bool, _ usesBridge: inout Bool) {
        guard let callee = n.a else { return }
        // Global calls: eval, Function, timers, require.
        if callee.kind == .identifier, let name = callee.name, file.scopes.binding(for: callee) == nil {
            switch name {
            case "eval":
                sink("eval", isDynamic(n.list.first) ? "high" : "medium", "eval(" + (isDynamic(n.list.first) ? "computed code" : "constant") + ")", n, file)
            case "Function":
                sink("function-constructor", "high", "Function() constructor compiles code from strings", n, file)
            case "setTimeout", "setInterval", "setImmediate":
                if n.list.first?.kind == .literal, n.list.first?.staticString != nil { sink("string-timer", "medium", "\(name) with a string argument evaluates code", n, file) }
            case "require":
                if let a = n.list.first, isDynamic(a), a.kind != .templateLiteral || !a.list2.isEmpty { sink("dynamic-require", "low", "require() with a computed module name", n, file) }
                if n.requireSpecifier == "@electron/remote" { sink("remote", "medium", "@electron/remote exposes main-process modules to the renderer", n, file) }
            default: break
            }
            return
        }
        guard callee.kind == .memberExpression, let method = callee.memberName else { return }
        let obj = electronObject(callee.a, file)
        switch obj {
        case "ipcMain"?:
            usesMain = true
            guard JSIPCMap.mainMethods.contains(method) else { return }
            endpoint(n, file, process: "main", role: method, api: "ipcMain.\(method)", handlerArg: 1)
        case "ipcRenderer"?:
            usesRenderer = true
            guard JSIPCMap.rendererMethods.contains(method) else { return }
            let arg = method == "sendTo" ? 1 : 0
            endpoint(n, file, process: "renderer", role: method, api: "ipcRenderer.\(method)", channelArg: arg, handlerArg: method == "on" || method == "once" || method == "addListener" ? 1 : nil)
        case "contextBridge"?:
            usesBridge = true
            if method == "exposeInMainWorld" || method == "exposeInIsolatedWorld" { expose(n, file, keyArg: method == "exposeInMainWorld" ? 0 : 1) }
        case "webContents"?:
            usesMain = true
            if method == "send" || method == "postMessage" { endpoint(n, file, process: "main", role: "webContents.\(method)", api: "webContents.\(method)") }
            if method == "executeJavaScript", isDynamic(n.list.first) { sink("executeJavaScript", "medium", "webContents.executeJavaScript with computed code", n, file) }
        case "shell"?:
            if ["openExternal", "openPath", "openItem"].contains(method) {
                sink("shell.\(method)", isDynamic(n.list.first) ? "high" : "low", "shell.\(method) with \(isDynamic(n.list.first) ? "a computed" : "a constant") target", n, file)
            }
        case "child_process"?:
            if ["exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"].contains(method) {
                let shell = method.hasPrefix("exec") && !method.hasPrefix("execFile")
                sink("child_process", "high", "child_process.\(method)" + (shell ? " runs a shell command" : "") + (isDynamic(n.list.first) ? " (computed)" : ""), n, file)
            }
        case "vm"?:
            if ["runInNewContext", "runInThisContext", "runInContext", "compileFunction"].contains(method) { sink("vm", "medium", "vm.\(method) evaluates code", n, file) }
        case "BrowserWindow"?, "app"?:
            usesMain = true
        default:
            // `event.reply(channel, …)` inside an ipcMain.on handler.
            if method == "reply", let o = callee.a, o.kind == .identifier, let b = file.scopes.binding(for: o), b.kind == .parameter,
               let fn = b.declaringNode, fn.list.first?.name == o.name, let handlerCall = fn.parent, handlerCall.kind == .callExpression,
               let hc = handlerCall.a, electronObject(hc.a, file) == "ipcMain" {
                endpoint(n, file, process: "main", role: "reply", api: "event.reply")
            }
            if method == "write" || method == "writeln", callee.a?.dottedPath == "document" { sink("html-injection", "low", "document.\(method)", n, file) }
            if method == "insertAdjacentHTML", isDynamic(n.list.count > 1 ? n.list[1] : nil) { sink("html-injection", "low", "insertAdjacentHTML with computed markup", n, file) }
        }
    }

    mutating func newExpr(_ n: JSNode, _ file: JSFile) {
        if let c = n.a, c.kind == .identifier, c.name == "Function", file.scopes.binding(for: c) == nil {
            sink("function-constructor", "high", "new Function() compiles code from strings", n, file)
        }
        if let c = n.a, c.kind == .memberExpression, c.memberName == "Script", electronObject(c.a, file) == "vm" {
            sink("vm", "medium", "new vm.Script compiles code", n, file)
        }
    }

    static let riskyPreferences: [String: (value: Bool, severity: String, message: String)] = [
        "nodeIntegration": (true, "high", "nodeIntegration: true gives page scripts Node.js"),
        "nodeIntegrationInWorker": (true, "high", "nodeIntegrationInWorker: true"),
        "nodeIntegrationInSubFrames": (true, "high", "nodeIntegrationInSubFrames: true"),
        "contextIsolation": (false, "high", "contextIsolation: false shares the preload's globals with the page"),
        "sandbox": (false, "medium", "sandbox: false"),
        "webSecurity": (false, "high", "webSecurity: false disables the same-origin policy"),
        "allowRunningInsecureContent": (true, "medium", "allowRunningInsecureContent: true"),
        "enableRemoteModule": (true, "medium", "enableRemoteModule: true"),
        "webviewTag": (true, "low", "webviewTag: true"),
        "experimentalFeatures": (true, "low", "experimentalFeatures: true"),
    ]

    /// `true`, `false`, `!0`, `!1`.
    static func booleanValue(_ e: JSNode?) -> Bool? {
        guard let e else { return nil }
        if case .bool(let b)? = e.value { return b }
        if e.kind == .unaryExpression, e.name == "!", case .number(let d)? = e.a?.value { return d == 0 }
        return nil
    }

    mutating func property(_ n: JSNode, _ file: JSFile) {
        guard let key = n.keyName, let rule = Self.riskyPreferences[key], Self.booleanValue(n.b) == rule.value else { return }
        // Only inside something that looks like webPreferences (or a BrowserWindow options object).
        var o = n.parent
        var hops = 0
        var plausible = key == "nodeIntegration" || key == "contextIsolation"
        while let p = o, hops < 4, !plausible {
            if p.kind == .property, p.keyName == "webPreferences" { plausible = true }
            if p.kind == .newExpression, p.a?.memberName == "BrowserWindow" || p.a?.name == "BrowserWindow" { plausible = true }
            o = p.parent
            hops += 1
        }
        guard plausible else { return }
        sink("webPreferences", rule.severity, rule.message, n, file)
    }

    mutating func assignment(_ n: JSNode, _ file: JSFile) {
        guard let l = n.a, l.kind == .memberExpression, let name = l.memberName else { return }
        if name == "innerHTML" || name == "outerHTML", isDynamic(n.b) { sink("html-injection", "low", "\(name) assigned computed markup", n, file) }
    }

    // MARK: Endpoints

    mutating func endpoint(_ n: JSNode, _ file: JSFile, process: String, role: String, api: String, channelArg: Int = 0, handlerArg: Int? = nil) {
        guard channelArg < n.list.count || role == "removeAllListeners" else { return }
        let arg = channelArg < n.list.count ? n.list[channelArg] : nil
        let channel = constantString(arg, file)
        var proc = process
        if process == "renderer", fileUsesBridge(file) { proc = "preload" }
        var target: String?
        if let h = handlerArg, h < n.list.count {
            let fn = n.list[h]
            target = fn.kind.isFunction ? (fn.a?.name ?? JSSymbols.inferName(fn)) : file.parse.text(fn)
        }
        endpoints.append(JSIPCEndpoint(channel: channel, channelExpression: channel == nil ? arg.map { String(file.parse.text($0).prefix(120)) } : nil,
                                       process: proc, role: role, api: api, location: JSXRefs.location(file, n, access: "call"), target: target))
    }

    func fileUsesBridge(_ file: JSFile) -> Bool {
        file.scopes.globals["contextBridge"] != nil || JSBundles.contains(file.bytes, "exposeInMainWorld")
    }

    mutating func expose(_ n: JSNode, _ file: JSFile, keyArg: Int) {
        guard keyArg + 1 < n.list.count else { return }
        let key = constantString(n.list[keyArg], file) ?? file.parse.text(n.list[keyArg])
        var api = n.list[keyArg + 1]
        if api.kind == .identifier, let b = file.scopes.binding(for: api), let v = b.initialValue { api = v }
        var members: [JSExposedAPI.Member] = []
        if api.kind == .objectExpression {
            for p in api.list where p.kind == .property {
                guard let name = p.keyName, let v = p.b else { continue }
                var channels: [String] = [], calls: [String] = []
                v.walk { c in
                    if c.kind == .callExpression, let m = c.a, m.kind == .memberExpression, let method = m.memberName,
                       electronObject(m.a, file) == "ipcRenderer" {
                        calls.append("ipcRenderer.\(method)")
                        if let ch = constantString(c.list.first, file) { channels.append(ch) }
                    }
                    return true
                }
                members.append(.init(name: name, channels: channels, calls: calls))
            }
        }
        exposed.append(JSExposedAPI(key: key, members: members, location: JSXRefs.location(file, n, access: "call")))
    }

    /// Renderer code calling an exposed API: `window.api.openFile(…)` / `api.openFile(…)`.
    mutating func bridgeCalls() {
        var byPath: [String: (String, [String])] = [:] // "key.member" → (member, channels)
        for e in exposed { for m in e.members { byPath["\(e.key).\(m.name)"] = (m.name, m.channels) } }
        guard !byPath.isEmpty else { return }
        for f in project.files {
            f.parse.program.walk { n in
                guard n.kind == .callExpression, let c = n.a, c.kind == .memberExpression, let path = c.dottedPath else { return true }
                let parts = path.split(separator: ".")
                guard parts.count >= 2 else { return true }
                let tail = parts.suffix(2).joined(separator: ".")
                guard let (member, channels) = byPath[tail], parts.count == 2 || ["window", "globalThis", "self"].contains(String(parts[parts.count - 3])) else { return true }
                for ch in channels.isEmpty ? [nil] : channels.map({ Optional($0) }) {
                    endpoints.append(JSIPCEndpoint(channel: ch, channelExpression: nil, process: "renderer", role: "bridge-call", api: path,
                                                   location: JSXRefs.location(f, n, access: "call"), target: member))
                }
                return true
            }
        }
    }

    // MARK: Linking

    mutating func finish() -> JSIPCMap {
        bridgeCalls()
        var byChannel: [String: [JSIPCEndpoint]] = [:]
        for e in endpoints { if let c = e.channel { byChannel[c, default: []].append(e) } }
        let handlerRoles: Set<String> = ["handle", "handleOnce", "on", "once", "addListener"]
        let channels = byChannel.keys.sorted().map { ch -> JSIPCChannel in
            let es = byChannel[ch]!
            let handlers = es.filter { handlerRoles.contains($0.role) }
            let callers = es.filter { !handlerRoles.contains($0.role) && !$0.role.hasPrefix("remove") && $0.role != "off" }
            var dirs: [String] = []
            if callers.contains(where: { $0.process != "main" }) || handlers.contains(where: { $0.process == "main" }) { dirs.append("renderer→main") }
            if callers.contains(where: { $0.process == "main" }) || handlers.contains(where: { $0.process != "main" }) { dirs.append("main→renderer") }
            // Linked: renderer callers have main handlers, main senders have renderer listeners.
            let rCallers = callers.filter { $0.process != "main" }, mCallers = callers.filter { $0.process == "main" }
            let mHandlers = handlers.filter { $0.process == "main" }, rHandlers = handlers.filter { $0.process != "main" }
            let ok1 = rCallers.isEmpty == mHandlers.isEmpty
            let ok2 = mCallers.isEmpty == rHandlers.isEmpty
            return JSIPCChannel(channel: ch, handlers: handlers, callers: callers, directions: dirs,
                                linked: ok1 && ok2 && !(callers.isEmpty && handlers.isEmpty))
        }
        let sevOrder = ["high": 0, "medium": 1, "low": 2]
        let sortedSinks = sinks.sorted { (sevOrder[$0.severity] ?? 3, $0.location.file, $0.location.offset) < (sevOrder[$1.severity] ?? 3, $1.location.file, $1.location.offset) }
        return JSIPCMap(endpoints: endpoints, channels: channels, exposed: exposed, sinks: sortedSinks,
                        processes: processes, dynamicChannels: endpoints.filter { $0.channel == nil }.count)
    }
}
