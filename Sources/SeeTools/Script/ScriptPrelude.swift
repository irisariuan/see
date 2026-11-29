/// JavaScript that builds the `see` and `console` globals on top of four native functions the
/// engine installs (`__seeCall`, `__seeLog`, `__seeCheck`, `__seeTools`). They are removed from
/// the global object once captured here, so scripts only see the documented API.
///
/// Address convention: addresses are hex strings ("0x100003f20") everywhere, matching the tool
/// layer. Helpers also accept BigInt (`0x100003f20n`) and safe-integer Numbers and convert them;
/// any BigInt inside tool arguments is serialised as a hex string.
enum ScriptPrelude {
    static let source = #"""
(function (global) {
  'use strict';
  const nativeCall = global.__seeCall, nativeLog = global.__seeLog,
        nativeCheck = global.__seeCheck, nativeTools = global.__seeTools;
  delete global.__seeCall; delete global.__seeLog; delete global.__seeCheck; delete global.__seeTools;

  class SeeError extends Error {
    constructor(e) {
      super(e.message || String(e.code));
      this.name = 'SeeError';
      this.code = e.code;
      this.remediation = e.remediation == null ? null : e.remediation;
      this.retryable = !!e.retryable;
      if (e.tool) this.tool = e.tool;
    }
  }

  function check() {
    const r = nativeCheck();
    if (r) throw new SeeError(JSON.parse(r));
  }

  function replacer(_k, v) { return typeof v === 'bigint' ? '0x' + v.toString(16) : v; }
  function toJSON(v) { return JSON.stringify(v === undefined ? {} : v, replacer); }

  function hex(n) {
    if (typeof n === 'bigint') return (n < 0n ? '-0x' + (-n).toString(16) : '0x' + n.toString(16));
    if (typeof n === 'number') {
      if (!Number.isInteger(n)) throw new RangeError('see.hex: not an integer: ' + n);
      return (n < 0 ? '-0x' + (-n).toString(16) : '0x' + n.toString(16));
    }
    if (typeof n === 'string') {
      const t = n.trim();
      return hex(/^-?0x/i.test(t) ? (t[0] === '-' ? -BigInt(t.slice(1)) : BigInt(t)) : BigInt(t));
    }
    throw new TypeError('see.hex: expected a number, BigInt or numeric string');
  }

  function addr(a) {
    if (typeof a === 'bigint') return hex(a);
    if (typeof a === 'number') {
      if (!Number.isSafeInteger(a) || a < 0) throw new RangeError('address ' + a + ' is not a safe non-negative integer; pass a hex string or BigInt');
      return hex(a);
    }
    if (typeof a === 'string' && a.length) return a;
    if (a && typeof a === 'object' && typeof a.address === 'string') return a.address;
    throw new TypeError('expected an address (hex string, BigInt, number, symbol name or an object with .address)');
  }

  const specs = JSON.parse(nativeTools());
  const takesBinary = new Set(specs.filter(s => s.binary).map(s => s.name));

  function call(name, args) {
    if (typeof name !== 'string') throw new TypeError('see.call(name, args): name must be a string');
    if (args != null && (typeof args !== 'object' || Array.isArray(args))) throw new TypeError('see.call(name, args): args must be an object');
    let a = args == null ? {} : args;
    if (see.binary && takesBinary.has(name) && a.binary_id === undefined) a = Object.assign({ binary_id: see.binary }, a);
    const env = JSON.parse(nativeCall(name, toJSON(a)));
    if (!env.ok) throw new SeeError(env.error);
    return env.result;
  }

  // Drain a paged list tool into one array.
  function all(name, args, key, max) {
    const out = [];
    let cursor;
    do {
      const r = call(name, Object.assign({}, args, cursor ? { cursor } : {}));
      const items = r[key] || [];
      for (const x of items) out.push(x);
      cursor = r.next_cursor;
    } while (cursor && (max == null || out.length < max));
    return max == null ? out : out.slice(0, max);
  }

  class Binary {
    constructor(info) {
      this.id = info.binary_id;
      this.path = info.path;
      this.arch = info.architecture;
      Object.defineProperty(this, 'openInfo', { value: info, enumerable: false });
    }
    call(name, args) { return call(name, Object.assign({ binary_id: this.id }, args || {})); }
    info() { return this.call('binary_info'); }
    status() { return this.call('analysis_status'); }
    waitForAnalysis(seconds) { return this.call('wait_for_analysis', { timeout_seconds: seconds || 120 }); }
    functions(opts) {
      const o = Object.assign({}, opts || {});
      const max = o.max; delete o.max;
      return all('list_functions', Object.assign({ binary_id: this.id, limit: 1000 }, o), 'functions', max);
    }
    function(a) { return this.call('function_info', { address: addr(a) }); }
    resolve(q) { return this.call('resolve', { query: addr(q) }); }
    decompile(a, opts) {
      const o = Object.assign({}, opts || {});
      let r = this.call('decompile', Object.assign({ address: addr(a) }, o));
      const first = r, parts = [r.code];
      while (r.next_cursor) { r = this.call('decompile', Object.assign({ address: addr(a), cursor: r.next_cursor }, o)); parts.push(r.code); }
      first.code = parts.join('\n'); first.next_cursor = null;
      return first;
    }
    disassemble(a, opts) {
      const o = Object.assign({}, opts || {});
      if (o.count != null && o.whole_function == null) o.whole_function = false;
      if (o.whole_function === false) return this.call('disassemble', Object.assign({ address: addr(a) }, o)).instructions;
      return all('disassemble', Object.assign({ binary_id: this.id, address: addr(a) }, o), 'instructions');
    }
    rename(a, name) { return this.call('rename', { address: addr(a), name: name == null ? '' : String(name) }); }
    renameVariable(fn, variable, newName) {
      const o = { address: addr(fn), variable: String(variable) };
      if (newName != null) o.new_name = String(newName);
      return this.call('rename_variable', o);
    }
    comment(a, text) { return this.call('set_comment', { address: addr(a), text: text == null ? '' : String(text) }); }
    bookmark(a, note, tags) {
      const o = { address: addr(a) };
      if (note != null) o.note = String(note);
      if (tags != null) o.tags = tags;
      return this.call('bookmark', o);
    }
    bookmarks(tags) { return this.call('list_bookmarks', tags ? { tags } : {}).bookmarks; }
    undo() { return this.call('undo'); }
    redo() { return this.call('redo'); }
    xrefsTo(a, opts) { return all('xrefs_to', Object.assign({ binary_id: this.id, address: addr(a), limit: 1000 }, opts || {}), 'xrefs'); }
    xrefsFrom(a, opts) { return all('xrefs_from', Object.assign({ binary_id: this.id, address: addr(a), limit: 1000 }, opts || {}), 'xrefs'); }
    callers(a) { return this.call('callers', { address: addr(a) }).callers; }
    callees(a) { return this.call('callees', { address: addr(a) }).callees; }
    strings(opts) {
      const o = Object.assign({}, opts || {});
      const max = o.max; delete o.max;
      return all('list_strings', Object.assign({ binary_id: this.id, limit: 1000 }, o), 'strings', max);
    }
    imports(opts) { return all('list_imports', Object.assign({ binary_id: this.id, limit: 1000 }, opts || {}), 'imports'); }
    symbols(opts) { return all('list_symbols', Object.assign({ binary_id: this.id, limit: 1000 }, opts || {}), 'symbols'); }
    segments() { return this.call('list_segments').segments; }
    readBytes(a, length) { return this.call('read_bytes', { address: addr(a), length: length }); }
    readString(a) { return this.call('read_string', { address: addr(a) }).value; }
    close() { return call('close_binary', { binary_id: this.id }); }
    toJSON() { return { binary_id: this.id, path: this.path, arch: this.arch }; }
  }

  function inspect(v, depth) {
    if (typeof v === 'string') return v;
    if (v === undefined) return 'undefined';
    if (typeof v === 'bigint') return v.toString() + 'n';
    if (typeof v === 'function') return '[Function ' + (v.name || 'anonymous') + ']';
    if (typeof v === 'symbol') return v.toString();
    if (v instanceof Error) {
      let s = v.name + ': ' + v.message;
      if (v.code) s += ' [' + v.code + ']';
      return s;
    }
    try { return JSON.stringify(v, replacer) ?? String(v); } catch (_) { return String(v); }
  }

  function makeLogger(level) {
    return function (...args) {
      const r = nativeLog(level, args.map(a => inspect(a)).join(' '));
      if (r) throw new SeeError(JSON.parse(r));
    };
  }

  const see = {
    version: 1,
    args: [],
    binary: null,
    SeeError,
    call,
    hex,
    addr,
    checkCancelled: check,
    toolNames() { return specs.map(s => s.name); },
    describe(name) { const s = specs.find(x => x.name === name); return s ? { name: s.name, description: s.description, readOnly: s.readOnly } : null; },
    open(path, opts) {
      const o = opts || {};
      const a = { path: String(path), wait_seconds: o.wait == null ? 120 : o.wait };
      if (o.arch) a.arch = o.arch;
      if (o.base != null) a.base = addr(o.base);
      return new Binary(call('open_binary', a));
    },
    binaryHandle(id) {
      const bid = id || see.binary;
      if (!bid) throw new SeeError({ code: 'invalid_argument', message: 'binary_id: no binary given; pass an id or run the script with a binary', remediation: 'Pass binary_id to run_script or --binary to see script.' });
      const info = call('list_binaries').binaries.find(b => b.binary_id === bid);
      if (!info) throw new SeeError({ code: 'invalid_argument', message: 'binary_id: unknown binary_id ' + bid, remediation: 'Call see.open(path) first.' });
      return new Binary(info);
    },
    current() { return see.binaryHandle(see.binary); },
    tools: {},
  };
  for (const s of specs) {
    Object.defineProperty(see.tools, s.name, { enumerable: true, value: function (args) { return call(s.name, args); } });
  }
  Object.freeze(see.tools);

  const con = {
    log: makeLogger('log'), info: makeLogger('info'), warn: makeLogger('warn'),
    error: makeLogger('error'), debug: makeLogger('debug'),
  };

  Object.defineProperty(global, 'see', { value: see, writable: false, enumerable: false, configurable: false });
  Object.defineProperty(global, 'console', { value: con, writable: true, enumerable: false, configurable: true });

  // Used by the engine: JSON-encode a result (BigInt-safe), and settle Promises.
  Object.defineProperty(global, '__seeEncode', { value: function (v) {
    if (v === undefined || typeof v === 'function' || typeof v === 'symbol') return 'null';
    if (v instanceof Binary) return JSON.stringify(v.toJSON());
    try { const s = JSON.stringify(v, replacer); return s === undefined ? 'null' : s; }
    catch (e) { return JSON.stringify(inspect(v)); }
  }, enumerable: false });
  Object.defineProperty(global, '__seeSettle', { value: function (p) {
    const box = { done: false };
    Promise.resolve(p).then(v => { box.done = true; box.ok = true; box.value = v; },
                            e => { box.done = true; box.ok = false; box.value = e; });
    return box;
  }, enumerable: false });
})(this);
"""#
}
