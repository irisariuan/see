// Driver extension for the "pro" debugger features. Appended after `DriverSource.python` and
// `RemoteDriverSource.python` (same module), so it can wrap `Driver` methods and add `cmd_*`
// commands before `__lldb_init_module` runs the request loop.
//
// New commands:
//   breakpoint_modify  enable/disable, condition, ignore count, logpoint message, commands, auto-continue
//   breakpoint_log     (none: log lines ride on every state reply as `log`)
//   watchpoint_set / watchpoint_modify / watchpoint_remove / watchpoint_list
//   evaluate           SBFrame.EvaluateExpression (or a plain variable path) in a stopped frame
//   trace              single-step instructions with a bounded buffer: executed addresses, calls,
//                      and (record=true) per-step register and memory-write snapshots
//   trace_functions    breakpoints on function entries that log and auto-continue over a run
//   restore            write saved register values and memory bytes back (step back)
//
// Logpoints, commands and function-trace breakpoints are handled in the driver's wait loop, not
// in LLDB script callbacks: when the process stops only at such breakpoints the driver records
// the hit, runs the commands, and continues, so the pending continue/step keeps waiting. LLDB
// still applies conditions and ignore counts before it reports a stop.

enum ProDriverSource {
    static let python = #"""

# ---------------- watchpoints, evaluate, logpoints, tracing, record ----------------
import collections, re

PRO_LOG_MAX = 10000
MASK64 = 0xffffffffffffffff
CALL_MN = set(["bl", "blr", "blraa", "blraaz", "blrab", "blrabz", "call", "callq", "calll"])
RET_MN = set(["ret", "retaa", "retab", "retq", "retl"])
X86_PREFIXES = set(["lock", "rep", "repe", "repz", "repne", "repnz", "notrack", "bnd", "data16", "addr32"])

_orig_init = Driver.__init__
def _pro_init(self):
    _orig_init(self)
    self.bp_extra = {}
    self.log = collections.deque(maxlen=PRO_LOG_MAX)
    self.log_seq = 0
    self.trace_bps = {}
    self.trace_hits = None
    self.trace_hit_total = 0
    self.trace_counts = {}
    self.cancel = False
    self.tracing = False
    self.insn_cache = {}
    self.wp_specs = {}
    try:
        _run_command(self, "settings set target.x86-disassembly-flavor intel")
    except Exception:
        pass
Driver.__init__ = _pro_init

# ---------- logs ----------
def _log(self, bid, t, f, kind, message):
    self.log_seq += 1
    self.log.append({"seq": self.log_seq, "kind": kind, "breakpoint_id": bid,
                     "thread_id": t.GetThreadID(), "pc": hx(f.GetPC()) if f.IsValid() else None,
                     "message": message, "time": time.time()})
Driver._log = _log

def _value_text(v):
    s = v.GetSummary()
    val = v.GetValue()
    if val and s:
        return "%s %s" % (val, s)
    if val or s:
        return val or s
    return "<%s>" % (v.GetTypeName() or "?")

def _eval_in_frame(self, f, text):
    text = text.strip()
    if not text:
        return ""
    try:
        if text.startswith("$"):
            r = f.FindRegister(text[1:])
            if r is not None and r.IsValid():
                return r.GetValue() or "?"
        v = f.GetValueForVariablePath(text)
        if v is not None and v.IsValid() and not v.GetError().Fail():
            return _value_text(v)
        o = lldb.SBExpressionOptions()
        o.SetTimeoutInMicroSeconds(500000)
        o.SetUnwindOnError(True)
        o.SetIgnoreBreakpoints(True)
        v = f.EvaluateExpression(text, o)
        if v.GetError().Fail():
            return "<error: %s>" % (v.GetError().GetCString() or "?").strip()
        return _value_text(v)
    except Exception as e:
        return "<error: %s>" % e
Driver._eval_in_frame = _eval_in_frame

def _format_template(self, f, tmpl):
    out = []
    i = 0
    n = len(tmpl)
    while i < n:
        c = tmpl[i]
        if c == "{":
            if tmpl.startswith("{{", i):
                out.append("{"); i += 2; continue
            j = tmpl.find("}", i)
            if j < 0:
                out.append(tmpl[i:]); break
            out.append(self._eval_in_frame(f, tmpl[i + 1:j]))
            i = j + 1
            continue
        if c == "}" and tmpl.startswith("}}", i):
            out.append("}"); i += 2; continue
        out.append(c)
        i += 1
    return "".join(out)
Driver._format_template = _format_template

def _record_fn_hit(self, t, f):
    self.trace_hit_total += 1
    self.trace_counts[f.GetPC()] = self.trace_counts.get(f.GetPC(), 0) + 1
    if self.trace_hits is not None:
        self.trace_hits.append([f.GetPC(), t.GetThreadID()])
Driver._record_fn_hit = _record_fn_hit

def _snap(self):
    """Remember ignore counts before the process resumes, to tell later which breakpoints that
    share a site with a logpoint really asked to stop (LLDB lists every owner of the site)."""
    self.ign = {}
    if not self.bp_extra and not self.trace_bps:
        return
    t = self.target
    if t is None or not t.IsValid():
        return
    # Only user breakpoints matter here; trace runs can hold 100 000+ breakpoints.
    for bid in list(self.bp_specs.keys()) + list(self.bp_extra.keys()):
        bp = t.FindBreakpointByID(bid)
        if bp.IsValid():
            self.ign[bid] = bp.GetIgnoreCount()
Driver._snap = _snap

def _would_stop(self, bid, f):
    bp = self.target.FindBreakpointByID(bid)
    if not bp.IsValid() or not bp.IsEnabled():
        return False
    before = getattr(self, "ign", {}).get(bid)
    now = bp.GetIgnoreCount()
    if before is not None and before > now:
        return False
    cond = bp.GetCondition()
    if cond:
        try:
            o = lldb.SBExpressionOptions()
            o.SetTimeoutInMicroSeconds(500000)
            o.SetIgnoreBreakpoints(True)
            v = f.EvaluateExpression(cond, o)
            if not v.GetError().Fail():
                e = lldb.SBError()
                if v.GetValueAsUnsigned(e, 1) == 0 and e.Success():
                    return False
        except Exception:
            pass
    return True
Driver._would_stop = _would_stop

def _handle_stop(self):
    """True when every reason for this stop was a logpoint, an auto-continue breakpoint or a
    function-trace breakpoint (after logging and running commands), so the process should go on."""
    p = self.process
    if p is None or p.GetState() != lldb.eStateStopped:
        return False
    stopping = False
    handled = False
    for t in p:
        r = t.GetStopReason()
        if r in (lldb.eStopReasonInvalid, lldb.eStopReasonNone):
            continue
        if r != lldb.eStopReasonBreakpoint:
            stopping = True
            continue
        data = [t.GetStopReasonDataAtIndex(i) for i in range(t.GetStopReasonDataCount())]
        # Internal breakpoints have negative ids, which arrive as large unsigned numbers.
        ids = sorted(set(int(x) for x in data[0::2] if 0 < int(x) < 0x80000000))
        if not ids:
            stopping = True
            continue
        f = t.GetFrameAtIndex(0)
        for bid in ids:
            if bid in self.trace_bps:
                if self._trace_hit(bid, t, f):
                    handled = True
                else:
                    stopping = True
                continue
            ex = self.bp_extra.get(bid)
            if not ex:
                if not self._would_stop(bid, f):
                    continue
                stopping = True
                continue
            p.SetSelectedThread(t)
            if ex.get("log"):
                self._log(bid, t, f, "log", self._format_template(f, ex["log"]))
            for c in ex.get("commands") or []:
                ro = _run_command(self, c)
                text = (ro.GetOutput() or "") + (ro.GetError() or "")
                self._log(bid, t, f, "command", "(lldb) %s\n%s" % (c, text.rstrip()))
            if ex.get("continue"):
                handled = True
            else:
                stopping = True
    return handled and not stopping
Driver._handle_stop = _handle_stop

_orig_wait = Driver.wait
def _pro_wait(self, timeout):
    deadline = time.time() + max(0.0, float(timeout))
    while True:
        timed = _orig_wait(self, max(0.0, deadline - time.time()))
        if timed or self.cancel or not self.alive():
            return timed
        if not self._handle_stop():
            return False
        self._snap()
        err = self.process.Continue()
        if err.Fail():
            return False
Driver.wait = _pro_wait

_orig_state = Driver.state
def _pro_state(self, timed_out=False):
    r = _orig_state(self, timed_out)
    if self.log:
        r["log"] = list(self.log)
        self.log.clear()
    return r
Driver.state = _pro_state

_orig_stop_info = Driver.stop_info
def _pro_stop_info(self):
    d = _orig_stop_info(self)
    if d and d.get("reason") == "watchpoint":
        t = self.process.GetThreadByID(int(d["thread_id"]))
        if t.IsValid() and t.GetStopReasonDataCount() > 0:
            d["watchpoint_ids"] = [int(t.GetStopReasonDataAtIndex(0))]
    return d
Driver.stop_info = _pro_stop_info

_orig_dispatch = Driver.dispatch
def _pro_dispatch(self, req):
    if req.get("cmd") != "interrupt":
        self.cancel = False
        try:
            self._snap()
        except Exception:
            pass
    _orig_dispatch(self, req)
Driver.dispatch = _pro_dispatch

_orig_write_memory = Driver.cmd_write_memory
def _pro_write_memory(self, a):
    self.insn_cache.clear()
    return _orig_write_memory(self, a)
Driver.cmd_write_memory = _pro_write_memory

# ---------- breakpoints: hit counts, ignore counts, logpoints, commands ----------
_orig_bp_info = Driver.bp_info
def _pro_bp_info(self, bp):
    d = _orig_bp_info(self, bp)
    d["ignore_count"] = bp.GetIgnoreCount()
    ex = self.bp_extra.get(bp.GetID()) or {}
    if ex.get("log"):
        d["log"] = ex["log"]
    if ex.get("commands"):
        d["commands"] = list(ex["commands"])
    if ex.get("auto_continue"):
        d["auto_continue"] = True
    return d
Driver.bp_info = _pro_bp_info

def _apply_bp_options(self, bp, a):
    if a.get("ignore_count") is not None:
        bp.SetIgnoreCount(int(a["ignore_count"]))
    if a.get("enabled") is not None:
        bp.SetEnabled(bool(a["enabled"]))
    if a.get("condition") is not None:
        bp.SetCondition(str(a["condition"]) if a["condition"] else None)
    ex = dict(self.bp_extra.get(bp.GetID()) or {})
    if a.get("log") is not None:
        ex["log"] = str(a["log"])
    if a.get("commands") is not None:
        ex["commands"] = [str(c) for c in a["commands"] if str(c).strip()]
    if a.get("auto_continue") is not None:
        ex["auto_continue"] = bool(a["auto_continue"])
    if not ex.get("log"):
        ex.pop("log", None)
    if not ex.get("commands"):
        ex.pop("commands", None)
    if not ex.get("auto_continue"):
        ex.pop("auto_continue", None)
    # A logpoint logs and continues; commands alone stop unless auto_continue.
    ex["continue"] = bool(ex.get("auto_continue") or ex.get("log"))
    if ex.get("log") or ex.get("commands") or ex.get("auto_continue"):
        self.bp_extra[bp.GetID()] = ex
    else:
        self.bp_extra.pop(bp.GetID(), None)

_orig_bp_set = Driver.cmd_breakpoint_set
def _pro_bp_set(self, a):
    d = _orig_bp_set(self, a)
    bp = self.target.FindBreakpointByID(int(d["id"]))
    _apply_bp_options(self, bp, a)
    return self.bp_info(bp)
Driver.cmd_breakpoint_set = _pro_bp_set

def _cmd_breakpoint_modify(self, a):
    t = self.require_target()
    bp = t.FindBreakpointByID(int(a["target_id"]))
    if not bp.IsValid() or bp.GetID() in self.trace_bps:
        raise DriverError("no breakpoint %s" % a["target_id"], "not_found")
    _apply_bp_options(self, bp, a)
    return self.bp_info(bp)
Driver.cmd_breakpoint_modify = _cmd_breakpoint_modify

def _pro_bp_remove(self, a):
    # `id` is the request id; the breakpoint comes as target_id.
    t = self.require_target()
    bid = int(a["target_id"])
    if bid in self.trace_bps or not t.BreakpointDelete(bid):
        raise DriverError("no breakpoint %d" % bid, "not_found")
    self.bp_specs.pop(bid, None)
    self.bp_extra.pop(bid, None)
    return {"removed": bid}
Driver.cmd_breakpoint_remove = _pro_bp_remove

def _pro_bp_list(self, a):
    t = self.require_target()
    out = []
    for i in range(t.GetNumBreakpoints()):
        bp = t.GetBreakpointAtIndex(i)
        if bp.GetID() not in self.trace_bps:
            out.append(self.bp_info(bp))
    return {"breakpoints": out}
Driver.cmd_breakpoint_list = _pro_bp_list

# ---------- watchpoints ----------
def _wp_info(self, w):
    spec = self.wp_specs.get(w.GetID()) or {}
    kind = spec.get("kind")
    if kind is None:
        try:
            r, wr = bool(w.IsWatchingReads()), bool(w.IsWatchingWrites())
            kind = "read_write" if r and wr else ("read" if r else "write")
        except Exception:
            pass
    return {"id": w.GetID(), "address": hx(w.GetWatchAddress()), "size": w.GetWatchSize(),
            "kind": kind, "enabled": bool(w.IsEnabled()), "hit_count": w.GetHitCount(),
            "ignore_count": w.GetIgnoreCount(), "condition": w.GetCondition(), "spec": spec.get("spec")}
Driver._wp_info = _wp_info

def _cmd_watchpoint_set(self, a):
    t = self.require_target()
    self.require_stopped()
    kind = str(a.get("kind") or "write")
    if kind not in ("read", "write", "read_write", "modify"):
        raise DriverError("kind must be read, write, read_write or modify", "invalid_argument")
    read = kind in ("read", "read_write")
    write = kind in ("write", "read_write", "modify")
    err = lldb.SBError()
    if a.get("variable"):
        f = self.frame(a.get("thread_id"), a.get("frame", 0))
        v = f.GetValueForVariablePath(str(a["variable"]))
        if v is None or not v.IsValid() or v.GetError().Fail():
            raise DriverError("no variable '%s' in the frame" % a["variable"], "not_found")
        w = v.Watch(True, read, write, err)
        spec = "variable %s" % a["variable"]
    else:
        addr = parse_addr(a["address"])
        size = int(a.get("size") or 8)
        w = None
        if hasattr(lldb, "SBWatchpointOptions") and hasattr(t, "WatchpointCreateByAddress"):
            # "write" stops on every store; "modify" only when the value changes (LLDB's default).
            o = lldb.SBWatchpointOptions()
            o.SetWatchpointTypeRead(read)
            if write:
                o.SetWatchpointTypeWrite(lldb.eWatchpointWriteTypeOnModify if kind == "modify" else lldb.eWatchpointWriteTypeAlways)
            else:
                o.SetWatchpointTypeWrite(lldb.eWatchpointWriteTypeDisabled)
            w = t.WatchpointCreateByAddress(addr, size, o, err)
        else:
            w = t.WatchAddress(addr, size, read, write, err)
        spec = "%s 0x%x/%d" % (kind, addr, size)
    if err.Fail() or w is None or not w.IsValid():
        raise DriverError("could not set the watchpoint: %s" % (err.GetCString() or "unsupported size, alignment or count of hardware watchpoints"), "invalid_argument")
    if a.get("condition"):
        w.SetCondition(str(a["condition"]))
    if a.get("ignore_count"):
        w.SetIgnoreCount(int(a["ignore_count"]))
    self.wp_specs[w.GetID()] = {"spec": spec, "kind": kind}
    return self._wp_info(w)
Driver.cmd_watchpoint_set = _cmd_watchpoint_set

def _cmd_watchpoint_modify(self, a):
    t = self.require_target()
    w = t.FindWatchpointByID(int(a["target_id"]))
    if not w.IsValid():
        raise DriverError("no watchpoint %s" % a["target_id"], "not_found")
    if a.get("enabled") is not None:
        w.SetEnabled(bool(a["enabled"]))
    if a.get("condition") is not None:
        w.SetCondition(str(a["condition"]) if a["condition"] else None)
    if a.get("ignore_count") is not None:
        w.SetIgnoreCount(int(a["ignore_count"]))
    return self._wp_info(w)
Driver.cmd_watchpoint_modify = _cmd_watchpoint_modify

def _cmd_watchpoint_remove(self, a):
    t = self.require_target()
    wid = int(a["target_id"])
    if not t.DeleteWatchpoint(wid):
        raise DriverError("no watchpoint %d" % wid, "not_found")
    self.wp_specs.pop(wid, None)
    return {"removed": wid}
Driver.cmd_watchpoint_remove = _cmd_watchpoint_remove

def _cmd_watchpoint_list(self, a):
    t = self.require_target()
    return {"watchpoints": [self._wp_info(t.GetWatchpointAtIndex(i)) for i in range(t.GetNumWatchpoints())]}
Driver.cmd_watchpoint_list = _cmd_watchpoint_list

# ---------- evaluate ----------
def _value_info(v, depth, maxc):
    d = {"name": v.GetName(), "type": v.GetTypeName(), "value": v.GetValue(), "summary": v.GetSummary()}
    err = v.GetError()
    if err.Fail():
        d["error"] = (err.GetCString() or "?").strip()
        return d
    try:
        if v.GetByteSize() <= 8 and (v.GetNumChildren() == 0 or v.TypeIsPointerType()):
            e = lldb.SBError()
            u = v.GetValueAsUnsigned(e, 0)
            if e.Success():
                d["u64"] = "0x%x" % u
    except Exception:
        pass
    n = v.GetNumChildren()
    if n:
        d["num_children"] = n
        if depth > 0:
            d["children"] = [_value_info(v.GetChildAtIndex(i), depth - 1, maxc) for i in range(min(n, maxc))]
    return d

def _cmd_evaluate(self, a):
    self.require_stopped()
    f = self.frame(a.get("thread_id"), a.get("frame", 0))
    expr = str(a["expression"])
    run_code = a.get("run_code", True)
    depth = int(a.get("depth", 1))
    maxc = int(a.get("max_children", 32))
    v = None
    if not run_code:
        pv = f.GetValueForVariablePath(expr.strip())
        if pv is not None and pv.IsValid() and not pv.GetError().Fail():
            v = pv
    if v is None:
        o = lldb.SBExpressionOptions()
        o.SetTimeoutInMicroSeconds(int(float(a.get("timeout", 5)) * 1000000))
        o.SetUnwindOnError(True)
        o.SetIgnoreBreakpoints(True)
        o.SetTryAllThreads(bool(run_code))
        if not run_code:
            try:
                o.SetAllowJIT(False)
            except Exception:
                pass
        if a.get("language"):
            o.SetLanguage(lldb.SBLanguageRuntime.GetLanguageTypeFromString(str(a["language"])))
        v = f.EvaluateExpression(expr, o)
        self.drain()
    d = _value_info(v, depth, maxc)
    d["expression"] = expr
    d["thread_id"] = f.GetThread().GetThreadID()
    d["frame"] = f.GetFrameID()
    return d
Driver.cmd_evaluate = _cmd_evaluate

# ---------- instruction decoding (for call detection and memory-write capture) ----------
def _insn(self, pc):
    c = self.insn_cache.get(pc)
    if c is not None:
        return c
    t = self.target
    mn, ops, size = "", "", 0
    try:
        insns = t.ReadInstructions(lldb.SBAddress(pc, t), 1, "intel")
        if insns.GetSize() > 0:
            i = insns.GetInstructionAtIndex(0)
            mn = (i.GetMnemonic(t) or "").strip().lower()
            ops = (i.GetOperands(t) or "").strip()
            size = i.GetByteSize()
    except Exception:
        pass
    rep = False
    while mn in X86_PREFIXES and ops:
        if mn.startswith("rep"):
            rep = True
        parts = ops.split(None, 1)
        mn = parts[0].lower()
        ops = parts[1] if len(parts) > 1 else ""
    c = (mn, ops, size, rep)
    if len(self.insn_cache) > 200000:
        self.insn_cache.clear()
    self.insn_cache[pc] = c
    return c
Driver._insn = _insn

def _parse_imm(s):
    s = s.strip().lstrip("#").strip()
    neg = s.startswith("-")
    s = s.lstrip("+-").strip()
    try:
        v = int(s, 0)
    except ValueError:
        return None
    return -v if neg else v

A64_SIZE = {"x": 8, "w": 4, "q": 16, "d": 8, "s": 4, "h": 2, "b": 1, "v": 16}

def _a64_reg(regs, name):
    n = name.strip().lower()
    if n in ("sp", "wsp"):
        return regs.get("sp")
    if n in ("xzr", "wzr"):
        return 0
    if n == "fp":
        n = "x29"
    if n == "lr":
        n = "x30"
    if len(n) > 1 and n[0] in "xw" and n[1:].isdigit():
        k = int(n[1:])
        v = regs.get("x%d" % k)
        if v is None and k == 29:
            v = regs.get("fp")
        if v is None and k == 30:
            v = regs.get("lr")
        if v is not None and n[0] == "w":
            v &= 0xffffffff
        return v
    return None

def _a64_stores(mn, ops, regs):
    """[(address, size)] written by an arm64 instruction; [] for none; None if undecodable."""
    m = mn
    atomic = m.startswith(("cas", "swp", "ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin", "stadd", "stclr", "steor", "stset", "stsmax", "stsmin", "stumax", "stumin"))
    if not (m.startswith("st") or atomic) or m.startswith(("stg", "st2g", "stz")):
        return []
    lb = ops.find("[")
    rb = ops.find("]", lb + 1)
    if lb < 0 or rb < 0:
        return None
    inner = [x.strip() for x in ops[lb + 1:rb].split(",")]
    base = _a64_reg(regs, inner[0])
    if base is None:
        return None
    off = 0
    if len(inner) > 1:
        o = inner[1]
        if o.startswith("#"):
            off = _parse_imm(o)
            if off is None:
                return None
        else:
            rv = _a64_reg(regs, o)
            if rv is None:
                return None
            ext = (inner[2] if len(inner) > 2 else "").lower()
            if o.lower().startswith("w") and "sxtw" in ext and rv & 0x80000000:
                rv -= 1 << 32
            mm = re.search(r"#\s*(0x[0-9a-f]+|\d+)", ext)
            off = rv << (int(mm.group(1), 0) if mm else 0)
    addr = (base + off) & MASK64
    head = ops[:lb]
    if "{" in head:
        lst = head[head.find("{") + 1:head.find("}")] if "}" in head else ""
        regs_in = [x.strip() for x in lst.replace(" - ", ",").split(",") if x.strip()]
        lane = re.search(r"\}\s*\[", head) is not None
        if lane:
            el = regs_in[0].split(".")[-1][-1:] if regs_in else "b"
            return [(addr, A64_SIZE.get(el, 1) * max(1, len(regs_in)))]
        per = 8 if any(s.endswith((".8b", ".4h", ".2s", ".1d")) for s in regs_in) else 16
        return [(addr, per * max(1, len(regs_in)))]
    rl = [x.strip() for x in head.split(",") if x.strip()]
    if m.startswith(("stxr", "stlxr", "stxp", "stlxp")):
        rl = rl[1:]
    if not rl:
        return None
    if m.endswith("b") and not m.endswith("sb"):
        size = 1
    elif m.endswith("h") and not m.endswith("sh"):
        size = 2
    else:
        size = A64_SIZE.get(rl[0][:1].lower())
        if size is None:
            return None
    if m.startswith(("stp", "stnp", "stxp", "stlxp", "stgp", "casp")):
        size *= 2
    return [(addr, size)]

X86_PTR = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "tbyte": 10, "fword": 6,
           "xmmword": 16, "oword": 16, "ymmword": 32, "zmmword": 64}
X86_SUB = {}
for _r in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
    X86_SUB["e" + _r] = ("r" + _r, 0xffffffff)
    X86_SUB[_r] = ("r" + _r, 0xffff)
for _k in range(8, 16):
    X86_SUB["r%dd" % _k] = ("r%d" % _k, 0xffffffff)
    X86_SUB["r%dw" % _k] = ("r%d" % _k, 0xffff)

def _x86_reg(regs, name, next_pc):
    n = name.strip().lower()
    if n in ("rip", "eip"):
        return next_pc
    if n in regs:
        return regs[n]
    s = X86_SUB.get(n)
    if s and s[0] in regs:
        return regs[s[0]] & s[1]
    return None

def _x86_addr(expr, regs, next_pc):
    if ":" in expr:
        seg, expr = expr.split(":", 1)
        if seg.strip().lower() in ("fs", "gs"):
            return None
    total = 0
    for term in expr.replace("-", "+-").split("+"):
        term = term.strip()
        if not term:
            continue
        neg = term.startswith("-")
        term = term.lstrip("-").strip()
        if "*" in term:
            a, b = [x.strip() for x in term.split("*", 1)]
            ra, rb = _x86_reg(regs, a, next_pc), _x86_reg(regs, b, next_pc)
            if ra is not None and rb is None:
                rb = _parse_imm(b)
                v = None if rb is None else ra * rb
            elif rb is not None and ra is None:
                ra = _parse_imm(a)
                v = None if ra is None else ra * rb
            else:
                v = None
        else:
            v = _x86_reg(regs, term, next_pc)
            if v is None:
                v = _parse_imm(term)
        if v is None:
            return None
        total += -v if neg else v
    return total & MASK64

def _split_ops(ops):
    out, depth, cur = [], 0, ""
    for ch in ops:
        if ch in "[(":
            depth += 1
        elif ch in "])":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out

def _x86_stores(mn, ops, regs, pc, size, rep):
    m = mn
    next_pc = pc + size
    sp = regs.get("rsp")
    if m.startswith(("push", "call")):
        if sp is None:
            return None
        n = 2 if m in ("pushw",) else 8
        return [((sp - n) & MASK64, n)]
    if m in ("stosb", "stosw", "stosd", "stosq", "movsb", "movsw", "movsq") or (m == "movsd" and "xmm" not in ops):
        el = {"b": 1, "w": 2, "d": 4, "q": 8}[m[-1]]
        cnt = regs.get("rcx", 1) if rep else 1
        di = regs.get("rdi")
        if di is None:
            return None
        n = el * cnt
        if n > 4096 or (regs.get("rflags", 0) >> 10) & 1:
            return None
        return [(di, n)] if n else []
    lst = _split_ops(ops)
    if not lst or "[" not in lst[0]:
        return []
    if (m.startswith("cmp") and not m.startswith("cmpxchg")) or m in ("test", "bt", "ptest", "lea", "vptest") \
            or m.startswith(("ucomis", "comis", "vucomis", "vcomis", "jmp", "prefetch", "clflush", "nop", "fld", "fild", "fcom", "ficom", "fadd", "fsub", "fmul", "fdiv", "lgdt", "lidt", "verr", "verw", "ldmxcsr", "fldcw", "fldenv", "frstor")):
        return []
    first = lst[0]
    w = None
    for k, v in X86_PTR.items():
        if re.search(r"\b%s\s+ptr\b" % k, first.lower()):
            w = v
            break
    if w is None:
        return None
    inner = first[first.find("[") + 1:first.rfind("]")]
    seg = first[:first.find("[")].lower()
    if "fs:" in seg or "gs:" in seg:
        return None
    a = _x86_addr(inner, regs, next_pc)
    if a is None:
        return None
    return [(a, w)]

def _stores(self, mn, ops, regs, pc, size, rep):
    if not mn:
        return None
    triple = (self.target.GetTriple() or "").lower()
    try:
        if triple.startswith(("arm64", "aarch64")):
            return _a64_stores(mn, ops, regs)
        if triple.startswith("x86_64"):
            return _x86_stores(mn, ops, regs, pc, size, rep)
    except Exception:
        return None
    return None
Driver._stores = _stores

def _gpr(self, f):
    """General-purpose registers as {name: int}: 8-byte registers plus the flags register."""
    regs = {}
    sets = f.GetRegisters()
    if sets.GetSize() == 0:
        return regs
    rs = sets.GetValueAtIndex(0)
    for j in range(rs.GetNumChildren()):
        v = rs.GetChildAtIndex(j)
        n = v.GetName()
        if v.GetByteSize() == 8 or n in ("cpsr", "rflags", "eflags"):
            e = lldb.SBError()
            u = v.GetValueAsUnsigned(e, 0)
            if e.Success():
                regs[n] = u
    return regs
Driver._gpr = _gpr

def _read(self, addr, n):
    e = lldb.SBError()
    d = self.process.ReadMemory(addr, n, e)
    if e.Fail() or d is None:
        return None
    return bytes(d).hex()

def _user_bp_addresses(self):
    """Load address -> ids of enabled stopping (non-logpoint) user breakpoints."""
    out = {}
    t = self.target
    for i in range(t.GetNumBreakpoints()):
        bp = t.GetBreakpointAtIndex(i)
        if not bp.IsEnabled() or bp.GetID() in self.trace_bps:
            continue
        ex = self.bp_extra.get(bp.GetID()) or {}
        if ex.get("continue"):
            continue
        for j in range(bp.GetNumLocations()):
            la = bp.GetLocationAtIndex(j).GetLoadAddress()
            if la != lldb.LLDB_INVALID_ADDRESS:
                out.setdefault(la, []).append(bp.GetID())
    return out

def _logpoint_map(self):
    """Load address -> logpoint/auto-continue breakpoint ids (single steps never trip them)."""
    out = {}
    t = self.target
    for bid, ex in self.bp_extra.items():
        if not ex.get("continue"):
            continue
        bp = t.FindBreakpointByID(bid)
        if not bp.IsValid() or not bp.IsEnabled():
            continue
        for j in range(bp.GetNumLocations()):
            la = bp.GetLocationAtIndex(j).GetLoadAddress()
            if la != lldb.LLDB_INVALID_ADDRESS:
                out.setdefault(la, []).append(bid)
    return out

def _emulate_logpoints(self, t, f, bids):
    for bid in bids:
        # Conditions, ignore counts and hit counts apply as for a real hit.
        if not self._emu_fire(bid, f):
            continue
        ex = self.bp_extra.get(bid) or {}
        if ex.get("log"):
            self._log(bid, t, f, "log", self._format_template(f, ex["log"]))
        for c in ex.get("commands") or []:
            ro = _run_command(self, c)
            text = (ro.GetOutput() or "") + (ro.GetError() or "")
            self._log(bid, t, f, "command", "(lldb) %s\n%s" % (c, text.rstrip()))

def _line_key(f):
    le = f.GetLineEntry()
    if not le.IsValid() or not le.GetFileSpec().IsValid() or le.GetLine() == 0:
        return None
    return (le.GetFileSpec().fullpath, le.GetLine())

def _step_wait(self, t, deadline):
    """Wait for a step; returns a stop-reason string when the trace must end, else None."""
    timed = _orig_wait(self, max(0.1, deadline - time.time()))
    if timed:
        try:
            self.process.SendAsyncInterrupt()
        except Exception:
            pass
        _orig_wait(self, 5)
        return "timeout"
    if not self.alive():
        return "exited"
    r = t.GetStopReason()
    if r in (lldb.eStopReasonTrace, lldb.eStopReasonPlanComplete, lldb.eStopReasonNone, lldb.eStopReasonInvalid):
        return None
    if r == lldb.eStopReasonBreakpoint and self._handle_stop():
        return None
    return REASON_NAMES.get(r, str(r))

def _sync_stop_reason(self, t):
    if not self.alive():
        return "exited"
    s = self.process.GetState()
    if s not in STOPPED_STATES:
        return "running"
    r = t.GetStopReason()
    if r in (lldb.eStopReasonTrace, lldb.eStopReasonPlanComplete, lldb.eStopReasonNone, lldb.eStopReasonInvalid):
        return None
    if r == lldb.eStopReasonBreakpoint and self._handle_stop():
        return None
    return REASON_NAMES.get(r, str(r))

def _cmd_trace(self, a):
    p = self.require_stopped()
    t = self.thread(a.get("thread_id"))
    max_steps = max(1, int(a.get("max_steps", 10000)))
    max_events = max(1, int(a.get("max_events", 100000)))
    record = bool(a.get("record"))
    lo = parse_addr(a["range_start"]) if a.get("range_start") is not None else None
    hi = parse_addr(a["range_end"]) if a.get("range_end") is not None else None
    until = set(parse_addr(x) for x in (a.get("until") or []))
    until_sp = parse_addr(a["until_sp"]) if a.get("until_sp") is not None else None
    line_mode = a.get("line_step")
    out_of_range = a.get("out_of_range") or "step_out"
    if record and out_of_range == "step_out":
        out_of_range = "follow"
    stop_at_bps = a.get("stop_at_breakpoints", True)
    step_over = bool(a.get("step_over_calls")) and not record
    deadline = time.time() + float(a.get("timeout", 30))
    sync = a.get("sync", True)
    bp_addrs = _user_bp_addresses(self) if stop_at_bps else {}
    lp_map = _logpoint_map(self)
    sw_watch = bool(a.get("sw_watch")) and any(w["method"] == "step" and w["enabled"] for w in self.sw.values())
    snaps = self._thread_snapshots(t.GetThreadID()) if record else None
    pcs = collections.deque(maxlen=max_events)
    calls = collections.deque(maxlen=max_events)
    records = []
    cov = {}
    in_range_total = 0
    steps = 0
    reason = "max_steps"
    f0 = t.GetFrameAtIndex(0)
    start_sp = f0.GetSP()
    start_line = _line_key(f0) if line_mode else None
    if line_mode and start_line is None:
        # No line information: "over" behaves like instruction_over, "into" like one instruction.
        if line_mode == "over":
            a["instruction_over"] = True
        else:
            max_steps = 1
        line_mode = None
    if a.get("instruction_over"):
        mn0, _, sz0, _ = self._insn(f0.GetPC())
        if mn0 in CALL_MN:
            until.add(f0.GetPC() + sz0)
            until_sp = start_sp
        else:
            max_steps = 1
    if a.get("step_out"):
        f1 = t.GetFrameAtIndex(1)
        if not f1.IsValid():
            raise DriverError("no caller frame to step out to", "invalid_argument")
        until.add(f1.GetPC())
        until_sp = start_sp
    self.tracing = True
    if lo is not None and not (lo <= f0.GetPC() < hi):
        # Run natively to the start of the range, then trace.
        entry = self.target.BreakpointCreateByAddress(lo)
        try:
            self.drain()
            p.Continue()
            timed = self.wait(max(0.1, deadline - time.time()))
        finally:
            self.target.BreakpointDelete(entry.GetID())
        if timed:
            try:
                self.process.SendAsyncInterrupt()
            except Exception:
                pass
            _orig_wait(self, 5)
        if timed or not self.alive() or self.cancel or t.GetFrameAtIndex(0).GetPC() != lo:
            self.tracing = False
            res = self.state(False)
            why = "timeout" if timed else ("exited" if not self.alive() else ("interrupted" if self.cancel else "stopped"))
            res["trace"] = {"steps": 0, "reason": why, "pcs": [], "dropped": 0, "total": 0, "calls": [], "records": [], "coverage": []}
            return res
        f0 = t.GetFrameAtIndex(0)
        start_sp = f0.GetSP()
        start_line = _line_key(f0) if line_mode else None
    emulated = [b for ids in lp_map.values() for b in ids] + [b for ids in bp_addrs.values() for b in ids]
    self._suspend_sites(emulated)
    try:
        while steps < max_steps:
            if self.cancel:
                reason = "interrupted"
                break
            if time.time() > deadline:
                reason = "timeout"
                break
            f = t.GetFrameAtIndex(0)
            pc = f.GetPC()
            mn, ops, sz, rep = self._insn(pc)
            in_range = lo is None or lo <= pc < hi
            if in_range:
                pcs.append(pc)
                in_range_total += 1
                cov[pc] = cov.get(pc, 0) + 1
            before = self._gpr(f) if (record or sw_watch) else None
            vnames = self._vec_names(mn, ops) if record else []
            vbefore = self._vec_read(f, vnames) if vnames else {}
            stores = None
            if sw_watch and mn not in ("svc", "syscall", "sysenter", "int"):
                # None (unknown, or a system call that may write anywhere) makes the watch compare.
                stores = self._stores(mn, ops, before, pc, sz, rep)
            mem = []
            complete = True
            if record:
                st = self._stores(mn, ops, before, pc, sz, rep)
                if st is None:
                    complete = False
                    st = []
                for (addr, n) in st:
                    old = _read(self, addr, n) if 0 < n <= 4096 else None
                    if old is None:
                        complete = False
                    else:
                        mem.append([hx(addr), old])
            is_call = mn in CALL_MN
            if sync:
                # Synchronous single step: LLDB waits for the stop itself (much faster than a
                # listener round trip per instruction).
                self.dbg.SetAsync(False)
                try:
                    t.StepInstruction(step_over)
                finally:
                    self.dbg.SetAsync(True)
                why = _sync_stop_reason(self, t)
            else:
                self.drain()
                t.StepInstruction(step_over)
                why = _step_wait(self, t, deadline)
            steps += 1
            if why == "exited":
                reason = why
                break
            fn = t.GetFrameAtIndex(0)
            npc = fn.GetPC()
            if record:
                after = self._gpr(fn)
                changed = [[k, before[k], v] for k, v in after.items() if k in before and before[k] != v]
                for m in mem:
                    m.append(_read(self, parse_addr(m[0]), len(m[1]) // 2) or "")
                vafter = self._vec_read(fn, vnames) if vnames else {}
                vchanged = [[k, vbefore[k], vafter[k]] for k in vnames if k in vbefore and k in vafter and vbefore[k] != vafter[k]]
                records.append({"pc": hx(pc), "next_pc": hx(npc), "text": (mn + " " + ops).strip(),
                                "changed": [[k, "0x%x" % b, "0x%x" % v] for k, b, v in changed],
                                "vector": vchanged,
                                "memory": mem, "complete": complete, "thread_id": t.GetThreadID()})
            if is_call and not step_over and (in_range or (lo is not None and lo <= npc < hi)):
                calls.append([in_range_total, pc, npc])
            if sw_watch and why is None:
                fired = self._sw_check(t, fn, stores)
                if fired:
                    self.sw_stop = {"thread_id": t.GetThreadID(), "ids": fired}
                    reason = "watchpoint"
                    break
            if why is not None:
                reason = why
                break
            if npc in lp_map:
                _emulate_logpoints(self, t, fn, lp_map[npc])
            sp = fn.GetSP()
            if npc in until and (until_sp is None or sp >= until_sp):
                reason = "until"
                break
            if line_mode:
                if line_mode == "into" or sp >= start_sp:
                    k = _line_key(fn)
                    if k is not None and k != start_line:
                        reason = "line"
                        break
            if npc in bp_addrs and any([self._emu_fire(b, fn) for b in bp_addrs[npc]]):
                reason = "breakpoint"
                break
            if lo is not None and not (lo <= npc < hi):
                if in_range and is_call and out_of_range == "step_out":
                    # The callee runs natively: its breakpoints and logpoints fire for real.
                    self._resume_sites()
                    self.drain()
                    t.StepOut()
                    why = _step_wait(self, t, deadline)
                    self._suspend_sites(emulated)
                    if why is not None:
                        reason = why
                        break
                    if not (lo <= t.GetFrameAtIndex(0).GetPC() < hi):
                        reason = "left_range"
                        break
                elif out_of_range == "stop" or (out_of_range == "step_out" and not is_call):
                    reason = "left_range"
                    break
    finally:
        self._resume_sites()
        self.tracing = False
    if records and snaps:
        records[0]["threads"] = snaps
    res = self.state(False)
    res["trace"] = {"steps": steps, "reason": reason, "pcs": list(pcs), "dropped": max(0, in_range_total - len(pcs)),
                    "total": in_range_total, "calls": list(calls), "records": records,
                    "coverage": [[k, v] for k, v in cov.items()]}
    return res
Driver.cmd_trace = _cmd_trace

def _cmd_trace_functions(self, a):
    p = self.require_stopped()
    t = self.require_target()
    m = self.main_module_obj()
    ids = []
    for x in a.get("file_addresses") or []:
        if m is None:
            break
        sb = m.ResolveFileAddress(parse_addr(x))
        if sb.IsValid():
            bp = t.BreakpointCreateBySBAddress(sb)
            if bp.IsValid():
                ids.append(bp.GetID())
    for x in a.get("load_addresses") or []:
        bp = t.BreakpointCreateByAddress(parse_addr(x))
        if bp.IsValid():
            ids.append(bp.GetID())
    for bid in ids:
        self.trace_bps[bid] = True
    self.trace_hits = collections.deque(maxlen=max(1, int(a.get("max_hits", 100000))))
    self.trace_hit_total = 0
    self.trace_counts = {}
    reason = "stopped"
    self.tracing = True
    try:
        self.drain()
        err = p.Continue()
        if err.Fail():
            raise DriverError("continue failed: %s" % err.GetCString())
        timed = self.wait(a.get("timeout", 30))
        if timed:
            try:
                self.process.SendAsyncInterrupt()
            except Exception:
                pass
            _orig_wait(self, 5)
            reason = "timeout"
        elif self.cancel:
            reason = "interrupted"
        elif not self.alive():
            reason = "exited"
        if self.alive() and self.process.GetState() == lldb.eStateStopped and self.process.GetSelectedThread().GetStopReason() == lldb.eStopReasonBreakpoint:
            reason = "breakpoint"
    finally:
        self.tracing = False
        for bid in ids:
            t.BreakpointDelete(bid)
            self.trace_bps.pop(bid, None)
    hits = list(self.trace_hits)
    total = self.trace_hit_total
    self.trace_hits = None
    res = self.state(False)
    res["trace"] = {"reason": reason, "hits": hits, "total": total, "functions": len(ids),
                    "coverage": [[k, v] for k, v in self.trace_counts.items()]}
    return res
Driver.cmd_trace_functions = _cmd_trace_functions

def _cmd_restore(self, a):
    self.require_stopped()
    t = self.thread(a.get("thread_id"))
    p = self.process
    p.SetSelectedThread(t)
    errors = []
    for addr, old in a.get("memory") or []:
        e = lldb.SBError()
        p.WriteMemory(parse_addr(addr), bytes.fromhex(old), e)
        if e.Fail():
            errors.append("memory 0x%x: %s" % (parse_addr(addr), e.GetCString()))
    regs = a.get("registers") or []
    # The program counter last, so the frame stays valid while the others are written.
    regs = sorted(regs, key=lambda r: r[0] in ("pc", "rip"))
    t.SetSelectedFrame(0)
    for name, val in regs:
        # `register write` (unlike SBValue.SetValueFromCString) flushes the thread's cached
        # frames, so the next stop report shows the restored pc.
        ro = _run_command(self, "register write %s 0x%x" % (name, parse_addr(val)))
        if not ro.Succeeded():
            f = t.GetFrameAtIndex(0)
            v = f.FindRegister(str(name))
            e = lldb.SBError()
            if v is None or not v.IsValid() or not (v.SetValueFromCString("0x%x" % parse_addr(val), e) and e.Success()):
                errors.append("register %s" % name)
    self.insn_cache.clear()
    r = self.state(False)
    if errors:
        r["restore_errors"] = errors
    return r
Driver.cmd_restore = _cmd_restore

def _reader(q, drv):
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            emit({"id": None, "ok": False, "error": "malformed request", "code": "invalid_argument"})
            continue
        if req.get("cmd") == "interrupt":
            if drv.waiting or drv.tracing:
                drv.cancel = True
            if drv.waiting or getattr(drv, "bp_tracing", False):
                try:
                    drv.process.SendAsyncInterrupt()
                except Exception:
                    pass
        q.put(req)
    q.put(None)
"""#
}
