// Driver extension for block tracing, function call/return tracing, emulated breakpoint hits,
// software watchpoints and all-thread snapshots. Appended after `ProDriverSource.python` (same
// module), so it can wrap `Driver` methods before `__lldb_init_module` runs the request loop.
//
// New commands:
//   trace_blocks       breakpoints on basic-block starts (from See's CFG) that count and continue;
//                      indirect branches are single-stepped once to learn their target
//   trace_functions    (replaces the pro version) entry breakpoints plus return-address
//                      breakpoints and a per-thread shadow stack: entries, returns, call edges;
//                      symbolic breakpoints in any module; no count cap (created in batches)
//   sw_watch_set       software watchpoint: page protection (mprotect + fault handling) or
//                      single-step comparison
// Trace breakpoints are kept in `trace_bps` (id -> kind: fn, block, indirect, ret, until) and
// dispatched from the pro wait loop through `_trace_hit`.

enum TraceDriverSource {
    static let python = #"""

# ---------------- block tracing, call edges, software watchpoints ----------------
INDIRECT_JMP = set(["br", "braa", "brab", "braaz", "brabz", "jmp", "jmpq"])
SW_WATCH_BASE = 100000
TRACE_LIST_MAX = 1000000

_trace_orig_init = Driver.__init__
def _trace_init(self):
    _trace_orig_init(self)
    self.trace_once = False
    self.trace_returns = False
    self.trace_stop = None
    self.until_info = {}
    self.leave_at = None
    self.shadow = {}
    self.ret_bps = {}
    self.trace_edges = {}
    self.trace_ret_total = 0
    self.indirect = None
    self.block_addrs = set()
    self.trace_range = None
    self.trace_user_bps = {}
    self.sym_cache = {}
    self.emu_hits = {}
    self.emu_suspended = set()
    self.sw = {}
    self.sw_next = SW_WATCH_BASE + 1
    self.sw_stop = None
    self.page_size = None
    self.protected = {}
    self.trace_sites = {}
    self.single_cache = {}
    self.step_depth = 0
Driver.__init__ = _trace_init

# ---------- emulated breakpoint hits (single steps never trip breakpoints) ----------
def _cond_true(self, f, cond):
    if not cond:
        return True
    try:
        o = lldb.SBExpressionOptions()
        o.SetTimeoutInMicroSeconds(500000)
        o.SetIgnoreBreakpoints(True)
        v = f.EvaluateExpression(cond, o)
        if v.GetError().Fail():
            return True
        e = lldb.SBError()
        return not (v.GetValueAsUnsigned(e, 1) == 0 and e.Success())
    except Exception:
        return True
Driver._cond_true = _cond_true

def _suspend_sites(self, ids):
    """Disable breakpoints whose hits the single-step loop emulates. Left enabled, a site where a
    condition or logpoint expression was evaluated is re-reported by the next step (a double hit)."""
    for bid in ids:
        bp = self.target.FindBreakpointByID(bid)
        if bp.IsValid() and bp.IsEnabled():
            bp.SetEnabled(False)
            self.emu_suspended.add(bid)
Driver._suspend_sites = _suspend_sites

def _resume_sites(self):
    for bid in list(self.emu_suspended):
        bp = self.target.FindBreakpointByID(bid)
        if bp.IsValid():
            bp.SetEnabled(True)
    self.emu_suspended = set()
Driver._resume_sites = _resume_sites

def _emu_fire(self, bid, f):
    """Apply a breakpoint's condition, hit count and ignore count to a hit the driver noticed
    itself (the pc reached the site by single-stepping). True when the hit counts as a stop."""
    bp = self.target.FindBreakpointByID(bid)
    if not bp.IsValid() or not (bp.IsEnabled() or bid in self.emu_suspended):
        return False
    if not self._cond_true(f, bp.GetCondition()):
        return False
    self.emu_hits[bid] = self.emu_hits.get(bid, 0) + 1
    n = bp.GetIgnoreCount()
    if n > 0:
        bp.SetIgnoreCount(n - 1)
        return False
    return True
Driver._emu_fire = _emu_fire

_trace_orig_bp_info = Driver.bp_info
def _trace_bp_info(self, bp):
    d = _trace_orig_bp_info(self, bp)
    extra = self.emu_hits.get(bp.GetID(), 0)
    if extra:
        d["hit_count"] = int(d.get("hit_count") or 0) + extra
    return d
Driver.bp_info = _trace_bp_info

# ---------- trace breakpoint dispatch ----------
def _ret_addr(self, f):
    trip = (self.target.GetTriple() or "").lower()
    e = lldb.SBError()
    v = None
    if trip.startswith(("arm64", "aarch64")):
        r = f.FindRegister("lr")
        if r is None or not r.IsValid():
            r = f.FindRegister("x30")
        if r is not None and r.IsValid():
            v = r.GetValueAsUnsigned(e, 0)
    elif trip.startswith("x86_64"):
        v = self.process.ReadPointerFromMemory(f.GetSP(), e)
    if not v or e.Fail():
        return None
    try:
        v = self.process.FixCodeAddress(v)
    except Exception:
        pass
    return v

def _push_call(self, t, f):
    ret = _ret_addr(self, f)
    if not ret:
        return
    sp = f.GetSP()
    fn = f.GetPC()
    tid = t.GetThreadID()
    st = self.shadow.setdefault(tid, [])
    # Frames entered below this one returned unseen (tail calls, longjmp): drop them.
    while st and st[-1][2] < sp:
        st.pop()
    st.append([fn, ret, sp])
    if len(st) > 100000:
        del st[0]
    k = (ret, fn)
    if k not in self.trace_edges:
        _sym(self, ret)
    self.trace_edges[k] = self.trace_edges.get(k, 0) + 1
    if ret not in self.ret_bps:
        bp = self.target.BreakpointCreateByAddress(ret)
        if bp.IsValid():
            self.ret_bps[ret] = bp.GetID()
            self.trace_bps[bp.GetID()] = "ret"
            self.trace_sites[ret] = bp.GetID()

def _ret_hit(self, t, f):
    tid = t.GetThreadID()
    sp = f.GetSP()
    pc = f.GetPC()
    st = self.shadow.get(tid) or []
    for i in range(len(st) - 1, -1, -1):
        if st[i][1] == pc and st[i][2] <= sp:
            fn = st[i][0]
            del st[i:]
            self.trace_ret_total += 1
            if self.trace_hits is not None:
                self.trace_hits.append([fn, tid, pc])
            return

def _record_block(self, t, f, pc):
    self.trace_hit_total += 1
    self.trace_counts[pc] = self.trace_counts.get(pc, 0) + 1
    if self.trace_hits is not None:
        self.trace_hits.append([pc, t.GetThreadID()])

def _indirect_hit(self, t, f):
    """Single-step an indirect branch once to learn its target; add a block breakpoint there."""
    site = f.GetPC()
    was_async = self.dbg.GetAsync()
    self.dbg.SetAsync(False)
    try:
        t.StepInstruction(False)
    finally:
        self.dbg.SetAsync(was_async)
    self.drain()
    if not self.alive():
        self.trace_stop = "exited"
        return False
    r = t.GetStopReason()
    if r not in (lldb.eStopReasonTrace, lldb.eStopReasonPlanComplete, lldb.eStopReasonNone,
                 lldb.eStopReasonInvalid, lldb.eStopReasonBreakpoint):
        self.trace_stop = REASON_NAMES.get(r, str(r))
        return False
    fn = t.GetFrameAtIndex(0)
    tgt = fn.GetPC()
    if self.indirect is not None and len(self.indirect) < TRACE_LIST_MAX:
        self.indirect.append([site, tgt, t.GetThreadID()])
    if tgt in self.trace_user_bps and any([self._emu_fire(b, fn) for b in self.trace_user_bps[tgt]]):
        self.trace_stop = "breakpoint"
        return False
    rng = self.trace_range
    if tgt in self.block_addrs:
        _record_block(self, t, fn, tgt)
    elif rng is not None and rng[0] <= tgt < rng[1]:
        # A target the CFG did not know: count it now and break there from now on.
        self.block_addrs.add(tgt)
        bp = self.target.BreakpointCreateByAddress(tgt)
        if bp.IsValid():
            self.trace_bps[bp.GetID()] = "block"
            self.trace_sites[tgt] = bp.GetID()
            self.trace_dynamic += 1
        _record_block(self, t, fn, tgt)
    return True

def _trace_hit(self, bid, t, f, landed=False):
    """A trace breakpoint was hit (or, with `landed`, the driver's own step reached its site).
    True: record and go on; False: the trace ends here."""
    kind = self.trace_bps.get(bid)
    if kind == "until":
        lab, min_sp = self.until_info.get(bid, ("until", None))
        if min_sp is not None and f.GetSP() < min_sp:
            return _step_on(self, t) if landed else True
        self.trace_stop = lab
        return False
    if kind == "ret":
        _ret_hit(self, t, f)
        return _step_on(self, t) if landed else True
    if kind == "indirect":
        return _indirect_hit(self, t, f)
    pc = f.GetPC()
    if kind == "block":
        _record_block(self, t, f, pc)
        if self.leave_at is not None and pc == self.leave_at:
            # First entry of a traced function: end the trace when it returns.
            self.leave_at = None
            ret = _ret_addr(self, f)
            if ret:
                bp = self.target.BreakpointCreateByAddress(ret)
                if bp.IsValid():
                    self.trace_bps[bp.GetID()] = "until"
                    self.trace_sites[ret] = bp.GetID()
                    self.until_info[bp.GetID()] = ("left_range", f.GetSP())
    else:
        self._record_fn_hit(t, f)
        _sym(self, pc)
        if self.trace_returns:
            _push_call(self, t, f)
    if self.trace_once:
        bp = self.target.FindBreakpointByID(bid)
        if bp.IsValid():
            bp.SetEnabled(False)
    if landed or (kind == "block" and _single_insn(self, pc)):
        return _step_on(self, t)
    return True
Driver._trace_hit = _trace_hit

def _single_insn(self, pc):
    """A block of one instruction (a branch, or followed directly by another block start)."""
    c = self.single_cache.get(pc)
    if c is None:
        c = False
        ins = self.target.ReadInstructions(lldb.SBAddress(pc, self.target), 1)
        if ins.GetSize():
            i = ins.GetInstructionAtIndex(0)
            c = bool(i.DoesBranch()) or (pc + i.GetByteSize()) in self.block_addrs
        self.single_cache[pc] = c
    return c

def _step_on(self, t):
    """Step one instruction on the driver's side and handle a trace site it lands on.
    LLDB steps a thread over the breakpoint it stopped at with one instruction step, and when
    that step lands on another breakpoint site it does not always report that hit, so
    one-instruction blocks (and a site reached by this step) are stepped here."""
    if self.step_depth > 256:
        return True
    self.step_depth += 1
    try:
        was_async = self.dbg.GetAsync()
        self.dbg.SetAsync(False)
        try:
            t.StepInstruction(False)
        finally:
            self.dbg.SetAsync(was_async)
        if not self.alive():
            self.trace_stop = "exited"
            return False
        r = t.GetStopReason()
        if r not in (lldb.eStopReasonTrace, lldb.eStopReasonPlanComplete, lldb.eStopReasonNone,
                     lldb.eStopReasonInvalid, lldb.eStopReasonBreakpoint):
            self.trace_stop = REASON_NAMES.get(r, str(r))
            return False
        fn = t.GetFrameAtIndex(0)
        npc = fn.GetPC()
        if npc in self.trace_user_bps and any([self._emu_fire(b, fn) for b in self.trace_user_bps[npc]]):
            self.trace_stop = "breakpoint"
            return False
        nb = self.trace_sites.get(npc)
        if nb is None or nb not in self.trace_bps or not self.target.FindBreakpointByID(nb).IsEnabled():
            return True
        return self._trace_hit(nb, t, fn, landed=True)
    finally:
        self.step_depth -= 1

# ---------- breakpoint batches ----------
def _bp_batch(self, kind, file_addrs, load_addrs, deadline):
    """Create one breakpoint per address in batches (draining LLDB's events between batches)."""
    ids = []
    t = self.target
    m = self.main_module_obj()
    n = 0
    for x in file_addrs:
        if m is None:
            break
        sb = m.ResolveFileAddress(parse_addr(x))
        if sb.IsValid():
            bp = t.BreakpointCreateBySBAddress(sb)
            if bp.IsValid():
                ids.append(bp.GetID())
                self.trace_bps[bp.GetID()] = kind
        n += 1
        if n % 2000 == 0:
            self.drain()
            if time.time() > deadline:
                return ids, False
    for x in load_addrs:
        bp = t.BreakpointCreateByAddress(parse_addr(x))
        if bp.IsValid():
            ids.append(bp.GetID())
            self.trace_bps[bp.GetID()] = kind
        n += 1
        if n % 2000 == 0:
            self.drain()
            if time.time() > deadline:
                return ids, False
    self.drain()
    return ids, True

def _symbol_bps(self, names):
    """Breakpoints by symbol name in any module ("name" or "module`name"), placed on the first
    instruction (not after the prologue) so the return address is still where the ABI puts it."""
    ids = []
    t = self.target
    _run_command(self, "settings set target.skip-prologue false")
    try:
        for s in names:
            s = str(s).strip()
            if not s:
                continue
            if "`" in s:
                mod, name = s.split("`", 1)
                bp = t.BreakpointCreateByName(name, mod)
            else:
                bp = t.BreakpointCreateByName(s)
            if bp.IsValid():
                ids.append(bp.GetID())
                self.trace_bps[bp.GetID()] = "fn"
    finally:
        _run_command(self, "settings set target.skip-prologue true")
    return ids

def _sym(self, pc):
    s = self.sym_cache.get(pc)
    if s is None:
        s = ""
        try:
            a = lldb.SBAddress(pc, self.target)
            mod = a.GetModule()
            if not self.is_main(mod):
                sym = a.GetSymbol()
                name = sym.GetName() if sym.IsValid() else None
                off = pc - sym.GetStartAddress().GetLoadAddress(self.target) if sym.IsValid() else 0
                s = "%s`%s%s" % (mod.GetFileSpec().GetFilename() if mod.IsValid() else "?",
                                 name or hx(pc), ("+%d" % off) if name and off else "")
        except Exception:
            s = ""
        if len(self.sym_cache) > 200000:
            self.sym_cache.clear()
        self.sym_cache[pc] = s
    return s

def _trace_reset(self, a):
    self.trace_hits = collections.deque(maxlen=max(1, int(a.get("max_hits", 100000))))
    self.trace_hit_total = 0
    self.trace_counts = {}
    self.trace_stop = None
    self.until_info = {}
    self.leave_at = None
    self.shadow = {}
    self.ret_bps = {}
    self.trace_edges = {}
    self.trace_ret_total = 0
    self.indirect = []
    self.trace_dynamic = 0
    self.trace_user_bps = _user_bp_addresses(self)
    self.trace_sites = {}
    self.single_cache = {}
    self.step_depth = 0

def _trace_sites(self):
    """Load address -> id of every trace breakpoint."""
    out = {}
    for bid, kind in self.trace_bps.items():
        bp = self.target.FindBreakpointByID(bid)
        for i in range(bp.GetNumLocations() if bp.IsValid() else 0):
            a = bp.GetLocationAtIndex(i).GetLoadAddress()
            if a != lldb.LLDB_INVALID_ADDRESS:
                out[a] = bid
    return out

def _parked_hits(self, sites):
    """Threads stopped at a trace site without a breakpoint stop reason. When another thread's
    hit stops the process first, LLDB steps these over their site on resume without reporting
    it, so the hit would be lost; the trace records it before continuing."""
    out = []
    for th in self.process:
        if th.GetStopReason() not in (lldb.eStopReasonInvalid, lldb.eStopReasonNone):
            continue
        bid = sites.get(th.GetFrameAtIndex(0).GetPC())
        if bid is not None and self.trace_bps.get(bid) in ("block", "fn") and self.target.FindBreakpointByID(bid).IsEnabled():
            out.append((bid, th))
    return out

def _run_bp_trace(self, ids, a, deadline, setup_ok):
    """Continue with the trace breakpoints in place until the process stops for another reason,
    exits, an `until` breakpoint is reached, or the deadline passes. Removes every trace breakpoint."""
    p = self.process
    t = self.target
    reason = "stopped"
    self.tracing = True
    self.bp_tracing = True
    self.bp_timed_out = False
    def on_deadline():
        self.bp_timed_out = True
        try:
            p.SendAsyncInterrupt()
        except Exception:
            pass
    timer = None
    try:
        if not setup_ok:
            reason = "timeout"
        else:
            # Synchronous continues: each trace stop is handled without a listener round trip,
            # several times faster than waiting for async events. A timer interrupts at the
            # deadline; debug_interrupt interrupts through the request reader.
            self.drain()
            sites = self.trace_sites = _trace_sites(self)
            self.dbg.SetAsync(False)
            timer = threading.Timer(max(0.1, deadline - time.time()), on_deadline)
            timer.daemon = True
            timer.start()
            while True:
                self._snap()
                err = p.Continue()
                if not self.alive():
                    reason = "exited"
                    break
                if err.Fail() and p.GetState() not in STOPPED_STATES:
                    raise DriverError("continue failed: %s" % err.GetCString())
                if self.bp_timed_out:
                    reason = "timeout"
                    break
                if self.cancel:
                    reason = "interrupted"
                    break
                if p.GetState() not in STOPPED_STATES:
                    continue
                parked = _parked_hits(self, sites)
                if self._handle_stop():
                    for bid, th in parked:
                        self._trace_hit(bid, th, th.GetFrameAtIndex(0))
                    continue
                if self.trace_stop:
                    reason = self.trace_stop
                else:
                    r = p.GetSelectedThread().GetStopReason()
                    reason = "breakpoint" if r == lldb.eStopReasonBreakpoint else REASON_NAMES.get(r, "stopped")
                break
    finally:
        if timer is not None:
            timer.cancel()
        self.dbg.SetAsync(True)
        self.bp_tracing = False
        self.tracing = False
        n = 0
        for bid in list(self.trace_bps.keys()):
            t.BreakpointDelete(bid)
            n += 1
            if n % 2000 == 0:
                self.drain()
        self.trace_bps = {}
        self.ret_bps = {}
        self.until_info = {}
        self.block_addrs = set()
        self.trace_range = None
        self.trace_once = False
        self.trace_returns = False
        self.drain()
    hits = list(self.trace_hits)
    self.trace_hits = None
    syms = {}
    for pc in list(self.trace_counts.keys()) + [k[0] for k in self.trace_edges.keys()]:
        if len(syms) >= 20000:
            break
        s = self.sym_cache.get(pc)
        if s:
            syms[pc] = s
    out = {"reason": reason, "hits": hits, "total": self.trace_hit_total,
           "coverage": [[k, v] for k, v in self.trace_counts.items()],
           "returns_total": self.trace_ret_total,
           "edges": [[k[0], k[1], v] for k, v in self.trace_edges.items()],
           "indirect": self.indirect or [], "dynamic_blocks": self.trace_dynamic,
           "symbols": [[k, v] for k, v in syms.items()]}
    self.indirect = None
    self.trace_edges = {}
    self.shadow = {}
    return reason, out

def _cmd_trace_functions_v2(self, a):
    self.require_stopped()
    self.require_target()
    deadline = time.time() + float(a.get("timeout", 30))
    _trace_reset(self, a)
    self.trace_once = bool(a.get("once"))
    self.trace_returns = bool(a.get("returns", True)) and not self.trace_once
    t0 = time.time()
    ids, ok = _bp_batch(self, "fn", a.get("file_addresses") or [], a.get("load_addresses") or [], deadline)
    if ok:
        ids += _symbol_bps(self, a.get("symbols") or [])
    setup = time.time() - t0
    reason, out = _run_bp_trace(self, ids, a, deadline, ok)
    res = self.state(False)
    out["functions"] = len(ids)
    out["setup_seconds"] = round(setup, 3)
    res["trace"] = out
    return res
Driver.cmd_trace_functions = _cmd_trace_functions_v2

def _cmd_trace_blocks(self, a):
    self.require_stopped()
    self.require_target()
    t = self.thread(a.get("thread_id"))
    deadline = time.time() + float(a.get("timeout", 30))
    _trace_reset(self, a)
    self.trace_once = bool(a.get("once"))
    lo = parse_addr(a["range_start"]) if a.get("range_start") is not None else None
    hi = parse_addr(a["range_end"]) if a.get("range_end") is not None else None
    self.trace_range = (lo, hi) if lo is not None and hi is not None else None
    t0 = time.time()
    ids, ok = _bp_batch(self, "block", a.get("file_addresses") or [], a.get("load_addresses") or [], deadline)
    for bid in ids:
        bp = self.target.FindBreakpointByID(bid)
        for j in range(bp.GetNumLocations()):
            la = bp.GetLocationAtIndex(j).GetLoadAddress()
            if la != lldb.LLDB_INVALID_ADDRESS:
                self.block_addrs.add(la)
    if ok:
        # Only indirect jumps need a step; returns leave the range or land on a known block.
        ind = [x for x in (a.get("indirect_load") or []) if self._insn(parse_addr(x))[0] in INDIRECT_JMP]
        more, ok = _bp_batch(self, "indirect", [], ind, deadline)
        ids += more
    for x in a.get("until") or []:
        bp = self.target.BreakpointCreateByAddress(parse_addr(x))
        if bp.IsValid():
            self.trace_bps[bp.GetID()] = "until"
            self.until_info[bp.GetID()] = ("until", None)
    f0 = t.GetFrameAtIndex(0)
    pc0 = f0.GetPC()
    if self.trace_range is not None and lo <= pc0 < hi:
        # Already inside: end when the current frame returns.
        f1 = t.GetFrameAtIndex(1)
        if a.get("leave_on_return", True) and f1.IsValid():
            bp = self.target.BreakpointCreateByAddress(f1.GetPC())
            if bp.IsValid():
                self.trace_bps[bp.GetID()] = "until"
                self.until_info[bp.GetID()] = ("left_range", f0.GetSP())
    elif a.get("leave_on_return", True) and a.get("function_entry") is not None:
        self.leave_at = parse_addr(a["function_entry"])
    # Continuing never trips a breakpoint at the current pc: count the current block now.
    if pc0 in self.block_addrs:
        _record_block(self, t, f0, pc0)
    setup = time.time() - t0
    reason, out = _run_bp_trace(self, ids, a, deadline, ok)
    res = self.state(False)
    out["blocks"] = len(ids)
    out["setup_seconds"] = round(setup, 3)
    res["trace"] = out
    return res
Driver.cmd_trace_blocks = _cmd_trace_blocks

# ---------- software watchpoints ----------
def _page_size(self):
    if self.page_size:
        return self.page_size
    ps = 0
    try:
        f = self.process.GetSelectedThread().GetFrameAtIndex(0)
        o = lldb.SBExpressionOptions()
        o.SetTimeoutInMicroSeconds(2000000)
        o.SetIgnoreBreakpoints(True)
        v = f.EvaluateExpression("(int)getpagesize()", o)
        self.drain()
        if not v.GetError().Fail():
            ps = int(v.GetValueAsSigned(0))
    except Exception:
        ps = 0
    if ps <= 0 or ps & (ps - 1):
        ps = 16384 if (self.target.GetTriple() or "").startswith(("arm64", "aarch64")) else 4096
    self.page_size = ps
    return ps

def _mprotect(self, addr, size, prot):
    f = self.process.GetSelectedThread().GetFrameAtIndex(0)
    o = lldb.SBExpressionOptions()
    o.SetTimeoutInMicroSeconds(3000000)
    o.SetUnwindOnError(True)
    o.SetIgnoreBreakpoints(True)
    # Only this thread runs the call: others would fault on the page meanwhile.
    o.SetTryAllThreads(False)
    o.SetStopOthers(True)
    v = f.EvaluateExpression("(int)mprotect((void *)0x%x, (unsigned long)0x%x, %d)" % (addr, size, prot), o)
    self.drain()
    return (not v.GetError().Fail()) and v.GetValueAsSigned(-1) == 0, (v.GetError().GetCString() or "").strip()

def _page_prot(self, page):
    """Protection a watched page needs: none when a page watch reads, else read-only."""
    ps = _page_size(self)
    prot = 1
    for w in self.sw.values():
        if w["method"] != "page" or not w["enabled"]:
            continue
        if w["address"] < page + ps and page < w["address"] + w["size"]:
            if w["kind"] in ("read", "read_write"):
                prot = 0
    return prot

def _watch_pages(self, w):
    ps = _page_size(self)
    first = w["address"] & ~(ps - 1)
    last = (w["address"] + w["size"] - 1) & ~(ps - 1)
    return range(first, last + 1, ps)

def _sync_pages(self):
    """Protect every page a page-method watchpoint covers; restore pages none covers any more."""
    ps = _page_size(self)
    want = set()
    for w in self.sw.values():
        if w["method"] == "page" and w["enabled"]:
            want.update(_watch_pages(self, w))
    errors = []
    for page in list(self.protected.keys()):
        if page not in want:
            ok, _ = _mprotect(self, page, ps, self.protected[page])
            self.protected.pop(page, None)
    for page in want:
        if page not in self.protected:
            info = lldb.SBMemoryRegionInfo()
            orig = 3
            if self.process.GetMemoryRegionInfo(page, info).Success():
                orig = (1 if info.IsReadable() else 0) | (2 if info.IsWritable() else 0) | (4 if info.IsExecutable() else 0)
            self.protected[page] = orig
        ok, err = _mprotect(self, page, ps, _page_prot(self, page))
        if not ok:
            errors.append("0x%x: %s" % (page, err or "mprotect failed"))
    return errors

def _sw_info(self, w):
    return {"id": w["id"], "address": hx(w["address"]), "size": w["size"], "kind": w["kind"],
            "enabled": w["enabled"], "hit_count": w["hits"], "ignore_count": w["ignore"],
            "condition": w.get("condition"), "spec": "software (%s) %s 0x%x/%d" % (w["method"], w["kind"], w["address"], w["size"]),
            "software": True, "method": w["method"]}

def _cmd_sw_watch_set(self, a):
    self.require_stopped()
    addr = parse_addr(a["address"])
    size = int(a.get("size") or 8)
    kind = str(a.get("kind") or "write")
    method = str(a.get("method") or "step")
    if kind not in ("read", "write", "read_write", "modify"):
        raise DriverError("kind must be read, write, read_write or modify", "invalid_argument")
    if method not in ("step", "page"):
        raise DriverError("method must be step or page", "invalid_argument")
    if method == "step" and kind in ("read", "read_write"):
        raise DriverError("single-step watchpoints see stores only; use method=page for reads", "invalid_argument")
    if not 1 <= size <= 1 << 20:
        raise DriverError("size must be 1 byte … 1 MiB", "invalid_argument")
    old = _read(self, addr, size)
    if old is None:
        raise DriverError("cannot read 0x%x/%d" % (addr, size), "invalid_argument")
    w = {"id": self.sw_next, "address": addr, "size": size, "kind": kind, "method": method, "old": old,
         "condition": str(a["condition"]) if a.get("condition") else None,
         "ignore": int(a.get("ignore_count") or 0), "hits": 0, "enabled": True}
    self.sw_next += 1
    self.sw[w["id"]] = w
    if method == "page":
        errors = _sync_pages(self)
        if errors:
            self.sw.pop(w["id"], None)
            _sync_pages(self)
            raise DriverError("could not protect the page: %s" % "; ".join(errors), "invalid_argument")
    return _sw_info(self, w)
Driver.cmd_sw_watch_set = _cmd_sw_watch_set

def _sw_fire(self, w, f):
    if not self._cond_true(f, w.get("condition")):
        return False
    w["hits"] += 1
    if w["ignore"] > 0:
        w["ignore"] -= 1
        return False
    return True

def _sw_check(self, t, f, stores):
    """After one instruction: compare step-method watches. `stores` are the decoded store ranges
    (None: unknown). Returns the ids that fire."""
    fired = []
    for w in self.sw.values():
        if w["method"] != "step" or not w["enabled"]:
            continue
        a, n = w["address"], w["size"]
        touched = stores is not None and any(s < a + n and a < s + k for (s, k) in stores)
        if stores == [] and not touched:
            continue
        new = _read(self, a, n)
        changed = new is not None and new != w["old"]
        if new is not None:
            w["old"] = new
        if changed or (w["kind"] == "write" and touched):
            if _sw_fire(self, w, f):
                fired.append(w["id"])
    return fired
Driver._sw_check = _sw_check

def _sw_fault(self, t):
    """EXC_BAD_ACCESS on a page protected for a watchpoint: lift the protection, single-step the
    access, protect again, and decide whether a watchpoint fires. None: not ours; [] go on; ids."""
    data = [t.GetStopReasonDataAtIndex(i) for i in range(t.GetStopReasonDataCount())]
    if len(data) < 3 or int(data[0]) != 1 or not self.protected:
        return None
    ps = _page_size(self)
    addr = int(data[2])
    page = addr & ~(ps - 1)
    if page not in self.protected:
        return None
    f = t.GetFrameAtIndex(0)
    pc = f.GetPC()
    mn, ops, sz, rep = self._insn(pc)
    regs = self._gpr(f)
    st = self._stores(mn, ops, regs, pc, sz, rep)
    if _page_prot(self, page) == 1:
        is_write = True
    else:
        is_write = st is not None and any(s <= addr < s + k for (s, k) in st)
    olds = {}
    for w in self.sw.values():
        if w["method"] == "page" and w["enabled"]:
            olds[w["id"]] = _read_unprotected(self, w)
    opened = [page]
    # mprotect runs on the selected thread: use the faulting one.
    self.process.SetSelectedThread(t)
    _mprotect(self, page, ps, self.protected[page])
    was_async = self.dbg.GetAsync()
    for _ in range(4):
        self.dbg.SetAsync(False)
        try:
            t.StepInstruction(False)
        finally:
            self.dbg.SetAsync(was_async)
        self.drain()
        if not self.alive():
            break
        if t.GetStopReason() != lldb.eStopReasonException:
            break
        d2 = [t.GetStopReasonDataAtIndex(i) for i in range(t.GetStopReasonDataCount())]
        p2 = int(d2[2]) & ~(ps - 1) if len(d2) >= 3 else None
        if p2 is None or p2 not in self.protected or p2 in opened:
            break
        opened.append(p2)
        _mprotect(self, p2, ps, self.protected[p2])
    for pg in opened:
        _mprotect(self, pg, ps, _page_prot(self, pg))
    if not self.alive():
        return []
    fn = t.GetFrameAtIndex(0)
    fired = []
    for w in self.sw.values():
        if w["method"] != "page" or not w["enabled"]:
            continue
        a, n = w["address"], w["size"]
        hit_range = a <= addr < a + n or (is_write and st and any(s < a + n and a < s + k for (s, k) in st))
        if not hit_range:
            continue
        new = _read_unprotected(self, w)
        changed = new is not None and olds.get(w["id"]) is not None and new != olds[w["id"]]
        if new is not None:
            w["old"] = new
        k = w["kind"]
        hit = (k == "read" and not is_write) or (k == "write" and is_write) or k == "read_write" or (k == "modify" and changed)
        if hit and _sw_fire(self, w, fn):
            fired.append(w["id"])
    return fired

def _read_unprotected(self, w):
    # The debugger reads through the task port, which ignores the target's page protection.
    return _read(self, w["address"], w["size"])

def _sw_stop_here(self, t, ids):
    self.sw_stop = {"thread_id": t.GetThreadID(), "ids": ids}

_trace_orig_handle_stop = Driver._handle_stop
def _trace_handle_stop(self):
    """Page-protection faults of software watchpoints are handled (and usually continued) here."""
    p = self.process
    if p is not None and p.GetState() == lldb.eStateStopped and self.protected:
        for t in p:
            if t.GetStopReason() == lldb.eStopReasonException:
                ids = _sw_fault(self, t)
                if ids is None:
                    return False
                if ids:
                    p.SetSelectedThread(t)
                    _sw_stop_here(self, t, ids)
                    return False
                # Not a watched access: let other stop reasons decide; a lone fault continues.
                others = [x for x in p if x.GetThreadID() != t.GetThreadID() and x.GetStopReason() not in (lldb.eStopReasonInvalid, lldb.eStopReasonNone, lldb.eStopReasonTrace, lldb.eStopReasonPlanComplete)]
                if not others:
                    return True
    return _trace_orig_handle_stop(self)
Driver._handle_stop = _trace_handle_stop

_trace_orig_stop_info = Driver.stop_info
def _trace_stop_info(self):
    d = _trace_orig_stop_info(self)
    s = self.sw_stop
    if d and s:
        t = self.process.GetThreadByID(int(s["thread_id"]))
        if t.IsValid():
            self.process.SetSelectedThread(t)
            if int(d.get("thread_id") or 0) != s["thread_id"]:
                d = _trace_orig_stop_info(self)
            d["reason"] = "watchpoint"
            d["watchpoint_ids"] = list(s["ids"])
            d["description"] = "software watchpoint %s" % ", ".join(str(i) for i in s["ids"])
    return d
Driver.stop_info = _trace_stop_info

RESUMING = set(["continue", "step", "trace", "trace_functions", "trace_blocks", "restore", "launch", "attach"])
_trace_orig_dispatch = Driver.dispatch
def _trace_dispatch(self, req):
    if req.get("cmd") in RESUMING:
        self.sw_stop = None
    _trace_orig_dispatch(self, req)
Driver.dispatch = _trace_dispatch

_trace_orig_wp_modify = Driver.cmd_watchpoint_modify
def _trace_wp_modify(self, a):
    wid = int(a["target_id"])
    if wid not in self.sw:
        return _trace_orig_wp_modify(self, a)
    w = self.sw[wid]
    if a.get("enabled") is not None:
        w["enabled"] = bool(a["enabled"])
    if a.get("condition") is not None:
        w["condition"] = str(a["condition"]) or None
    if a.get("ignore_count") is not None:
        w["ignore"] = int(a["ignore_count"])
    if w["method"] == "page" and self.alive():
        _sync_pages(self)
    if w["enabled"]:
        cur = _read(self, w["address"], w["size"])
        if cur is not None:
            w["old"] = cur
    return _sw_info(self, w)
Driver.cmd_watchpoint_modify = _trace_wp_modify

_trace_orig_wp_remove = Driver.cmd_watchpoint_remove
def _trace_wp_remove(self, a):
    wid = int(a["target_id"])
    if wid not in self.sw:
        return _trace_orig_wp_remove(self, a)
    w = self.sw.pop(wid)
    if w["method"] == "page" and self.alive():
        _sync_pages(self)
    return {"removed": wid}
Driver.cmd_watchpoint_remove = _trace_wp_remove

_trace_orig_wp_list = Driver.cmd_watchpoint_list
def _trace_wp_list(self, a):
    r = _trace_orig_wp_list(self, a)
    r["watchpoints"] = list(r.get("watchpoints") or []) + [_sw_info(self, w) for w in self.sw.values()]
    return r
Driver.cmd_watchpoint_list = _trace_wp_list

# ---------- vector / floating-point registers in step records ----------
A64_VEC = re.compile(r"\b[vqdshb]([0-9]|[12][0-9]|3[01])\b")
X86_VEC = re.compile(r"\b[xyz]mm([0-9]|1[0-5])\b")

def _vec_names(self, mn, ops):
    """Full vector registers an instruction names (v0…v31 on arm64, xmm0…xmm15 on x86-64)."""
    text = (ops or "").lower()
    trip = (self.target.GetTriple() or "").lower()
    if trip.startswith(("arm64", "aarch64")):
        return sorted(set("v%s" % m.group(1) for m in A64_VEC.finditer(text)))
    if trip.startswith("x86_64"):
        return sorted(set("xmm%s" % m.group(1) for m in X86_VEC.finditer(text)))
    return []

def _vec_read(self, f, names):
    out = {}
    for n in names:
        v = f.FindRegister(n)
        if v is None or not v.IsValid():
            continue
        e = lldb.SBError()
        d = v.GetData()
        raw = d.ReadRawData(e, 0, d.GetByteSize()) if d.IsValid() else None
        if e.Success() and raw:
            out[n] = bytes(raw).hex()
    return out
Driver._vec_names = _vec_names
Driver._vec_read = _vec_read

def _vec_write(self, t, name, hexbytes):
    """Write a whole vector register with `register write <name> "{0x.. 0x..}"` (bytes in
    memory order). SBValue.SetData on a register value reports success without writing."""
    raw = bytes.fromhex(hexbytes)
    if not raw or not re.match(r"^[a-z]+[0-9]+$", str(name)):
        return False
    self.process.SetSelectedThread(t)
    t.SetSelectedFrame(0)
    ro = _run_command(self, 'register write %s "{%s}"' % (name, " ".join("0x%02x" % b for b in raw)))
    return ro.Succeeded()

def _thread_snapshots(self, skip_tid):
    """General-purpose registers of every other thread (they stay suspended while one thread
    single-steps, so one snapshot per request is their state before each of its records)."""
    out = []
    for th in self.process:
        if th.GetThreadID() == skip_tid:
            continue
        fr = th.GetFrameAtIndex(0)
        if fr.IsValid():
            out.append([th.GetThreadID(), [[k, "0x%x" % v] for k, v in self._gpr(fr).items()]])
    return out
Driver._thread_snapshots = _thread_snapshots

_trace_orig_restore = Driver.cmd_restore
def _trace_restore(self, a):
    errors = []
    snaps = a.get("threads") or []
    if snaps:
        self.require_stopped()
        p = self.process
        for tid, regs in snaps:
            th = p.GetThreadByID(int(tid))
            if not th.IsValid():
                errors.append("thread %s is gone" % tid)
                continue
            p.SetSelectedThread(th)
            th.SetSelectedFrame(0)
            for name, val in sorted(regs, key=lambda r: r[0] in ("pc", "rip")):
                ro = _run_command(self, "register write %s 0x%x" % (name, parse_addr(val)))
                if not ro.Succeeded():
                    errors.append("thread %s register %s" % (tid, name))
    vec = a.get("vector") or []
    if vec:
        t = self.thread(a.get("thread_id"))
        self.process.SetSelectedThread(t)
        for name, val in vec:
            if not _vec_write(self, t, name, str(val)):
                errors.append("register %s" % name)
    r = _trace_orig_restore(self, a)
    if errors:
        r["restore_errors"] = list(r.get("restore_errors") or []) + errors
    return r
Driver.cmd_restore = _trace_restore
"""#
}
