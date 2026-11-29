// The Python driver that runs inside LLDB's embedded interpreter (`xcrun lldb -o "command
// script import …"`). It drives LLDB through the SB API and talks JSON lines over the lldb
// process's stdin/stdout. Every protocol line it writes starts with the record separator
// "\u{1e}SEE " so LLDB's own console chatter on stdout can never be mistaken for a reply.
//
// Requests:  {"id": 7, "cmd": "continue", "timeout": 30, ...}
// Replies:   {"id": 7, "ok": true, "result": {...}}  |  {"id": 7, "ok": false, "error": "...", "code": "..."}
// Events:    {"event": "ready", "version": "lldb-…"}
//
// A reader thread feeds a queue; an `interrupt` that arrives while a continue/step is waiting
// for the process to stop is applied immediately (SBProcess.SendAsyncInterrupt), so the
// in-flight request returns with the stop. EOF on stdin (See went away) kills a launched
// process / detaches from an attached one and exits lldb.

enum DriverSource {
    static let moduleName = "see_lldb_driver"

    static let python = #"""
import lldb, sys, os, json, threading, time, traceback
try:
    import queue
except ImportError:
    import Queue as queue

PREFIX = "\x1eSEE "
_out = sys.__stdout__
_out_lock = threading.Lock()

def emit(obj):
    line = PREFIX + json.dumps(obj, separators=(",", ":")) + "\n"
    with _out_lock:
        _out.write(line)
        _out.flush()

def hx(v):
    if v is None or v == lldb.LLDB_INVALID_ADDRESS:
        return None
    return "0x%x" % v

def parse_addr(v):
    if isinstance(v, int):
        return v
    v = str(v).strip()
    return int(v, 16) if v.lower().startswith("0x") else int(v)

class DriverError(Exception):
    def __init__(self, msg, code="engine_error"):
        Exception.__init__(self, msg)
        self.code = code

def _snake(name):
    out = ""
    for i, c in enumerate(name):
        if c.isupper() and i > 0:
            out += "_"
        out += c.lower()
    return out

STATE_NAMES = {}
for _k in dir(lldb):
    if _k.startswith("eState"):
        STATE_NAMES[getattr(lldb, _k)] = _snake(_k[len("eState"):])
REASON_NAMES = {}
for _k in dir(lldb):
    if _k.startswith("eStopReason"):
        REASON_NAMES[getattr(lldb, _k)] = _snake(_k[len("eStopReason"):])

STOPPED_STATES = (lldb.eStateStopped, lldb.eStateCrashed, lldb.eStateSuspended)
FINAL_STATES = (lldb.eStateExited, lldb.eStateDetached)

class Driver(object):
    def __init__(self):
        self.dbg = lldb.SBDebugger.Create(False)
        self.dbg.SetAsync(True)
        try:
            lldb.SBDebugger.SetInternalVariable("target.disable-aslr", "false", self.dbg.GetInstanceName())
        except Exception:
            pass
        self.listener = lldb.SBListener("see.driver.listener")
        self.target = None
        self.process = None
        self.launched = False
        self.waiting = False
        self.bp_specs = {}

    # ---------- helpers ----------
    def require_target(self):
        if self.target is None or not self.target.IsValid():
            raise DriverError("no target; launch or attach first", "invalid_argument")
        return self.target

    def alive(self):
        p = self.process
        return p is not None and p.IsValid() and p.GetState() not in FINAL_STATES + (lldb.eStateInvalid,)

    def require_process(self):
        if not self.alive():
            raise DriverError("no live process", "invalid_argument")
        return self.process

    def require_stopped(self):
        p = self.require_process()
        if p.GetState() not in STOPPED_STATES:
            raise DriverError("process is %s, not stopped; interrupt it first" % STATE_NAMES.get(p.GetState(), "?"), "invalid_argument")
        return p

    def main_module_obj(self):
        t = self.target
        if t is None or not t.IsValid():
            return None
        m = t.FindModule(t.GetExecutable())
        if not m.IsValid() and t.GetNumModules() > 0:
            m = t.GetModuleAtIndex(0)
        return m if m.IsValid() else None

    def main_module(self):
        m = self.main_module_obj()
        if m is None:
            return None
        hdr = m.GetObjectFileHeaderAddress()
        return {"path": m.GetFileSpec().fullpath, "uuid": m.GetUUIDString(),
                "header_file_address": hx(hdr.GetFileAddress()),
                "header_load_address": hx(hdr.GetLoadAddress(self.target)) if self.alive() else None}

    def is_main(self, mod):
        m = self.main_module_obj()
        if m is None or mod is None or not mod.IsValid():
            return False
        return mod.GetUUIDString() == m.GetUUIDString() and mod.GetFileSpec().fullpath == m.GetFileSpec().fullpath

    def frame_info(self, f):
        mod = f.GetModule()
        le = f.GetLineEntry()
        d = {"index": f.GetFrameID(), "pc": hx(f.GetPC()),
             "file_address": hx(f.GetPCAddress().GetFileAddress()),
             "function": f.GetFunctionName(),
             "module": mod.GetFileSpec().GetFilename() if mod.IsValid() else None,
             "is_main": self.is_main(mod), "inlined": bool(f.IsInlined())}
        if le.IsValid() and le.GetFileSpec().IsValid():
            d["file"] = le.GetFileSpec().fullpath
            d["line"] = le.GetLine()
        return d

    def thread(self, tid):
        p = self.require_process()
        if tid is None:
            t = p.GetSelectedThread()
            if not t.IsValid() and p.GetNumThreads() > 0:
                t = p.GetThreadAtIndex(0)
        else:
            t = p.GetThreadByID(int(tid))
        if not t.IsValid():
            raise DriverError("no thread %s" % tid, "not_found")
        return t

    def frame(self, tid, index):
        t = self.thread(tid)
        f = t.GetFrameAtIndex(int(index or 0))
        if not f.IsValid():
            raise DriverError("no frame %s" % index, "not_found")
        return f

    def stop_info(self):
        p = self.process
        chosen = None
        sel = p.GetSelectedThread()
        if sel.IsValid() and sel.GetStopReason() not in (lldb.eStopReasonInvalid, lldb.eStopReasonNone):
            chosen = sel
        else:
            for t in p:
                if t.GetStopReason() not in (lldb.eStopReasonInvalid, lldb.eStopReasonNone):
                    chosen = t
                    break
        if chosen is None:
            chosen = sel if sel.IsValid() else (p.GetThreadAtIndex(0) if p.GetNumThreads() else None)
        if chosen is None:
            return None
        p.SetSelectedThread(chosen)
        r = chosen.GetStopReason()
        data = [chosen.GetStopReasonDataAtIndex(i) for i in range(chosen.GetStopReasonDataCount())]
        d = {"thread_id": chosen.GetThreadID(), "index_id": chosen.GetIndexID(),
             "reason": REASON_NAMES.get(r, str(r)), "description": chosen.GetStopDescription(512) or None}
        if r == lldb.eStopReasonBreakpoint:
            d["breakpoint_ids"] = [int(x) for x in data[0::2]]
        elif r == lldb.eStopReasonSignal and data:
            d["signal"] = int(data[0])
            try:
                d["signal_name"] = p.GetUnixSignals().GetSignalAsCString(int(data[0]))
            except Exception:
                pass
        elif r == lldb.eStopReasonException and data:
            d["exception_data"] = ["0x%x" % x for x in data]
        f = chosen.GetFrameAtIndex(0)
        if f.IsValid():
            d["frame"] = self.frame_info(f)
        return d

    def state(self, timed_out=False):
        p = self.process
        r = {"timed_out": bool(timed_out)}
        if p is None or not p.IsValid():
            r["state"] = "none"
            r["main_module"] = self.main_module()
            return r
        s = p.GetState()
        r["state"] = STATE_NAMES.get(s, str(s))
        r["pid"] = p.GetProcessID()
        if s == lldb.eStateExited:
            r["exit_status"] = p.GetExitStatus()
            r["exit_description"] = p.GetExitDescription()
        r["main_module"] = self.main_module()
        if s in STOPPED_STATES:
            r["stop"] = self.stop_info()
        return r

    def drain(self):
        ev = lldb.SBEvent()
        while self.listener.GetNextEvent(ev):
            pass

    def wait(self, timeout):
        """Wait until the process stops, exits or detaches. Returns True on timeout."""
        deadline = time.time() + max(0.0, float(timeout))
        ev = lldb.SBEvent()
        self.waiting = True
        try:
            while True:
                if self.process is None or not self.process.IsValid():
                    return False
                remaining = deadline - time.time()
                if remaining <= 0:
                    s = self.process.GetState()
                    return s not in STOPPED_STATES + FINAL_STATES
                if self.listener.WaitForEvent(1, ev):
                    if lldb.SBProcess.EventIsProcessEvent(ev) and (ev.GetType() & lldb.SBProcess.eBroadcastBitStateChanged):
                        s = lldb.SBProcess.GetStateFromEvent(ev)
                        if s == lldb.eStateStopped and lldb.SBProcess.GetRestartedFromEvent(ev):
                            continue
                        if s in STOPPED_STATES + FINAL_STATES:
                            return False
                else:
                    s = self.process.GetState()
                    if s in FINAL_STATES:
                        return False
        finally:
            self.waiting = False

    # ---------- commands ----------
    def cmd_version(self, a):
        return {"version": lldb.SBDebugger.GetVersionString()}

    def cmd_create_target(self, a):
        err = lldb.SBError()
        arch = a.get("arch") or None
        t = self.dbg.CreateTarget(str(a["path"]), arch, None, True, err)
        if not t.IsValid() or err.Fail():
            raise DriverError("could not create target for %s: %s" % (a["path"], err.GetCString() or "unknown error"), "invalid_argument")
        self.target = t
        return {"triple": t.GetTriple(), "main_module": self.main_module()}

    def cmd_launch(self, a):
        t = self.require_target()
        if self.alive():
            raise DriverError("a process is already running in this session", "invalid_argument")
        li = lldb.SBLaunchInfo([str(x) for x in (a.get("args") or [])])
        env = a.get("env") or {}
        if env:
            li.SetEnvironmentEntries(["%s=%s" % (k, v) for k, v in env.items()], True)
        if a.get("cwd"):
            li.SetWorkingDirectory(str(a["cwd"]))
        flags = li.GetLaunchFlags()
        if a.get("stop_at_entry"):
            flags |= lldb.eLaunchFlagStopAtEntry
        if a.get("disable_aslr"):
            flags |= lldb.eLaunchFlagDisableASLR
        else:
            flags &= ~lldb.eLaunchFlagDisableASLR
        li.SetLaunchFlags(flags)
        li.AddOpenFileAction(0, str(a.get("stdin_path") or "/dev/null"), True, False)
        if a.get("stdout_path"):
            li.AddOpenFileAction(1, str(a["stdout_path"]), False, True)
        if a.get("stderr_path"):
            li.AddOpenFileAction(2, str(a["stderr_path"]), False, True)
        li.SetListener(self.listener)
        self.drain()
        err = lldb.SBError()
        p = t.Launch(li, err)
        if err.Fail() or p is None or not p.IsValid():
            raise DriverError("launch failed: %s" % (err.GetCString() or "unknown error"))
        self.process = p
        self.launched = True
        timed = self.wait(a.get("timeout", 30))
        return self.state(timed)

    def cmd_attach(self, a):
        if self.alive():
            raise DriverError("a process is already attached in this session", "invalid_argument")
        if self.target is None or not self.target.IsValid():
            err = lldb.SBError()
            self.target = self.dbg.CreateTarget("", None, None, False, err)
            if not self.target.IsValid():
                self.target = self.dbg.GetDummyTarget()
        if a.get("pid") is not None:
            info = lldb.SBAttachInfo(int(a["pid"]))
        elif a.get("name"):
            info = lldb.SBAttachInfo(str(a["name"]), bool(a.get("wait_for")))
        else:
            raise DriverError("pid or name required", "invalid_argument")
        info.SetListener(self.listener)
        self.drain()
        err = lldb.SBError()
        p = self.target.Attach(info, err)
        if err.Fail() or p is None or not p.IsValid():
            raise DriverError("attach failed: %s" % (err.GetCString() or "unknown error"))
        self.process = p
        self.launched = False
        timed = self.wait(a.get("timeout", 30))
        return self.state(timed)

    def cmd_continue(self, a):
        p = self.require_process()
        if p.GetState() in STOPPED_STATES:
            self.drain()
            err = p.Continue()
            if err.Fail():
                raise DriverError("continue failed: %s" % err.GetCString())
        timed = self.wait(a.get("timeout", 30))
        return self.state(timed)

    def cmd_step(self, a):
        self.require_stopped()
        t = self.thread(a.get("thread_id"))
        kind = a.get("kind", "over")
        self.drain()
        if kind == "into":
            t.StepInto()
        elif kind == "over":
            t.StepOver()
        elif kind == "out":
            t.StepOut()
        elif kind == "instruction":
            t.StepInstruction(False)
        elif kind == "instruction_over":
            t.StepInstruction(True)
        else:
            raise DriverError("unknown step kind %s" % kind, "invalid_argument")
        timed = self.wait(a.get("timeout", 30))
        return self.state(timed)

    def cmd_interrupt(self, a):
        p = self.require_process()
        if p.GetState() not in STOPPED_STATES:
            err = p.Stop()
            if err.Fail() and p.GetState() not in STOPPED_STATES:
                raise DriverError("interrupt failed: %s" % err.GetCString())
            if p.GetState() not in STOPPED_STATES:
                timed = self.wait(a.get("timeout", 10))
                return self.state(timed)
        return self.state(False)

    def cmd_state(self, a):
        return self.state(False)

    def bp_info(self, bp):
        locs = []
        for i in range(bp.GetNumLocations()):
            loc = bp.GetLocationAtIndex(i)
            addr = loc.GetAddress()
            fn = addr.GetFunction()
            sym = addr.GetSymbol()
            mod = addr.GetModule()
            locs.append({"id": loc.GetID(), "load_address": hx(loc.GetLoadAddress()),
                         "file_address": hx(addr.GetFileAddress()), "resolved": bool(loc.IsResolved()),
                         "module": mod.GetFileSpec().GetFilename() if mod.IsValid() else None,
                         "is_main": self.is_main(mod),
                         "function": fn.GetName() if fn.IsValid() else (sym.GetName() if sym.IsValid() else None)})
        return {"id": bp.GetID(), "enabled": bool(bp.IsEnabled()), "hit_count": bp.GetHitCount(),
                "condition": bp.GetCondition(), "one_shot": bool(bp.IsOneShot()),
                "spec": self.bp_specs.get(bp.GetID()), "locations": locs}

    def cmd_breakpoint_set(self, a):
        t = self.require_target()
        if a.get("file_address") is not None:
            m = self.main_module_obj()
            if m is None:
                raise DriverError("no main module to resolve a static address in", "invalid_argument")
            fa = parse_addr(a["file_address"])
            addr = m.ResolveFileAddress(fa)
            if not addr.IsValid():
                raise DriverError("0x%x is not inside the main module" % fa, "invalid_argument")
            bp = t.BreakpointCreateBySBAddress(addr)
            spec = "static 0x%x" % fa
        elif a.get("load_address") is not None:
            la = parse_addr(a["load_address"])
            bp = t.BreakpointCreateByAddress(la)
            spec = "runtime 0x%x" % la
        elif a.get("symbol"):
            bp = t.BreakpointCreateByName(str(a["symbol"]))
            spec = "symbol %s" % a["symbol"]
        else:
            raise DriverError("file_address, load_address or symbol required", "invalid_argument")
        if not bp.IsValid():
            raise DriverError("could not create breakpoint (%s)" % spec)
        if a.get("condition"):
            bp.SetCondition(str(a["condition"]))
        if a.get("one_shot"):
            bp.SetOneShot(True)
        self.bp_specs[bp.GetID()] = spec
        return self.bp_info(bp)

    def cmd_breakpoint_remove(self, a):
        t = self.require_target()
        bid = int(a["id"])
        if not t.BreakpointDelete(bid):
            raise DriverError("no breakpoint %d" % bid, "not_found")
        self.bp_specs.pop(bid, None)
        return {"removed": bid}

    def cmd_breakpoint_list(self, a):
        t = self.require_target()
        return {"breakpoints": [self.bp_info(t.GetBreakpointAtIndex(i)) for i in range(t.GetNumBreakpoints())]}

    def reg(self, v, setname):
        d = {"name": v.GetName(), "value": v.GetValue(), "set": setname, "size": v.GetByteSize()}
        if v.GetByteSize() <= 8 and v.GetNumChildren() == 0:
            err = lldb.SBError()
            u = v.GetValueAsUnsigned(err, 0)
            if err.Success():
                d["u64"] = "0x%x" % u
        return d

    def cmd_registers(self, a):
        self.require_stopped()
        f = self.frame(a.get("thread_id"), a.get("frame", 0))
        out = []
        names = a.get("names")
        if names:
            for n in names:
                v = f.FindRegister(str(n))
                if v is None or not v.IsValid():
                    out.append({"name": n, "error": "unknown register"})
                else:
                    out.append(self.reg(v, None))
        else:
            sets = f.GetRegisters()
            for i in range(sets.GetSize()):
                rs = sets.GetValueAtIndex(i)
                if i > 0 and not a.get("all"):
                    break
                for j in range(rs.GetNumChildren()):
                    out.append(self.reg(rs.GetChildAtIndex(j), rs.GetName()))
        return {"thread_id": f.GetThread().GetThreadID(), "frame": f.GetFrameID(), "registers": out}

    def cmd_read_memory(self, a):
        p = self.require_stopped()
        addr = parse_addr(a["address"])
        size = int(a["size"])
        err = lldb.SBError()
        data = p.ReadMemory(addr, size, err)
        if err.Fail() or data is None:
            raise DriverError("cannot read %d bytes at 0x%x: %s" % (size, addr, err.GetCString()), "invalid_argument")
        return {"address": hx(addr), "size": len(data), "hex": bytes(data).hex()}

    def cmd_write_memory(self, a):
        p = self.require_stopped()
        addr = parse_addr(a["address"])
        data = bytes.fromhex(str(a["hex"]))
        err = lldb.SBError()
        n = p.WriteMemory(addr, data, err)
        if err.Fail():
            raise DriverError("cannot write %d bytes at 0x%x: %s" % (len(data), addr, err.GetCString()), "invalid_argument")
        return {"address": hx(addr), "written": n}

    def cmd_backtrace(self, a):
        self.require_stopped()
        t = self.thread(a.get("thread_id"))
        limit = int(a.get("limit", 64))
        n = t.GetNumFrames()
        frames = [self.frame_info(t.GetFrameAtIndex(i)) for i in range(min(n, limit))]
        return {"thread_id": t.GetThreadID(), "total_frames": n, "frames": frames}

    def cmd_threads(self, a):
        p = self.require_process()
        sel = p.GetSelectedThread()
        stopped = p.GetState() in STOPPED_STATES
        out = []
        for t in p:
            d = {"thread_id": t.GetThreadID(), "index": t.GetIndexID(), "name": t.GetName(),
                 "queue": t.GetQueueName(), "selected": sel.IsValid() and sel.GetThreadID() == t.GetThreadID()}
            if stopped:
                r = t.GetStopReason()
                d["stop_reason"] = REASON_NAMES.get(r, str(r))
                d["frames"] = t.GetNumFrames()
                f = t.GetFrameAtIndex(0)
                if f.IsValid():
                    d["frame"] = self.frame_info(f)
            out.append(d)
        return {"threads": out, "state": STATE_NAMES.get(p.GetState(), "?")}

    def cmd_detach(self, a):
        p = self.require_process()
        self.drain()
        err = p.Detach()
        if err.Fail():
            raise DriverError("detach failed: %s" % err.GetCString())
        self.wait(a.get("timeout", 5))
        return self.state(False)

    def cmd_kill(self, a):
        p = self.require_process()
        self.drain()
        err = p.Kill()
        if err.Fail() and self.alive():
            raise DriverError("kill failed: %s" % err.GetCString())
        if self.alive():
            self.wait(a.get("timeout", 5))
        return self.state(False)

    def cleanup(self):
        try:
            if self.alive():
                if self.launched:
                    self.process.Kill()
                else:
                    self.process.Detach()
        except Exception:
            pass
        try:
            lldb.SBDebugger.Destroy(self.dbg)
        except Exception:
            pass

    def dispatch(self, req):
        rid = req.get("id")
        cmd = req.get("cmd", "")
        fn = getattr(self, "cmd_" + str(cmd), None)
        if fn is None:
            emit({"id": rid, "ok": False, "error": "unknown command %s" % cmd, "code": "invalid_argument"})
            return
        try:
            emit({"id": rid, "ok": True, "result": fn(req)})
        except DriverError as e:
            emit({"id": rid, "ok": False, "error": str(e), "code": e.code})
        except Exception as e:
            tb = traceback.format_exc().strip().splitlines()
            emit({"id": rid, "ok": False, "error": "%s: %s (%s)" % (type(e).__name__, e, tb[-2].strip() if len(tb) > 1 else ""), "code": "engine_error"})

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
        if req.get("cmd") == "interrupt" and drv.waiting:
            try:
                drv.process.SendAsyncInterrupt()
            except Exception:
                pass
        q.put(req)
    q.put(None)

def run():
    drv = Driver()
    q = queue.Queue()
    th = threading.Thread(target=_reader, args=(q, drv))
    th.daemon = True
    th.start()
    emit({"event": "ready", "version": lldb.SBDebugger.GetVersionString()})
    while True:
        req = q.get()
        if req is None:
            break
        if req.get("cmd") == "quit":
            drv.cleanup()
            emit({"id": req.get("id"), "ok": True, "result": {"quit": True}})
            break
        drv.dispatch(req)
    drv.cleanup()
    _out.flush()
    os._exit(0)

def __lldb_init_module(debugger, internal_dict):
    try:
        run()
    except Exception as e:
        emit({"event": "fatal", "error": "%s: %s" % (type(e).__name__, e)})
        os._exit(3)
"""#
}
