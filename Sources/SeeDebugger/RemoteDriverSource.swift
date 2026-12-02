// Driver extension for remote targets and post-mortem core files. It is appended to
// `DriverSource.python` (same module), so it can add `cmd_*` methods to `Driver` before
// `__lldb_init_module` runs the request loop.
//
// New commands:
//   connect          gdb-remote (`process connect`) to gdbserver, qemu -g, OpenOCD/J-Link,
//                    debugserver or lldb-server gdbserver
//   platform_connect `platform select` + `platform connect`, then attach (pid/name) or launch
//   load_core        `target create --core` (Mach-O, ELF cores, Windows minidumps)
//   save_core        SBProcess.SaveCore (dirty pages when LLDB supports the option)
//
// `main_module` is wrapped to also report one section's file and load address, so the slide is
// known even when LLDB cannot give a load address for the object-file header (ELF modules loaded
// by a gdb stub, firmware with no dynamic loader).

enum RemoteDriverSource {
    static let python = #"""

# ---------------- remote targets and core files ----------------

def _run_command(drv, line):
    ro = lldb.SBCommandReturnObject()
    drv.dbg.GetCommandInterpreter().HandleCommand(str(line), ro)
    return ro

def _apply_settings(drv, a):
    if a.get("packet_timeout"):
        _run_command(drv, "settings set plugin.process.gdb-remote.packet-timeout %d" % int(a["packet_timeout"]))
    if a.get("language"):
        _run_command(drv, "settings set target.language %s" % str(a["language"]))

def _make_target(drv, a):
    """Target for `path` if LLDB can read it, otherwise an empty target with arch/triple."""
    note = None
    arch = a.get("triple") or a.get("arch") or None
    path = a.get("path")
    if path:
        err = lldb.SBError()
        t = drv.dbg.CreateTarget(str(path), arch, None, False, err)
        if t.IsValid() and not err.Fail():
            drv.target = t
            return None
        note = "LLDB cannot read %s as an object file (%s); connected without symbols. Raw images map with the given slide (default 0)." % (path, err.GetCString() or "unknown format")
    err = lldb.SBError()
    t = drv.dbg.CreateTarget("", arch, None, False, err)
    if not t.IsValid():
        t = drv.dbg.GetDummyTarget()
    drv.target = t
    return note

def _section_load(drv, m):
    """(file, load) address of the first section of `m` that has a load address."""
    if m is None or drv.target is None:
        return None
    for i in range(m.GetNumSections()):
        s = m.GetSectionAtIndex(i)
        la = s.GetLoadAddress(drv.target)
        if la != lldb.LLDB_INVALID_ADDRESS and s.GetFileAddress() != lldb.LLDB_INVALID_ADDRESS and s.GetByteSize() > 0:
            return (s.GetFileAddress(), la)
    return None

def _ensure_loaded(drv, slide):
    """Bare-metal stubs (qemu-system, OpenOCD, J-Link) have no dynamic loader, so LLDB may not
    place the main module. Load it at its file addresses + slide (default 0: no ASLR)."""
    m = drv.main_module_obj()
    if m is None or _section_load(drv, m) is not None:
        return False
    drv.target.SetModuleLoadAddress(m, int(slide or 0))
    return True

_orig_main_module = Driver.main_module
def _main_module(self):
    d = _orig_main_module(self)
    if d is None or not self.alive():
        return d
    sl = _section_load(self, self.main_module_obj())
    if sl is not None:
        d["section_file_address"] = hx(sl[0])
        d["section_load_address"] = hx(sl[1])
    return d
Driver.main_module = _main_module

def _connected_state(drv, a, note, kind):
    timed = drv.wait(a.get("timeout", 30))
    placed = False
    if drv.alive():
        placed = _ensure_loaded(drv, a.get("slide"))
    st = drv.state(timed)
    st["kind"] = kind
    st["triple"] = drv.target.GetTriple() if drv.target is not None else None
    notes = [n for n in (note, "main module loaded at its file addresses + slide (no dynamic loader)" if placed else None) if n]
    if notes:
        st["driver_note"] = "; ".join(notes)
    return st

def _cmd_connect(self, a):
    if self.alive():
        raise DriverError("this session already has a process", "invalid_argument")
    _apply_settings(self, a)
    note = _make_target(self, a)
    url = str(a["url"])
    plugin = str(a.get("plugin") or "gdb-remote")
    self.drain()
    err = lldb.SBError()
    p = self.target.ConnectRemote(self.listener, url, plugin, err)
    if err.Fail() or p is None or not p.IsValid():
        raise DriverError("connect failed: %s (%s)" % (err.GetCString() or "unknown error", url))
    self.process = p
    self.launched = bool(a.get("kill_on_close"))
    self.is_core = False
    return _connected_state(self, a, note, "remote")
Driver.cmd_connect = _cmd_connect

def _cmd_platform_connect(self, a):
    if self.alive():
        raise DriverError("this session already has a process", "invalid_argument")
    _apply_settings(self, a)
    name = str(a.get("platform") or "remote-linux")
    plat = lldb.SBPlatform(name)
    if not plat.IsValid():
        raise DriverError("LLDB has no platform named %s" % name, "invalid_argument")
    opts = lldb.SBPlatformConnectOptions(str(a["url"]))
    err = plat.ConnectRemote(opts)
    if err.Fail():
        raise DriverError("platform connect failed: %s" % (err.GetCString() or "unknown error"))
    self.dbg.SetSelectedPlatform(plat)
    note = _make_target(self, a)
    self.target.SetPlatform(plat) if hasattr(self.target, "SetPlatform") else None
    self.drain()
    err = lldb.SBError()
    if a.get("pid") is not None or a.get("name"):
        if a.get("pid") is not None:
            info = lldb.SBAttachInfo(int(a["pid"]))
        else:
            info = lldb.SBAttachInfo(str(a["name"]), bool(a.get("wait_for")))
        info.SetListener(self.listener)
        p = self.target.Attach(info, err)
        self.launched = False
    elif a.get("path") or a.get("remote_path"):
        li = lldb.SBLaunchInfo([str(x) for x in (a.get("args") or [])])
        if a.get("remote_path"):
            li.SetExecutableFile(lldb.SBFileSpec(str(a["remote_path"]), False), True)
        if a.get("stop_at_entry", True):
            li.SetLaunchFlags(li.GetLaunchFlags() | lldb.eLaunchFlagStopAtEntry)
        li.SetListener(self.listener)
        p = self.target.Launch(li, err)
        self.launched = True
    else:
        return {"state": "none", "timed_out": False, "kind": "platform", "triple": self.target.GetTriple(),
                "driver_note": "connected to %s; give pid, name, path or remote_path to debug a process" % name}
    if err.Fail() or p is None or not p.IsValid():
        raise DriverError("platform process start failed: %s" % (err.GetCString() or "unknown error"))
    self.process = p
    self.is_core = False
    return _connected_state(self, a, note, "platform")
Driver.cmd_platform_connect = _cmd_platform_connect

def _cmd_load_core(self, a):
    if self.alive():
        raise DriverError("this session already has a process", "invalid_argument")
    note = _make_target(self, a)
    core = str(a["core"])
    err = lldb.SBError()
    p = self.target.LoadCore(core, err)
    if err.Fail() or p is None or not p.IsValid():
        raise DriverError("cannot load core %s: %s" % (core, err.GetCString() or "unknown error"), "invalid_argument")
    self.process = p
    self.launched = False
    self.is_core = True
    st = self.state(False)
    st["kind"] = "core"
    st["triple"] = self.target.GetTriple()
    if note:
        st["driver_note"] = note
    return st
Driver.cmd_load_core = _cmd_load_core

def _cmd_save_core(self, a):
    p = self.require_stopped()
    path = str(a["path"])
    err = None
    if hasattr(lldb, "SBSaveCoreOptions"):
        o = lldb.SBSaveCoreOptions()
        o.SetOutputFile(lldb.SBFileSpec(path, False))
        style = {"full": lldb.eSaveCoreFull, "dirty": lldb.eSaveCoreDirtyOnly, "stack": lldb.eSaveCoreStackOnly}.get(str(a.get("style") or "dirty"))
        if style is not None:
            o.SetStyle(style)
        err = p.SaveCore(o)
    else:
        err = p.SaveCore(path)
    if err.Fail():
        raise DriverError("save core failed: %s" % (err.GetCString() or "unknown error"))
    return {"path": path, "size": os.path.getsize(path) if os.path.exists(path) else None}
Driver.cmd_save_core = _cmd_save_core

def _core_guard(name):
    orig = getattr(Driver, name)
    def guarded(self, a):
        if getattr(self, "is_core", False):
            raise DriverError("this session is a core file (a snapshot); it cannot run, step or be written", "invalid_argument")
        return orig(self, a)
    setattr(Driver, name, guarded)
for _n in ("cmd_continue", "cmd_step", "cmd_write_memory", "cmd_interrupt"):
    _core_guard(_n)

_orig_cleanup = Driver.cleanup
def _cleanup(self):
    if getattr(self, "is_core", False):
        try:
            lldb.SBDebugger.Destroy(self.dbg)
        except Exception:
            pass
        return
    _orig_cleanup(self)
Driver.cleanup = _cleanup
"""#
}
