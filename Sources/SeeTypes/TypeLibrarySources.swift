// The built-in library recipes (TypeLibraryCatalog): macOS libraries generated from the local
// SDK, plus See's own declarations for darwin-core, Linux glibc and the Windows API core.

extension TypeLibraryCatalog {
    static let darwinTargets: [PreprocessorOptions.Target] = [.arm64, .x86_64]
    static let portableTargets: [PreprocessorOptions.Target] = [.x86_64, .arm64, .i386, .armv7]
    static let libSystem = "/usr/lib/libSystem.B.dylib"

    static func sdk(_ name: String, _ title: String, modules: [String], always: Bool = false, headers: [String],
                    extra: String = "", only: [String] = [], defines: [String] = []) -> Entry {
        var src = headers.map { "#include <\($0)>" }.joined(separator: "\n") + "\n"
        if !extra.isEmpty { src += "#line 1 \"\(name)-extra.h\"\n" + extra + "\n" }
        let recipe = TypeLibraryBuilder.Recipe(
            name: name, title: title, platform: .macos, modules: modules, source: src, targets: darwinTargets,
            defines: defines, useSDK: true, onlyFiles: only.isEmpty ? [] : only + (extra.isEmpty ? [] : ["\(name)-extra.h"]),
            provenance: "macOS SDK (generated locally)")
        return Entry(name: name, title: title, platform: .macos, modules: modules, kind: .sdk, path: nil, always: always, recipe: recipe)
    }

    static func bundled(_ name: String, _ title: String, platform: TypeLibraryFile.Platform, modules: [String], always: Bool = false,
                        source: String, only: [String] = [], targets: [PreprocessorOptions.Target]) -> Entry {
        let recipe = TypeLibraryBuilder.Recipe(name: name, title: title, platform: platform, modules: modules, source: source,
                                               targets: targets, onlyFiles: only, provenance: "See (hand-written declarations)")
        return Entry(name: name, title: title, platform: platform, modules: modules, kind: .bundled, path: nil, always: always, recipe: recipe)
    }

    static let recipeEntries: [Entry] = {
        var out: [Entry] = []
        // macOS (generated from the SDK on this Mac).
        out.append(sdk("libc", "C library and POSIX (libSystem)", modules: [libSystem, "/usr/lib/libc.dylib", "libsystem_c.dylib", "libsystem_kernel.dylib"],
                       always: true, headers: [
                           "stdio.h", "stdlib.h", "string.h", "strings.h", "unistd.h", "fcntl.h", "errno.h", "ctype.h", "wchar.h", "wctype.h",
                           "locale.h", "xlocale.h", "langinfo.h", "time.h", "signal.h", "setjmp.h", "math.h", "inttypes.h", "limits.h",
                           "assert.h", "dirent.h", "fts.h", "ftw.h", "fnmatch.h", "glob.h", "getopt.h", "libgen.h", "err.h", "pwd.h",
                           "grp.h", "termios.h", "poll.h", "regex.h", "syslog.h", "spawn.h", "dlfcn.h", "netdb.h", "ifaddrs.h",
                           "iconv.h", "util.h", "libutil.h", "utime.h", "utmpx.h", "membership.h", "copyfile.h", "execinfo.h",
                           "uuid/uuid.h", "malloc/malloc.h", "mach-o/dyld.h", "crt_externs.h", "libproc.h", "notify.h", "termcap.h",
                           "sys/types.h", "sys/stat.h", "sys/time.h", "sys/times.h", "sys/wait.h", "sys/mman.h", "sys/socket.h",
                           "sys/un.h", "sys/uio.h", "sys/ioctl.h", "sys/sysctl.h", "sys/resource.h", "sys/select.h", "sys/event.h",
                           "sys/xattr.h", "sys/acl.h", "sys/mount.h", "sys/param.h", "sys/utsname.h", "sys/file.h", "sys/attr.h",
                           "sys/clonefile.h", "sys/random.h", "netinet/in.h", "netinet/tcp.h", "arpa/inet.h", "net/if.h",
                           "mach/mach.h", "mach/mach_time.h", "os/lock.h",
                       ],
                       extra: """
                       int compat_mode(const char *function, const char *mode);
                       long long strtonum(const char *numstr, long long minval, long long maxval, const char **errstrp);
                       void __assert_rtn(const char *func, const char *file, int line, const char *expr);
                       void __stack_chk_fail(void);
                       """))
        out.append(sdk("pthread", "POSIX threads", modules: [libSystem, "libsystem_pthread.dylib"],
                       headers: ["pthread.h", "sched.h"], only: ["pthread.h", "pthread/pthread.h", "sched.h", "pthread/sched.h", "pthread/qos.h", "sys/qos.h"]))
        out.append(sdk("dispatch", "Grand Central Dispatch", modules: [libSystem, "libdispatch.dylib"],
                       headers: ["dispatch/dispatch.h"], only: ["dispatch/"]))
        out.append(sdk("objc", "Objective-C runtime", modules: ["/usr/lib/libobjc.A.dylib"],
                       headers: ["objc/runtime.h", "objc/message.h", "objc/objc-exception.h", "objc/objc-sync.h"],
                       extra: ObjCRuntimeExtras.source, only: ["objc/"], defines: ["OBJC_OLD_DISPATCH_PROTOTYPES=1"]))
        out.append(sdk("corefoundation", "CoreFoundation", modules: ["/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"],
                       headers: ["CoreFoundation/CoreFoundation.h"], only: ["CoreFoundation/"]))
        out.append(sdk("commoncrypto", "CommonCrypto", modules: [libSystem, "libcommonCrypto.dylib"],
                       headers: ["CommonCrypto/CommonCrypto.h", "CommonCrypto/CommonRandom.h"], only: ["CommonCrypto/"]))
        out.append(sdk("security", "Security framework (C API)", modules: ["/System/Library/Frameworks/Security.framework/Versions/A/Security"],
                       headers: ["Security/Security.h"], only: ["Security/"]))
        // macOS without an SDK: See's curated declarations.
        out.append(bundled("darwin-core", "Darwin C library (curated, no SDK needed)", platform: .macos, modules: [libSystem],
                           always: true, source: TypeLibrary.header, targets: darwinTargets))
        // Objective-C and C++ APIs, parsed by See's Objective-C / C++ front end.
        out.append(bundled("foundation", "Foundation (Objective-C classes)", platform: .macos,
                           modules: ["/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation"],
                           source: ObjCXXSources.foundation, only: ["foundation.h"], targets: darwinTargets))
        out.append(bundled("cxxabi", "C++ ABI runtime (libc++abi, libc++)", platform: .macos,
                           modules: ["/usr/lib/libc++abi.dylib", "/usr/lib/libc++.1.dylib"],
                           source: ObjCXXSources.cxxabi, only: ["cxxabi.h"], targets: darwinTargets))
        out.append(bundled("cxxabi-linux", "C++ ABI runtime (libstdc++, libc++abi)", platform: .linux,
                           modules: ["libstdc++.so.6", "libc++abi.so.1", "libc++.so.1", "libgcc_s.so.1"],
                           source: ObjCXXSources.cxxabi, only: ["cxxabi.h"], targets: [.x86_64, .arm64]))
        // Linux.
        out.append(bundled("glibc", "GNU C library (libc, libpthread, libdl, libm)", platform: .linux,
                           modules: ["libc.so.6", "libpthread.so.0", "libdl.so.2", "libm.so.6", "librt.so.1", "ld-linux-x86-64.so.2"],
                           always: true, source: LinuxSources.glibc, targets: portableTargets))
        // Windows: one library per DLL sharing the base types.
        let winTargets: [PreprocessorOptions.Target] = [.x86_64, .i386, .arm64]
        for (name, title, dlls, src) in [
            ("kernel32", "Windows kernel32", ["kernel32.dll", "kernelbase.dll", "api-ms-win-core-synch-l1-2-0.dll"], WindowsSources.kernel32),
            ("user32", "Windows user32", ["user32.dll"], WindowsSources.user32),
            ("advapi32", "Windows advapi32", ["advapi32.dll", "sechost.dll"], WindowsSources.advapi32),
            ("ntdll", "Windows Native API (ntdll)", ["ntdll.dll"], WindowsSources.ntdll),
            ("ws2_32", "Windows Sockets 2", ["ws2_32.dll", "wsock32.dll"], WindowsSources.ws2_32),
            ("shell32", "Windows shell32", ["shell32.dll", "shlwapi.dll"], WindowsSources.shell32),
            ("ole32", "Windows COM (ole32, oleaut32)", ["ole32.dll", "oleaut32.dll", "combase.dll"], WindowsSources.ole32),
            ("gdi32", "Windows GDI", ["gdi32.dll", "gdi32full.dll"], WindowsSources.gdi32),
            ("wininet", "Windows Internet (WinINet)", ["wininet.dll"], WindowsSources.wininet),
            ("crypt32", "Windows CryptoAPI and CNG", ["crypt32.dll", "bcrypt.dll", "cryptbase.dll"], WindowsSources.crypt32),
            ("version", "Windows version info", ["version.dll", "api-ms-win-core-version-l1-1-0.dll"], WindowsSources.version),
            ("msvcrt", "MSVC C runtime (UCRT, vcruntime, msvcrt)",
             ["ucrtbase.dll", "msvcrt.dll", "vcruntime140.dll", "vcruntime140_1.dll", "msvcr120.dll", "msvcr100.dll",
              "api-ms-win-crt-runtime-l1-1-0.dll", "api-ms-win-crt-stdio-l1-1-0.dll", "api-ms-win-crt-string-l1-1-0.dll",
              "api-ms-win-crt-heap-l1-1-0.dll", "api-ms-win-crt-convert-l1-1-0.dll", "api-ms-win-crt-time-l1-1-0.dll",
              "api-ms-win-crt-filesystem-l1-1-0.dll", "api-ms-win-crt-environment-l1-1-0.dll", "api-ms-win-crt-math-l1-1-0.dll",
              "api-ms-win-crt-utility-l1-1-0.dll", "api-ms-win-crt-locale-l1-1-0.dll", "api-ms-win-crt-process-l1-1-0.dll"],
             WindowsSources.msvcrt),
        ] {
            out.append(bundled(name, title, platform: .windows, modules: dlls, source: WindowsSources.base + "\n" + src,
                               only: name == "kernel32" ? ["kernel32.h", "windows_base.h"] : ["\(name).h"], targets: winTargets))
        }
        return out
    }()
}

/// ARC and allocation entry points of the Objective-C runtime that compilers call but the
/// public headers do not declare.
enum ObjCRuntimeExtras {
    static let source = """
    id objc_retain(id obj);
    void objc_release(id obj);
    id objc_autorelease(id obj);
    id objc_retainAutorelease(id obj);
    id objc_retainAutoreleasedReturnValue(id obj);
    id objc_claimAutoreleasedReturnValue(id obj);
    id objc_unsafeClaimAutoreleasedReturnValue(id obj);
    id objc_autoreleaseReturnValue(id obj);
    id objc_retainAutoreleaseReturnValue(id obj);
    void objc_storeStrong(id *location, id obj);
    id objc_storeWeak(id *location, id obj);
    id objc_initWeak(id *location, id val);
    void objc_destroyWeak(id *location);
    id objc_loadWeak(id *location);
    id objc_loadWeakRetained(id *location);
    void objc_copyWeak(id *to, id *from);
    void objc_moveWeak(id *to, id *from);
    id objc_retainBlock(id block);
    void *objc_autoreleasePoolPush(void);
    void objc_autoreleasePoolPop(void *pool);
    id objc_alloc(Class cls);
    id objc_alloc_init(Class cls);
    id objc_allocWithZone(Class cls);
    id objc_opt_new(Class cls);
    id objc_opt_class(id obj);
    BOOL objc_opt_isKindOfClass(id obj, Class cls);
    BOOL objc_opt_respondsToSelector(id obj, SEL sel);
    id objc_opt_self(id obj);
    id objc_getProperty(id self, SEL _cmd, ptrdiff_t offset, BOOL atomic);
    void objc_setProperty_nonatomic(id self, SEL _cmd, id newValue, ptrdiff_t offset);
    void objc_setProperty_nonatomic_copy(id self, SEL _cmd, id newValue, ptrdiff_t offset);
    void objc_setProperty_atomic(id self, SEL _cmd, id newValue, ptrdiff_t offset);
    void objc_copyStruct(void *dest, const void *src, ptrdiff_t size, BOOL atomic, BOOL hasStrong);
    void objc_enumerationMutation(id obj);
    void objc_terminate(void);
    """
}
