import Synchronization

/// The curated Darwin/libc type library: common typedefs and structures (FILE, size_t,
/// struct stat, …) and prototypes for common imports. Built by parsing C with `CParser`, once
/// per data model. Builtin types are always visible (user types of the same name win); the
/// prototypes are applied only when asked (`set_function_signature` without a prototype,
/// `TypeArchive.applyBuiltinSignatures`).
public struct TypeLibrary: Sendable {
    public let types: [String: TypeDefinition]
    public let order: [String]
    /// Prototypes keyed by C name (no leading underscore).
    public let functions: [String: FunctionPrototype]

    public func prototype(forImport name: String) -> FunctionPrototype? {
        var n = Substring(name)
        if let at = n.firstIndex(of: "$") { n = n[..<at] }       // _fopen$DARWIN_EXTSN
        if let p = functions[String(n)] { return p }
        if n.hasPrefix("_"), let p = functions[String(n.dropFirst())] { return p }
        return nil
    }

    private static let cache = Mutex<[DataModel: TypeLibrary]>([:])

    public static func darwin(_ dm: DataModel) -> TypeLibrary {
        if let l = cache.withLock({ $0[dm] }) { return l }
        let lib = build(dm)
        cache.withLock { $0[dm] = lib }
        return lib
    }

    private struct Empty: TypeResolver {
        let dataModel: DataModel
        func definition(named name: String) -> TypeDefinition? { nil }
    }

    private static func build(_ dm: DataModel) -> TypeLibrary {
        let parser = CParser(resolver: Empty(dataModel: dm))
        guard let decls = try? parser.parse(header) else {
            assertionFailure("builtin header does not parse")
            return TypeLibrary(types: [:], order: [], functions: [:])
        }
        var types: [String: TypeDefinition] = [:]
        for var t in decls.types { t.origin = .builtin; types[t.name] = t }
        var fns: [String: FunctionPrototype] = [:]
        for f in decls.functions { if let n = f.name { fns[n] = f } }
        return TypeLibrary(types: types, order: decls.types.map(\.name), functions: fns)
    }

    /// Darwin's headers, reduced to what decompiled code meets most.
    static let header = """
    typedef unsigned long size_t;
    typedef long ssize_t;
    typedef long ptrdiff_t;
    typedef long intptr_t;
    typedef unsigned long uintptr_t;
    typedef long long off_t;
    typedef int pid_t;
    typedef unsigned int uid_t;
    typedef unsigned int gid_t;
    typedef unsigned short mode_t;
    typedef int dev_t;
    typedef unsigned short nlink_t;
    typedef unsigned long long ino_t;
    typedef long long blkcnt_t;
    typedef int blksize_t;
    typedef long time_t;
    typedef int suseconds_t;
    typedef unsigned int socklen_t;
    typedef unsigned char sa_family_t;
    typedef unsigned short in_port_t;
    typedef unsigned int in_addr_t;
    typedef long long fpos_t;
    typedef int errno_t;
    typedef unsigned int useconds_t;
    typedef int kern_return_t;
    typedef unsigned int mach_port_t;
    typedef signed char BOOL;
    typedef struct objc_object *id;
    typedef struct objc_selector *SEL;
    typedef struct objc_class *Class;
    typedef long NSInteger;
    typedef unsigned long NSUInteger;
    typedef double CGFloat;
    typedef double NSTimeInterval;
    struct CGPoint { CGFloat x; CGFloat y; };
    typedef struct CGPoint CGPoint;
    struct CGSize { CGFloat width; CGFloat height; };
    typedef struct CGSize CGSize;
    struct CGVector { CGFloat dx; CGFloat dy; };
    typedef struct CGVector CGVector;
    struct CGRect { CGPoint origin; CGSize size; };
    typedef struct CGRect CGRect;
    struct CGAffineTransform { CGFloat a; CGFloat b; CGFloat c; CGFloat d; CGFloat tx; CGFloat ty; };
    typedef struct CGAffineTransform CGAffineTransform;
    typedef struct _NSRange { NSUInteger location; NSUInteger length; } NSRange;
    struct NSEdgeInsets { CGFloat top; CGFloat left; CGFloat bottom; CGFloat right; };
    typedef struct NSEdgeInsets NSEdgeInsets;
    typedef struct _opaque_pthread_t *pthread_t;
    typedef char *va_list;

    struct timespec { time_t tv_sec; long tv_nsec; };
    struct timeval { time_t tv_sec; suseconds_t tv_usec; };
    struct timezone { int tz_minuteswest; int tz_dsttime; };
    struct tm {
        int tm_sec; int tm_min; int tm_hour; int tm_mday; int tm_mon; int tm_year; int tm_wday; int tm_yday;
        int tm_isdst; long tm_gmtoff; char *tm_zone;
    };
    struct stat {
        dev_t st_dev; mode_t st_mode; nlink_t st_nlink; ino_t st_ino; uid_t st_uid; gid_t st_gid; dev_t st_rdev;
        struct timespec st_atimespec; struct timespec st_mtimespec; struct timespec st_ctimespec;
        struct timespec st_birthtimespec; off_t st_size; blkcnt_t st_blocks; blksize_t st_blksize;
        unsigned int st_flags; unsigned int st_gen; int st_lspare; long long st_qspare[2];
    };
    struct iovec { void *iov_base; size_t iov_len; };
    struct in_addr { in_addr_t s_addr; };
    struct sockaddr { unsigned char sa_len; sa_family_t sa_family; char sa_data[14]; };
    struct sockaddr_in {
        unsigned char sin_len; sa_family_t sin_family; in_port_t sin_port; struct in_addr sin_addr; char sin_zero[8];
    };
    struct __sbuf { unsigned char *_base; int _size; };
    struct __sFILEX;
    typedef struct __sFILE {
        unsigned char *_p; int _r; int _w; short _flags; short _file; struct __sbuf _bf; int _lbfsize;
        void *_cookie; int (*_close)(void *); int (*_read)(void *, char *, int);
        fpos_t (*_seek)(void *, fpos_t, int); int (*_write)(void *, const char *, int);
        struct __sbuf _ub; struct __sFILEX *_extra; int _ur; unsigned char _ubuf[3]; unsigned char _nbuf[1];
        struct __sbuf _lb; int _blksize; fpos_t _offset;
    } FILE;
    typedef struct { int __dd_fd; long __dd_loc; long __dd_size; char *__dd_buf; int __dd_len; long __dd_seek; long __padding; int __dd_flags; } DIR;

    size_t strlen(const char *s);
    size_t strnlen(const char *s, size_t maxlen);
    int strcmp(const char *s1, const char *s2);
    int strncmp(const char *s1, const char *s2, size_t n);
    int strcasecmp(const char *s1, const char *s2);
    char *strcpy(char *dst, const char *src);
    char *strncpy(char *dst, const char *src, size_t n);
    size_t strlcpy(char *dst, const char *src, size_t size);
    size_t strlcat(char *dst, const char *src, size_t size);
    char *strcat(char *s1, const char *s2);
    char *strchr(const char *s, int c);
    char *strrchr(const char *s, int c);
    char *strstr(const char *haystack, const char *needle);
    char *strdup(const char *s1);
    char *strerror(int errnum);
    void *memcpy(void *dst, const void *src, size_t n);
    void *memmove(void *dst, const void *src, size_t len);
    void *memset(void *b, int c, size_t len);
    int memcmp(const void *s1, const void *s2, size_t n);
    void *memchr(const void *s, int c, size_t n);
    void bzero(void *s, size_t n);
    void *malloc(size_t size);
    void *calloc(size_t count, size_t size);
    void *realloc(void *ptr, size_t size);
    void free(void *ptr);
    int printf(const char *format, ...);
    int fprintf(FILE *stream, const char *format, ...);
    int sprintf(char *str, const char *format, ...);
    int snprintf(char *str, size_t size, const char *format, ...);
    int puts(const char *s);
    int putchar(int c);
    int fputs(const char *s, FILE *stream);
    int fputc(int c, FILE *stream);
    int getchar(void);
    FILE *fopen(const char *path, const char *mode);
    int fclose(FILE *stream);
    size_t fread(void *ptr, size_t size, size_t nitems, FILE *stream);
    size_t fwrite(const void *ptr, size_t size, size_t nitems, FILE *stream);
    char *fgets(char *str, int size, FILE *stream);
    int fflush(FILE *stream);
    int fseek(FILE *stream, long offset, int whence);
    long ftell(FILE *stream);
    int sscanf(const char *s, const char *format, ...);
    int open(const char *path, int oflag, ...);
    int close(int fd);
    ssize_t read(int fd, void *buf, size_t nbyte);
    ssize_t write(int fd, const void *buf, size_t nbyte);
    off_t lseek(int fd, off_t offset, int whence);
    int stat(const char *path, struct stat *buf);
    int fstat(int fd, struct stat *buf);
    int lstat(const char *path, struct stat *buf);
    int unlink(const char *path);
    int access(const char *path, int mode);
    int mkdir(const char *path, mode_t mode);
    DIR *opendir(const char *filename);
    int closedir(DIR *dirp);
    char *getenv(const char *name);
    int setenv(const char *name, const char *value, int overwrite);
    int atoi(const char *str);
    long atol(const char *str);
    long strtol(const char *str, char **endptr, int base);
    unsigned long strtoul(const char *str, char **endptr, int base);
    double strtod(const char *str, char **endptr);
    void exit(int status);
    void _exit(int status);
    void abort(void);
    int atexit(void (*func)(void));
    int rand(void);
    void srand(unsigned int seed);
    unsigned int arc4random(void);
    unsigned int arc4random_uniform(unsigned int upper_bound);
    time_t time(time_t *tloc);
    int gettimeofday(struct timeval *tp, void *tzp);
    int nanosleep(const struct timespec *rqtp, struct timespec *rmtp);
    unsigned int sleep(unsigned int seconds);
    int usleep(useconds_t microseconds);
    pid_t getpid(void);
    pid_t fork(void);
    int execve(const char *path, char *const argv[], char *const envp[]);
    int pthread_create(pthread_t *thread, const void *attr, void *(*start_routine)(void *), void *arg);
    int pthread_join(pthread_t thread, void **value_ptr);
    void qsort(void *base, size_t nel, size_t width, int (*compar)(const void *, const void *));
    int isatty(int fd);
    int ioctl(int fildes, unsigned long request, ...);
    int socket(int domain, int type, int protocol);
    int connect(int socket, const struct sockaddr *address, socklen_t address_len);
    int bind(int socket, const struct sockaddr *address, socklen_t address_len);
    int listen(int socket, int backlog);
    int accept(int socket, struct sockaddr *address, socklen_t *address_len);
    ssize_t send(int socket, const void *buffer, size_t length, int flags);
    ssize_t recv(int socket, void *buffer, size_t length, int flags);
    int *__error(void);
    void __stack_chk_fail(void);
    id objc_msgSend(id self, SEL op, ...);
    id objc_retain(id value);
    void objc_release(id value);
    id objc_autorelease(id value);
    id objc_retainAutoreleasedReturnValue(id value);
    void *dlopen(const char *path, int mode);
    void *dlsym(void *handle, const char *symbol);
    """
}
