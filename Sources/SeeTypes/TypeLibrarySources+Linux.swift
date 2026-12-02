// Linux C library (glibc) declarations, written for See from the documented POSIX/glibc
// interface (names, parameter lists and the kernel/glibc ABI layouts of a few structures).
// No glibc header text is copied. `FILE` and `DIR` are opaque: code only passes pointers.

enum LinuxSources {
    static let glibc = #"""
    #line 1 "glibc.h"
    typedef unsigned long size_t;
    typedef long ssize_t;
    typedef long ptrdiff_t;
    typedef long intptr_t;
    typedef unsigned long uintptr_t;
    typedef signed char int8_t;
    typedef short int16_t;
    typedef int int32_t;
    typedef long long int64_t;
    typedef unsigned char uint8_t;
    typedef unsigned short uint16_t;
    typedef unsigned int uint32_t;
    typedef unsigned long long uint64_t;
    typedef long long intmax_t;
    typedef unsigned long long uintmax_t;
    typedef int wchar_t;
    typedef unsigned int wint_t;
    typedef int pid_t;
    typedef unsigned int uid_t;
    typedef unsigned int gid_t;
    typedef unsigned int mode_t;
    typedef unsigned int useconds_t;
    typedef long suseconds_t;
    typedef long time_t;
    typedef long clock_t;
    typedef int clockid_t;
    typedef unsigned int socklen_t;
    typedef unsigned short sa_family_t;
    typedef unsigned short in_port_t;
    typedef unsigned int in_addr_t;
    typedef unsigned long pthread_t;
    typedef unsigned int pthread_key_t;
    typedef int pthread_once_t;
    typedef unsigned long nfds_t;
    typedef unsigned long rlim_t;
    typedef int key_t;
    typedef char *va_list;
    #if defined(__LP64__)
    typedef long off_t;
    typedef unsigned long dev_t;
    typedef unsigned long ino_t;
    typedef unsigned long nlink_t;
    typedef long blkcnt_t;
    #else
    typedef long long off_t;
    typedef unsigned long long dev_t;
    typedef unsigned long long ino_t;
    typedef unsigned int nlink_t;
    typedef long long blkcnt_t;
    #endif
    typedef long long off64_t;
    typedef long blksize_t;
    typedef struct _IO_FILE FILE;
    typedef struct __dirstream DIR;
    typedef struct { int __count; union { unsigned int __wch; char __wchb[4]; } __value; } mbstate_t;
    typedef struct { int quot; int rem; } div_t;
    typedef struct { long quot; long rem; } ldiv_t;
    #if defined(__LP64__)
    typedef union { char __size[56]; long __align; } pthread_attr_t;
    typedef union { char __size[40]; long __align; } pthread_mutex_t;
    typedef union { char __size[48]; long long __align; } pthread_cond_t;
    typedef union { char __size[56]; long __align; } pthread_rwlock_t;
    #else
    typedef union { char __size[36]; long __align; } pthread_attr_t;
    typedef union { char __size[24]; long __align; } pthread_mutex_t;
    typedef union { char __size[48]; long long __align; } pthread_cond_t;
    typedef union { char __size[32]; long __align; } pthread_rwlock_t;
    #endif
    typedef union { char __size[4]; int __align; } pthread_mutexattr_t;
    typedef union { char __size[4]; int __align; } pthread_condattr_t;
    typedef struct { unsigned long __val[1024 / (8 * sizeof(unsigned long))]; } sigset_t;
    typedef struct { long fds_bits[1024 / (8 * sizeof(long))]; } fd_set;
    typedef struct __jmp_buf_tag { long __jmpbuf[8]; int __mask_was_saved; sigset_t __saved_mask; } jmp_buf[1];

    struct timespec { time_t tv_sec; long tv_nsec; };
    struct timeval { time_t tv_sec; suseconds_t tv_usec; };
    struct timezone { int tz_minuteswest; int tz_dsttime; };
    struct tm {
        int tm_sec; int tm_min; int tm_hour; int tm_mday; int tm_mon; int tm_year; int tm_wday; int tm_yday; int tm_isdst;
        long tm_gmtoff; const char *tm_zone;
    };
    #if defined(__x86_64__)
    struct stat {
        dev_t st_dev; ino_t st_ino; nlink_t st_nlink; mode_t st_mode; uid_t st_uid; gid_t st_gid; int __pad0; dev_t st_rdev;
        off_t st_size; blksize_t st_blksize; blkcnt_t st_blocks; struct timespec st_atim; struct timespec st_mtim;
        struct timespec st_ctim; long __glibc_reserved[3];
    };
    #elif defined(__aarch64__) || defined(__arm64__)
    struct stat {
        dev_t st_dev; ino_t st_ino; mode_t st_mode; unsigned int st_nlink; uid_t st_uid; gid_t st_gid; dev_t st_rdev;
        unsigned long __pad1; off_t st_size; int st_blksize; int __pad2; long st_blocks; struct timespec st_atim;
        struct timespec st_mtim; struct timespec st_ctim; int __glibc_reserved[2];
    };
    #else
    struct stat {
        dev_t st_dev; unsigned short __pad1; unsigned long __st_ino; mode_t st_mode; nlink_t st_nlink; uid_t st_uid; gid_t st_gid;
        dev_t st_rdev; unsigned short __pad2; off_t st_size; blksize_t st_blksize; blkcnt_t st_blocks; struct timespec st_atim;
        struct timespec st_mtim; struct timespec st_ctim; ino_t st_ino;
    };
    #endif
    struct dirent { ino_t d_ino; off_t d_off; unsigned short d_reclen; unsigned char d_type; char d_name[256]; };
    struct iovec { void *iov_base; size_t iov_len; };
    struct in_addr { in_addr_t s_addr; };
    struct in6_addr { unsigned char s6_addr[16]; };
    struct sockaddr { sa_family_t sa_family; char sa_data[14]; };
    struct sockaddr_in { sa_family_t sin_family; in_port_t sin_port; struct in_addr sin_addr; unsigned char sin_zero[8]; };
    struct sockaddr_in6 { sa_family_t sin6_family; in_port_t sin6_port; uint32_t sin6_flowinfo; struct in6_addr sin6_addr; uint32_t sin6_scope_id; };
    struct sockaddr_un { sa_family_t sun_family; char sun_path[108]; };
    struct sockaddr_storage { sa_family_t ss_family; char __ss_padding[118]; unsigned long __ss_align; };
    struct msghdr { void *msg_name; socklen_t msg_namelen; struct iovec *msg_iov; size_t msg_iovlen; void *msg_control; size_t msg_controllen; int msg_flags; };
    struct addrinfo {
        int ai_flags; int ai_family; int ai_socktype; int ai_protocol; socklen_t ai_addrlen; struct sockaddr *ai_addr;
        char *ai_canonname; struct addrinfo *ai_next;
    };
    struct hostent { char *h_name; char **h_aliases; int h_addrtype; int h_length; char **h_addr_list; };
    struct pollfd { int fd; short events; short revents; };
    struct passwd { char *pw_name; char *pw_passwd; uid_t pw_uid; gid_t pw_gid; char *pw_gecos; char *pw_dir; char *pw_shell; };
    struct group { char *gr_name; char *gr_passwd; gid_t gr_gid; char **gr_mem; };
    struct rlimit { rlim_t rlim_cur; rlim_t rlim_max; };
    struct utsname { char sysname[65]; char nodename[65]; char release[65]; char version[65]; char machine[65]; char domainname[65]; };
    struct option { const char *name; int has_arg; int *flag; int val; };
    typedef void (*sighandler_t)(int);
    typedef struct { int si_signo; int si_errno; int si_code; int __pad0; char __data[112]; } siginfo_t;
    struct sigaction {
        union { sighandler_t sa_handler; void (*sa_sigaction)(int, siginfo_t *, void *); } __sigaction_handler;
        sigset_t sa_mask; int sa_flags; void (*sa_restorer)(void);
    };
    typedef union epoll_data { void *ptr; int fd; uint32_t u32; uint64_t u64; } epoll_data_t;
    #if defined(__x86_64__)
    struct epoll_event { uint32_t events; epoll_data_t data; } __attribute__((packed));
    #else
    struct epoll_event { uint32_t events; epoll_data_t data; };
    #endif

    #define EOF (-1)
    #define SEEK_SET 0
    #define SEEK_CUR 1
    #define SEEK_END 2
    #define O_RDONLY 00
    #define O_WRONLY 01
    #define O_RDWR 02
    #define O_CREAT 0100
    #define O_EXCL 0200
    #define O_NOCTTY 0400
    #define O_TRUNC 01000
    #define O_APPEND 02000
    #define O_NONBLOCK 04000
    #define O_CLOEXEC 02000000
    #define AT_FDCWD (-100)
    #define PROT_NONE 0x0
    #define PROT_READ 0x1
    #define PROT_WRITE 0x2
    #define PROT_EXEC 0x4
    #define MAP_SHARED 0x01
    #define MAP_PRIVATE 0x02
    #define MAP_FIXED 0x10
    #define MAP_ANONYMOUS 0x20
    #define AF_UNIX 1
    #define AF_INET 2
    #define AF_INET6 10
    #define SOCK_STREAM 1
    #define SOCK_DGRAM 2
    #define SOCK_RAW 3
    #define SOL_SOCKET 1
    #define SO_REUSEADDR 2
    #define SIGINT 2
    #define SIGKILL 9
    #define SIGSEGV 11
    #define SIGPIPE 13
    #define SIGTERM 15
    #define SIGCHLD 17
    #define EPERM 1
    #define ENOENT 2
    #define EINTR 4
    #define EIO 5
    #define EBADF 9
    #define EAGAIN 11
    #define ENOMEM 12
    #define EACCES 13
    #define EEXIST 17
    #define EINVAL 22
    #define CLOCK_REALTIME 0
    #define CLOCK_MONOTONIC 1
    #define RTLD_LAZY 0x00001
    #define RTLD_NOW 0x00002
    #define RTLD_GLOBAL 0x00100

    extern FILE *stdin;
    extern FILE *stdout;
    extern FILE *stderr;
    extern char **environ;
    extern char *optarg;
    extern int optind;
    extern int opterr;
    extern int optopt;

    int __libc_start_main(int (*main)(int, char **, char **), int argc, char **argv, void (*init)(void), void (*fini)(void), void (*rtld_fini)(void), void *stack_end);
    void __cxa_finalize(void *d);
    int __cxa_atexit(void (*func)(void *), void *arg, void *d);
    void __stack_chk_fail(void);
    int *__errno_location(void);
    void __assert_fail(const char *assertion, const char *file, unsigned int line, const char *function);
    const unsigned short **__ctype_b_loc(void);
    const int **__ctype_tolower_loc(void);
    const int **__ctype_toupper_loc(void);
    int __printf_chk(int flag, const char *format, ...);
    int __fprintf_chk(FILE *stream, int flag, const char *format, ...);
    int __sprintf_chk(char *s, int flag, size_t slen, const char *format, ...);
    int __snprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *format, ...);
    int __vfprintf_chk(FILE *fp, int flag, const char *format, va_list ap);
    int __vsnprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *format, va_list args);
    void *__memcpy_chk(void *dest, const void *src, size_t len, size_t destlen);
    void *__memmove_chk(void *dest, const void *src, size_t len, size_t destlen);
    void *__memset_chk(void *dest, int c, size_t len, size_t destlen);
    char *__strcpy_chk(char *dest, const char *src, size_t destlen);
    char *__strncpy_chk(char *s1, const char *s2, size_t n, size_t s1len);
    char *__strcat_chk(char *dest, const char *src, size_t destlen);
    int __isoc99_sscanf(const char *str, const char *format, ...);
    int __isoc99_scanf(const char *format, ...);
    int __isoc99_fscanf(FILE *stream, const char *format, ...);
    long __isoc23_strtol(const char *nptr, char **endptr, int base);
    unsigned long __isoc23_strtoul(const char *nptr, char **endptr, int base);

    size_t strlen(const char *s);
    size_t strnlen(const char *s, size_t maxlen);
    int strcmp(const char *s1, const char *s2);
    int strncmp(const char *s1, const char *s2, size_t n);
    int strcasecmp(const char *s1, const char *s2);
    int strncasecmp(const char *s1, const char *s2, size_t n);
    int strcoll(const char *s1, const char *s2);
    char *strcpy(char *dest, const char *src);
    char *strncpy(char *dest, const char *src, size_t n);
    char *stpcpy(char *dest, const char *src);
    char *strcat(char *dest, const char *src);
    char *strncat(char *dest, const char *src, size_t n);
    char *strchr(const char *s, int c);
    char *strrchr(const char *s, int c);
    char *strstr(const char *haystack, const char *needle);
    char *strcasestr(const char *haystack, const char *needle);
    char *strpbrk(const char *s, const char *accept);
    size_t strspn(const char *s, const char *accept);
    size_t strcspn(const char *s, const char *reject);
    char *strtok(char *str, const char *delim);
    char *strtok_r(char *str, const char *delim, char **saveptr);
    char *strsep(char **stringp, const char *delim);
    char *strdup(const char *s);
    char *strndup(const char *s, size_t n);
    char *strerror(int errnum);
    int strerror_r(int errnum, char *buf, size_t buflen);
    char *strsignal(int sig);
    void *memcpy(void *dest, const void *src, size_t n);
    void *memmove(void *dest, const void *src, size_t n);
    void *memset(void *s, int c, size_t n);
    int memcmp(const void *s1, const void *s2, size_t n);
    void *memchr(const void *s, int c, size_t n);
    void *memrchr(const void *s, int c, size_t n);
    void *memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen);
    void *mempcpy(void *dest, const void *src, size_t n);
    void bzero(void *s, size_t n);
    void explicit_bzero(void *s, size_t n);

    void *malloc(size_t size);
    void *calloc(size_t nmemb, size_t size);
    void *realloc(void *ptr, size_t size);
    void *reallocarray(void *ptr, size_t nmemb, size_t size);
    void free(void *ptr);
    int posix_memalign(void **memptr, size_t alignment, size_t size);
    void *aligned_alloc(size_t alignment, size_t size);
    size_t malloc_usable_size(void *ptr);
    int atoi(const char *nptr);
    long atol(const char *nptr);
    long long atoll(const char *nptr);
    double atof(const char *nptr);
    long strtol(const char *nptr, char **endptr, int base);
    unsigned long strtoul(const char *nptr, char **endptr, int base);
    long long strtoll(const char *nptr, char **endptr, int base);
    unsigned long long strtoull(const char *nptr, char **endptr, int base);
    double strtod(const char *nptr, char **endptr);
    float strtof(const char *nptr, char **endptr);
    void exit(int status);
    void _exit(int status);
    void _Exit(int status);
    void abort(void);
    int atexit(void (*function)(void));
    char *getenv(const char *name);
    char *secure_getenv(const char *name);
    int setenv(const char *name, const char *value, int overwrite);
    int unsetenv(const char *name);
    int putenv(char *string);
    int system(const char *command);
    int rand(void);
    void srand(unsigned int seed);
    long random(void);
    void srandom(unsigned int seed);
    int rand_r(unsigned int *seedp);
    void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *));
    void *bsearch(const void *key, const void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *));
    int abs(int j);
    long labs(long j);
    div_t div(int numerator, int denominator);
    char *realpath(const char *path, char *resolved_path);
    int mkstemp(char *template_);
    char *mkdtemp(char *template_);
    ssize_t getrandom(void *buf, size_t buflen, unsigned int flags);

    int printf(const char *format, ...);
    int fprintf(FILE *stream, const char *format, ...);
    int dprintf(int fd, const char *format, ...);
    int sprintf(char *str, const char *format, ...);
    int snprintf(char *str, size_t size, const char *format, ...);
    int asprintf(char **strp, const char *fmt, ...);
    int vprintf(const char *format, va_list ap);
    int vfprintf(FILE *stream, const char *format, va_list ap);
    int vsprintf(char *str, const char *format, va_list ap);
    int vsnprintf(char *str, size_t size, const char *format, va_list ap);
    int vasprintf(char **strp, const char *fmt, va_list ap);
    int scanf(const char *format, ...);
    int fscanf(FILE *stream, const char *format, ...);
    int sscanf(const char *str, const char *format, ...);
    int puts(const char *s);
    int fputs(const char *s, FILE *stream);
    int putchar(int c);
    int fputc(int c, FILE *stream);
    int putc(int c, FILE *stream);
    int getchar(void);
    int fgetc(FILE *stream);
    int getc(FILE *stream);
    int ungetc(int c, FILE *stream);
    char *fgets(char *s, int size, FILE *stream);
    ssize_t getline(char **lineptr, size_t *n, FILE *stream);
    ssize_t getdelim(char **lineptr, size_t *n, int delim, FILE *stream);
    FILE *fopen(const char *pathname, const char *mode);
    FILE *fopen64(const char *pathname, const char *mode);
    FILE *fdopen(int fd, const char *mode);
    FILE *freopen(const char *pathname, const char *mode, FILE *stream);
    FILE *popen(const char *command, const char *type);
    int pclose(FILE *stream);
    int fclose(FILE *stream);
    size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream);
    size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);
    int fflush(FILE *stream);
    int fseek(FILE *stream, long offset, int whence);
    int fseeko(FILE *stream, off_t offset, int whence);
    long ftell(FILE *stream);
    off_t ftello(FILE *stream);
    void rewind(FILE *stream);
    int feof(FILE *stream);
    int ferror(FILE *stream);
    void clearerr(FILE *stream);
    int fileno(FILE *stream);
    int setvbuf(FILE *stream, char *buf, int mode, size_t size);
    void setbuf(FILE *stream, char *buf);
    void perror(const char *s);
    int remove(const char *pathname);
    int rename(const char *oldpath, const char *newpath);
    FILE *tmpfile(void);

    int open(const char *pathname, int flags, ...);
    int open64(const char *pathname, int flags, ...);
    int openat(int dirfd, const char *pathname, int flags, ...);
    int creat(const char *pathname, mode_t mode);
    int close(int fd);
    ssize_t read(int fd, void *buf, size_t count);
    ssize_t write(int fd, const void *buf, size_t count);
    ssize_t pread(int fd, void *buf, size_t count, off_t offset);
    ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset);
    ssize_t readv(int fd, const struct iovec *iov, int iovcnt);
    ssize_t writev(int fd, const struct iovec *iov, int iovcnt);
    off_t lseek(int fd, off_t offset, int whence);
    off64_t lseek64(int fd, off64_t offset, int whence);
    int fcntl(int fd, int cmd, ...);
    int ioctl(int fd, unsigned long request, ...);
    int dup(int oldfd);
    int dup2(int oldfd, int newfd);
    int dup3(int oldfd, int newfd, int flags);
    int pipe(int pipefd[2]);
    int pipe2(int pipefd[2], int flags);
    int stat(const char *pathname, struct stat *statbuf);
    int fstat(int fd, struct stat *statbuf);
    int lstat(const char *pathname, struct stat *statbuf);
    int fstatat(int dirfd, const char *pathname, struct stat *statbuf, int flags);
    int __xstat(int ver, const char *pathname, struct stat *statbuf);
    int __fxstat(int ver, int fd, struct stat *statbuf);
    int __lxstat(int ver, const char *pathname, struct stat *statbuf);
    int access(const char *pathname, int mode);
    int faccessat(int dirfd, const char *pathname, int mode, int flags);
    int chmod(const char *pathname, mode_t mode);
    int fchmod(int fd, mode_t mode);
    int chown(const char *pathname, uid_t owner, gid_t group);
    int fchown(int fd, uid_t owner, gid_t group);
    mode_t umask(mode_t mask);
    int unlink(const char *pathname);
    int unlinkat(int dirfd, const char *pathname, int flags);
    int link(const char *oldpath, const char *newpath);
    int symlink(const char *target, const char *linkpath);
    ssize_t readlink(const char *pathname, char *buf, size_t bufsiz);
    int mkdir(const char *pathname, mode_t mode);
    int rmdir(const char *pathname);
    int chdir(const char *path);
    int fchdir(int fd);
    char *getcwd(char *buf, size_t size);
    int truncate(const char *path, off_t length);
    int ftruncate(int fd, off_t length);
    int fsync(int fd);
    int isatty(int fd);
    char *ttyname(int fd);
    DIR *opendir(const char *name);
    DIR *fdopendir(int fd);
    struct dirent *readdir(DIR *dirp);
    int closedir(DIR *dirp);
    void rewinddir(DIR *dirp);
    int dirfd(DIR *dirp);
    int scandir(const char *dirp, struct dirent ***namelist, int (*filter)(const struct dirent *), int (*compar)(const struct dirent **, const struct dirent **));
    void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset);
    int munmap(void *addr, size_t length);
    int mprotect(void *addr, size_t len, int prot);
    int msync(void *addr, size_t length, int flags);
    int madvise(void *addr, size_t length, int advice);
    int mlock(const void *addr, size_t len);
    long sysconf(int name);
    int getpagesize(void);
    long syscall(long number, ...);
    int prctl(int option, ...);
    long ptrace(int request, pid_t pid, void *addr, void *data);

    pid_t fork(void);
    pid_t vfork(void);
    int execve(const char *pathname, char *const argv[], char *const envp[]);
    int execv(const char *pathname, char *const argv[]);
    int execvp(const char *file, char *const argv[]);
    int execl(const char *pathname, const char *arg, ...);
    int execlp(const char *file, const char *arg, ...);
    pid_t wait(int *wstatus);
    pid_t waitpid(pid_t pid, int *wstatus, int options);
    pid_t getpid(void);
    pid_t getppid(void);
    pid_t gettid(void);
    pid_t setsid(void);
    uid_t getuid(void);
    uid_t geteuid(void);
    gid_t getgid(void);
    gid_t getegid(void);
    int setuid(uid_t uid);
    int setgid(gid_t gid);
    int kill(pid_t pid, int sig);
    int raise(int sig);
    sighandler_t signal(int signum, sighandler_t handler);
    int sigaction(int signum, const struct sigaction *act, struct sigaction *oldact);
    int sigemptyset(sigset_t *set);
    int sigfillset(sigset_t *set);
    int sigaddset(sigset_t *set, int signum);
    int sigprocmask(int how, const sigset_t *set, sigset_t *oldset);
    unsigned int alarm(unsigned int seconds);
    int pause(void);
    unsigned int sleep(unsigned int seconds);
    int usleep(useconds_t usec);
    int nanosleep(const struct timespec *req, struct timespec *rem);
    time_t time(time_t *tloc);
    int gettimeofday(struct timeval *tv, struct timezone *tz);
    int clock_gettime(clockid_t clockid, struct timespec *tp);
    clock_t clock(void);
    struct tm *localtime(const time_t *timep);
    struct tm *localtime_r(const time_t *timep, struct tm *result);
    struct tm *gmtime(const time_t *timep);
    struct tm *gmtime_r(const time_t *timep, struct tm *result);
    time_t mktime(struct tm *tm);
    size_t strftime(char *s, size_t max, const char *format, const struct tm *tm);
    char *ctime(const time_t *timep);
    int getrlimit(int resource, struct rlimit *rlim);
    int setrlimit(int resource, const struct rlimit *rlim);
    int uname(struct utsname *buf);
    int gethostname(char *name, size_t len);
    int getopt(int argc, char *const argv[], const char *optstring);
    int getopt_long(int argc, char *const argv[], const char *optstring, const struct option *longopts, int *longindex);
    struct passwd *getpwnam(const char *name);
    struct passwd *getpwuid(uid_t uid);
    struct group *getgrnam(const char *name);
    struct group *getgrgid(gid_t gid);
    char *setlocale(int category, const char *locale);
    void *dlopen(const char *filename, int flags);
    void *dlsym(void *handle, const char *symbol);
    int dlclose(void *handle);
    char *dlerror(void);
    void err(int eval, const char *fmt, ...);
    void errx(int eval, const char *fmt, ...);
    void warn(const char *fmt, ...);
    void warnx(const char *fmt, ...);
    void error(int status, int errnum, const char *format, ...);
    void openlog(const char *ident, int option, int facility);
    void syslog(int priority, const char *format, ...);
    void closelog(void);
    int setjmp(jmp_buf env);
    int _setjmp(jmp_buf env);
    void longjmp(jmp_buf env, int val);
    int toupper(int c);
    int tolower(int c);
    int isalpha(int c);
    int isdigit(int c);
    int isspace(int c);
    int isalnum(int c);
    int isprint(int c);
    size_t mbstowcs(wchar_t *dest, const char *src, size_t n);
    size_t wcstombs(char *dest, const wchar_t *src, size_t n);
    size_t mbrtowc(wchar_t *pwc, const char *s, size_t n, mbstate_t *ps);
    size_t wcslen(const wchar_t *s);
    int wcwidth(wchar_t c);

    int socket(int domain, int type, int protocol);
    int socketpair(int domain, int type, int protocol, int sv[2]);
    int bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
    int listen(int sockfd, int backlog);
    int accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen);
    int accept4(int sockfd, struct sockaddr *addr, socklen_t *addrlen, int flags);
    int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
    ssize_t send(int sockfd, const void *buf, size_t len, int flags);
    ssize_t recv(int sockfd, void *buf, size_t len, int flags);
    ssize_t sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen);
    ssize_t recvfrom(int sockfd, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen);
    ssize_t sendmsg(int sockfd, const struct msghdr *msg, int flags);
    ssize_t recvmsg(int sockfd, struct msghdr *msg, int flags);
    int shutdown(int sockfd, int how);
    int setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen);
    int getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen);
    int getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen);
    int getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen);
    int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res);
    void freeaddrinfo(struct addrinfo *res);
    const char *gai_strerror(int errcode);
    struct hostent *gethostbyname(const char *name);
    uint16_t htons(uint16_t hostshort);
    uint16_t ntohs(uint16_t netshort);
    uint32_t htonl(uint32_t hostlong);
    uint32_t ntohl(uint32_t netlong);
    in_addr_t inet_addr(const char *cp);
    char *inet_ntoa(struct in_addr in);
    int inet_pton(int af, const char *src, void *dst);
    const char *inet_ntop(int af, const void *src, char *dst, socklen_t size);
    int select(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds, struct timeval *timeout);
    int poll(struct pollfd *fds, nfds_t nfds, int timeout);
    int epoll_create(int size);
    int epoll_create1(int flags);
    int epoll_ctl(int epfd, int op, int fd, struct epoll_event *event);
    int epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout);
    int eventfd(unsigned int initval, int flags);

    int pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*start_routine)(void *), void *arg);
    int pthread_join(pthread_t thread, void **retval);
    int pthread_detach(pthread_t thread);
    pthread_t pthread_self(void);
    void pthread_exit(void *retval);
    int pthread_attr_init(pthread_attr_t *attr);
    int pthread_attr_destroy(pthread_attr_t *attr);
    int pthread_attr_setstacksize(pthread_attr_t *attr, size_t stacksize);
    int pthread_attr_setdetachstate(pthread_attr_t *attr, int detachstate);
    int pthread_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *attr);
    int pthread_mutex_destroy(pthread_mutex_t *mutex);
    int pthread_mutex_lock(pthread_mutex_t *mutex);
    int pthread_mutex_trylock(pthread_mutex_t *mutex);
    int pthread_mutex_unlock(pthread_mutex_t *mutex);
    int pthread_cond_init(pthread_cond_t *cond, const pthread_condattr_t *attr);
    int pthread_cond_destroy(pthread_cond_t *cond);
    int pthread_cond_wait(pthread_cond_t *cond, pthread_mutex_t *mutex);
    int pthread_cond_timedwait(pthread_cond_t *cond, pthread_mutex_t *mutex, const struct timespec *abstime);
    int pthread_cond_signal(pthread_cond_t *cond);
    int pthread_cond_broadcast(pthread_cond_t *cond);
    int pthread_rwlock_rdlock(pthread_rwlock_t *rwlock);
    int pthread_rwlock_wrlock(pthread_rwlock_t *rwlock);
    int pthread_rwlock_unlock(pthread_rwlock_t *rwlock);
    int pthread_key_create(pthread_key_t *key, void (*destructor)(void *));
    void *pthread_getspecific(pthread_key_t key);
    int pthread_setspecific(pthread_key_t key, const void *value);
    int pthread_once(pthread_once_t *once_control, void (*init_routine)(void));
    int pthread_kill(pthread_t thread, int sig);
    int pthread_setname_np(pthread_t thread, const char *name);

    double sqrt(double x);
    double pow(double x, double y);
    double exp(double x);
    double log(double x);
    double log10(double x);
    double floor(double x);
    double ceil(double x);
    double fabs(double x);
    double fmod(double x, double y);
    double sin(double x);
    double cos(double x);
    double tan(double x);
    double atan2(double y, double x);
    float sqrtf(float x);
    float powf(float x, float y);
    """#
}
