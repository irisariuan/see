// Windows API core declarations, written for See from the documented Win32/NT API surface
// (function names, parameter lists and structure layouts are interface facts; no SDK or
// MinGW header text is copied). Each DLL section starts with a `#line` marker so the builder
// can split one source into per-DLL libraries that share the base types.

enum WindowsSources {
    static let base = #"""
    #line 1 "windows_base.h"
    #if defined(__i386__)
    #define WINAPI __stdcall
    #define NTAPI __stdcall
    #define WSAAPI __stdcall
    #else
    #define WINAPI
    #define NTAPI
    #define WSAAPI
    #endif
    #define CALLBACK WINAPI
    typedef unsigned char BYTE;
    typedef unsigned char UCHAR;
    typedef unsigned char BOOLEAN;
    typedef char CHAR;
    typedef char CCHAR;
    typedef unsigned short WORD;
    typedef unsigned short USHORT;
    typedef short SHORT;
    typedef unsigned short WCHAR;
    typedef int BOOL;
    typedef int INT;
    typedef unsigned int UINT;
    typedef long LONG;
    typedef unsigned long ULONG;
    typedef unsigned long DWORD;
    typedef float FLOAT;
    typedef long long LONGLONG;
    typedef unsigned long long ULONGLONG;
    typedef unsigned long long DWORD64;
    typedef unsigned long long QWORD;
    typedef signed char INT8;
    typedef unsigned char UINT8;
    typedef short INT16;
    typedef unsigned short UINT16;
    typedef int INT32;
    typedef unsigned int UINT32;
    typedef long long INT64;
    typedef unsigned long long UINT64;
    typedef int LONG32;
    typedef unsigned int ULONG32;
    typedef unsigned int DWORD32;
    #if defined(__LP64__) || defined(__x86_64__) || defined(__arm64__) || defined(__aarch64__)
    typedef long long INT_PTR;
    typedef unsigned long long UINT_PTR;
    typedef long long LONG_PTR;
    typedef unsigned long long ULONG_PTR;
    #else
    typedef int INT_PTR;
    typedef unsigned int UINT_PTR;
    typedef long LONG_PTR;
    typedef unsigned long ULONG_PTR;
    #endif
    typedef ULONG_PTR SIZE_T;
    typedef LONG_PTR SSIZE_T;
    typedef ULONG_PTR DWORD_PTR;
    typedef ULONG_PTR KAFFINITY;
    typedef void VOID;
    typedef void *PVOID;
    typedef void *LPVOID;
    typedef const void *LPCVOID;
    typedef void *HANDLE;
    typedef HANDLE *PHANDLE;
    typedef HANDLE *LPHANDLE;
    typedef BOOL *PBOOL;
    typedef BOOL *LPBOOL;
    typedef BYTE *PBYTE;
    typedef BYTE *LPBYTE;
    typedef UCHAR *PUCHAR;
    typedef BOOLEAN *PBOOLEAN;
    typedef WORD *PWORD;
    typedef WORD *LPWORD;
    typedef USHORT *PUSHORT;
    typedef DWORD *PDWORD;
    typedef DWORD *LPDWORD;
    typedef ULONG *PULONG;
    typedef LONG *PLONG;
    typedef LONG *LPLONG;
    typedef INT *PINT;
    typedef INT *LPINT;
    typedef UINT *PUINT;
    typedef SIZE_T *PSIZE_T;
    typedef ULONG_PTR *PULONG_PTR;
    typedef ULONGLONG *PULONGLONG;
    typedef DWORD64 *PDWORD64;
    typedef CHAR *PCHAR;
    typedef CHAR *LPSTR;
    typedef CHAR *PSTR;
    typedef const CHAR *LPCSTR;
    typedef const CHAR *PCSTR;
    typedef WCHAR *PWCHAR;
    typedef WCHAR *LPWSTR;
    typedef WCHAR *PWSTR;
    typedef const WCHAR *LPCWSTR;
    typedef const WCHAR *PCWSTR;
    typedef LONG HRESULT;
    typedef LONG NTSTATUS;
    typedef NTSTATUS *PNTSTATUS;
    typedef DWORD LCID;
    typedef WORD LANGID;
    typedef DWORD ACCESS_MASK;
    typedef ACCESS_MASK REGSAM;
    typedef WORD ATOM;
    typedef UINT_PTR WPARAM;
    typedef LONG_PTR LPARAM;
    typedef LONG_PTR LRESULT;
    typedef struct HINSTANCE__ *HINSTANCE;
    typedef HINSTANCE HMODULE;
    typedef struct HWND__ *HWND;
    typedef struct HDC__ *HDC;
    typedef struct HMENU__ *HMENU;
    typedef struct HICON__ *HICON;
    typedef HICON HCURSOR;
    typedef struct HBRUSH__ *HBRUSH;
    typedef struct HKEY__ *HKEY;
    typedef HKEY *PHKEY;
    typedef HANDLE HGLOBAL;
    typedef HANDLE HLOCAL;
    typedef HANDLE HRSRC;
    typedef HANDLE SC_HANDLE;
    typedef ULONG_PTR HCRYPTPROV;
    typedef ULONG_PTR HCRYPTKEY;
    typedef ULONG_PTR HCRYPTHASH;
    typedef void *PSID;
    typedef void *PSECURITY_DESCRIPTOR;
    typedef LONG LSTATUS;
    typedef int (WINAPI *FARPROC)(void);
    typedef DWORD (WINAPI *LPTHREAD_START_ROUTINE)(LPVOID lpThreadParameter);
    typedef LRESULT (CALLBACK *WNDPROC)(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);

    typedef union _LARGE_INTEGER { struct { DWORD LowPart; LONG HighPart; } u; LONGLONG QuadPart; } LARGE_INTEGER;
    typedef LARGE_INTEGER *PLARGE_INTEGER;
    typedef union _ULARGE_INTEGER { struct { DWORD LowPart; DWORD HighPart; } u; ULONGLONG QuadPart; } ULARGE_INTEGER;
    typedef ULARGE_INTEGER *PULARGE_INTEGER;
    typedef struct _GUID { unsigned long Data1; unsigned short Data2; unsigned short Data3; unsigned char Data4[8]; } GUID;
    typedef GUID *LPGUID;
    typedef const GUID *LPCGUID;
    typedef struct _FILETIME { DWORD dwLowDateTime; DWORD dwHighDateTime; } FILETIME, *PFILETIME, *LPFILETIME;
    typedef struct _SYSTEMTIME {
        WORD wYear; WORD wMonth; WORD wDayOfWeek; WORD wDay; WORD wHour; WORD wMinute; WORD wSecond; WORD wMilliseconds;
    } SYSTEMTIME, *PSYSTEMTIME, *LPSYSTEMTIME;
    typedef struct _SECURITY_ATTRIBUTES { DWORD nLength; LPVOID lpSecurityDescriptor; BOOL bInheritHandle; } SECURITY_ATTRIBUTES, *PSECURITY_ATTRIBUTES, *LPSECURITY_ATTRIBUTES;
    typedef struct _OVERLAPPED {
        ULONG_PTR Internal; ULONG_PTR InternalHigh;
        union { struct { DWORD Offset; DWORD OffsetHigh; } s; PVOID Pointer; } u;
        HANDLE hEvent;
    } OVERLAPPED, *LPOVERLAPPED;
    typedef void (WINAPI *LPOVERLAPPED_COMPLETION_ROUTINE)(DWORD dwErrorCode, DWORD dwNumberOfBytesTransfered, LPOVERLAPPED lpOverlapped);
    typedef struct _LIST_ENTRY { struct _LIST_ENTRY *Flink; struct _LIST_ENTRY *Blink; } LIST_ENTRY, *PLIST_ENTRY;
    typedef struct _RTL_CRITICAL_SECTION_DEBUG {
        WORD Type; WORD CreatorBackTraceIndex; struct _RTL_CRITICAL_SECTION *CriticalSection; LIST_ENTRY ProcessLocksList;
        DWORD EntryCount; DWORD ContentionCount; DWORD Flags; WORD CreatorBackTraceIndexHigh; WORD SpareWORD;
    } RTL_CRITICAL_SECTION_DEBUG, *PRTL_CRITICAL_SECTION_DEBUG;
    typedef struct _RTL_CRITICAL_SECTION {
        PRTL_CRITICAL_SECTION_DEBUG DebugInfo; LONG LockCount; LONG RecursionCount; HANDLE OwningThread;
        HANDLE LockSemaphore; ULONG_PTR SpinCount;
    } RTL_CRITICAL_SECTION, CRITICAL_SECTION, *PRTL_CRITICAL_SECTION, *LPCRITICAL_SECTION;
    typedef struct _RTL_SRWLOCK { PVOID Ptr; } SRWLOCK, *PSRWLOCK;
    typedef struct _RTL_CONDITION_VARIABLE { PVOID Ptr; } CONDITION_VARIABLE, *PCONDITION_VARIABLE;
    typedef union _RTL_RUN_ONCE { PVOID Ptr; } INIT_ONCE, *PINIT_ONCE, *LPINIT_ONCE;
    typedef BOOL (WINAPI *PINIT_ONCE_FN)(PINIT_ONCE InitOnce, PVOID Parameter, PVOID *Context);
    typedef struct _WIN32_FIND_DATAA {
        DWORD dwFileAttributes; FILETIME ftCreationTime; FILETIME ftLastAccessTime; FILETIME ftLastWriteTime;
        DWORD nFileSizeHigh; DWORD nFileSizeLow; DWORD dwReserved0; DWORD dwReserved1;
        CHAR cFileName[260]; CHAR cAlternateFileName[14];
    } WIN32_FIND_DATAA, *PWIN32_FIND_DATAA, *LPWIN32_FIND_DATAA;
    typedef struct _WIN32_FIND_DATAW {
        DWORD dwFileAttributes; FILETIME ftCreationTime; FILETIME ftLastAccessTime; FILETIME ftLastWriteTime;
        DWORD nFileSizeHigh; DWORD nFileSizeLow; DWORD dwReserved0; DWORD dwReserved1;
        WCHAR cFileName[260]; WCHAR cAlternateFileName[14];
    } WIN32_FIND_DATAW, *PWIN32_FIND_DATAW, *LPWIN32_FIND_DATAW;
    typedef struct _STARTUPINFOA {
        DWORD cb; LPSTR lpReserved; LPSTR lpDesktop; LPSTR lpTitle; DWORD dwX; DWORD dwY; DWORD dwXSize; DWORD dwYSize;
        DWORD dwXCountChars; DWORD dwYCountChars; DWORD dwFillAttribute; DWORD dwFlags; WORD wShowWindow; WORD cbReserved2;
        LPBYTE lpReserved2; HANDLE hStdInput; HANDLE hStdOutput; HANDLE hStdError;
    } STARTUPINFOA, *LPSTARTUPINFOA;
    typedef struct _STARTUPINFOW {
        DWORD cb; LPWSTR lpReserved; LPWSTR lpDesktop; LPWSTR lpTitle; DWORD dwX; DWORD dwY; DWORD dwXSize; DWORD dwYSize;
        DWORD dwXCountChars; DWORD dwYCountChars; DWORD dwFillAttribute; DWORD dwFlags; WORD wShowWindow; WORD cbReserved2;
        LPBYTE lpReserved2; HANDLE hStdInput; HANDLE hStdOutput; HANDLE hStdError;
    } STARTUPINFOW, *LPSTARTUPINFOW;
    typedef struct _PROCESS_INFORMATION { HANDLE hProcess; HANDLE hThread; DWORD dwProcessId; DWORD dwThreadId; } PROCESS_INFORMATION, *PPROCESS_INFORMATION, *LPPROCESS_INFORMATION;
    typedef struct _MEMORY_BASIC_INFORMATION {
        PVOID BaseAddress; PVOID AllocationBase; DWORD AllocationProtect;
    #if defined(__x86_64__) || defined(__arm64__) || defined(__aarch64__)
        WORD PartitionId;
    #endif
        SIZE_T RegionSize; DWORD State; DWORD Protect; DWORD Type;
    } MEMORY_BASIC_INFORMATION, *PMEMORY_BASIC_INFORMATION;
    typedef struct _SYSTEM_INFO {
        union { DWORD dwOemId; struct { WORD wProcessorArchitecture; WORD wReserved; } s; } u;
        DWORD dwPageSize; LPVOID lpMinimumApplicationAddress; LPVOID lpMaximumApplicationAddress;
        DWORD_PTR dwActiveProcessorMask; DWORD dwNumberOfProcessors; DWORD dwProcessorType;
        DWORD dwAllocationGranularity; WORD wProcessorLevel; WORD wProcessorRevision;
    } SYSTEM_INFO, *LPSYSTEM_INFO;
    typedef struct _OSVERSIONINFOW {
        DWORD dwOSVersionInfoSize; DWORD dwMajorVersion; DWORD dwMinorVersion; DWORD dwBuildNumber; DWORD dwPlatformId;
        WCHAR szCSDVersion[128];
    } OSVERSIONINFOW, *LPOSVERSIONINFOW, RTL_OSVERSIONINFOW, *PRTL_OSVERSIONINFOW;
    typedef struct _BY_HANDLE_FILE_INFORMATION {
        DWORD dwFileAttributes; FILETIME ftCreationTime; FILETIME ftLastAccessTime; FILETIME ftLastWriteTime;
        DWORD dwVolumeSerialNumber; DWORD nFileSizeHigh; DWORD nFileSizeLow; DWORD nNumberOfLinks;
        DWORD nFileIndexHigh; DWORD nFileIndexLow;
    } BY_HANDLE_FILE_INFORMATION, *LPBY_HANDLE_FILE_INFORMATION;
    typedef struct tagPROCESSENTRY32W {
        DWORD dwSize; DWORD cntUsage; DWORD th32ProcessID; ULONG_PTR th32DefaultHeapID; DWORD th32ModuleID;
        DWORD cntThreads; DWORD th32ParentProcessID; LONG pcPriClassBase; DWORD dwFlags; WCHAR szExeFile[260];
    } PROCESSENTRY32W, *LPPROCESSENTRY32W;
    typedef struct tagPROCESSENTRY32 {
        DWORD dwSize; DWORD cntUsage; DWORD th32ProcessID; ULONG_PTR th32DefaultHeapID; DWORD th32ModuleID;
        DWORD cntThreads; DWORD th32ParentProcessID; LONG pcPriClassBase; DWORD dwFlags; CHAR szExeFile[260];
    } PROCESSENTRY32, *LPPROCESSENTRY32;
    typedef struct _EXCEPTION_RECORD {
        DWORD ExceptionCode; DWORD ExceptionFlags; struct _EXCEPTION_RECORD *ExceptionRecord; PVOID ExceptionAddress;
        DWORD NumberParameters; ULONG_PTR ExceptionInformation[15];
    } EXCEPTION_RECORD, *PEXCEPTION_RECORD;
    typedef struct _CONTEXT CONTEXT, *PCONTEXT;
    typedef struct _EXCEPTION_POINTERS { PEXCEPTION_RECORD ExceptionRecord; PCONTEXT ContextRecord; } EXCEPTION_POINTERS, *PEXCEPTION_POINTERS;
    typedef LONG (WINAPI *LPTOP_LEVEL_EXCEPTION_FILTER)(PEXCEPTION_POINTERS ExceptionInfo);
    typedef LONG (NTAPI *PVECTORED_EXCEPTION_HANDLER)(PEXCEPTION_POINTERS ExceptionInfo);
    typedef struct _POINT { LONG x; LONG y; } POINT, *PPOINT, *LPPOINT;
    typedef struct _RECT { LONG left; LONG top; LONG right; LONG bottom; } RECT, *PRECT, *LPRECT;
    typedef const RECT *LPCRECT;
    typedef struct tagMSG { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; POINT pt; } MSG, *PMSG, *LPMSG;
    typedef struct tagWNDCLASSA {
        UINT style; WNDPROC lpfnWndProc; int cbClsExtra; int cbWndExtra; HINSTANCE hInstance; HICON hIcon; HCURSOR hCursor;
        HBRUSH hbrBackground; LPCSTR lpszMenuName; LPCSTR lpszClassName;
    } WNDCLASSA, *LPWNDCLASSA;
    typedef struct tagWNDCLASSW {
        UINT style; WNDPROC lpfnWndProc; int cbClsExtra; int cbWndExtra; HINSTANCE hInstance; HICON hIcon; HCURSOR hCursor;
        HBRUSH hbrBackground; LPCWSTR lpszMenuName; LPCWSTR lpszClassName;
    } WNDCLASSW, *LPWNDCLASSW;
    typedef struct tagWNDCLASSEXA {
        UINT cbSize; UINT style; WNDPROC lpfnWndProc; int cbClsExtra; int cbWndExtra; HINSTANCE hInstance; HICON hIcon;
        HCURSOR hCursor; HBRUSH hbrBackground; LPCSTR lpszMenuName; LPCSTR lpszClassName; HICON hIconSm;
    } WNDCLASSEXA, *LPWNDCLASSEXA;
    typedef struct tagWNDCLASSEXW {
        UINT cbSize; UINT style; WNDPROC lpfnWndProc; int cbClsExtra; int cbWndExtra; HINSTANCE hInstance; HICON hIcon;
        HCURSOR hCursor; HBRUSH hbrBackground; LPCWSTR lpszMenuName; LPCWSTR lpszClassName; HICON hIconSm;
    } WNDCLASSEXW, *LPWNDCLASSEXW;
    typedef struct tagPAINTSTRUCT { HDC hdc; BOOL fErase; RECT rcPaint; BOOL fRestore; BOOL fIncUpdate; BYTE rgbReserved[32]; } PAINTSTRUCT, *LPPAINTSTRUCT;
    typedef struct _UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } UNICODE_STRING, *PUNICODE_STRING;
    typedef const UNICODE_STRING *PCUNICODE_STRING;
    typedef struct _STRING { USHORT Length; USHORT MaximumLength; PCHAR Buffer; } ANSI_STRING, *PANSI_STRING;
    typedef struct _OBJECT_ATTRIBUTES {
        ULONG Length; HANDLE RootDirectory; PUNICODE_STRING ObjectName; ULONG Attributes; PVOID SecurityDescriptor;
        PVOID SecurityQualityOfService;
    } OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;
    typedef struct _IO_STATUS_BLOCK { union { NTSTATUS Status; PVOID Pointer; } u; ULONG_PTR Information; } IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;
    typedef void (NTAPI *PIO_APC_ROUTINE)(PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, ULONG Reserved);
    typedef struct _CLIENT_ID { HANDLE UniqueProcess; HANDLE UniqueThread; } CLIENT_ID, *PCLIENT_ID;
    typedef enum _PROCESSINFOCLASS {
        ProcessBasicInformation = 0, ProcessDebugPort = 7, ProcessWow64Information = 26, ProcessImageFileName = 27,
        ProcessBreakOnTermination = 29, ProcessDebugObjectHandle = 30, ProcessDebugFlags = 31
    } PROCESSINFOCLASS;
    typedef enum _THREADINFOCLASS { ThreadBasicInformation = 0, ThreadHideFromDebugger = 17 } THREADINFOCLASS;
    typedef enum _SYSTEM_INFORMATION_CLASS {
        SystemBasicInformation = 0, SystemProcessInformation = 5, SystemModuleInformation = 11, SystemKernelDebuggerInformation = 35
    } SYSTEM_INFORMATION_CLASS;
    typedef enum _FILE_INFORMATION_CLASS { FileDirectoryInformation = 1, FileBasicInformation = 4, FileStandardInformation = 5 } FILE_INFORMATION_CLASS;
    typedef enum _SECTION_INHERIT { ViewShare = 1, ViewUnmap = 2 } SECTION_INHERIT;
    typedef struct _PEB *PPEB;
    typedef struct _PROCESS_BASIC_INFORMATION {
        NTSTATUS ExitStatus; PPEB PebBaseAddress; ULONG_PTR AffinityMask; LONG BasePriority; ULONG_PTR UniqueProcessId;
        ULONG_PTR InheritedFromUniqueProcessId;
    } PROCESS_BASIC_INFORMATION, *PPROCESS_BASIC_INFORMATION;
    typedef enum _TOKEN_INFORMATION_CLASS { TokenUser = 1, TokenGroups = 2, TokenPrivileges = 3, TokenElevation = 20, TokenIntegrityLevel = 25 } TOKEN_INFORMATION_CLASS;
    typedef struct _LUID { DWORD LowPart; LONG HighPart; } LUID, *PLUID;
    typedef struct _LUID_AND_ATTRIBUTES { LUID Luid; DWORD Attributes; } LUID_AND_ATTRIBUTES;
    typedef struct _TOKEN_PRIVILEGES { DWORD PrivilegeCount; LUID_AND_ATTRIBUTES Privileges[1]; } TOKEN_PRIVILEGES, *PTOKEN_PRIVILEGES;
    typedef enum _SID_NAME_USE { SidTypeUser = 1, SidTypeGroup, SidTypeDomain, SidTypeAlias, SidTypeWellKnownGroup } SID_NAME_USE, *PSID_NAME_USE;
    typedef struct _SERVICE_STATUS {
        DWORD dwServiceType; DWORD dwCurrentState; DWORD dwControlsAccepted; DWORD dwWin32ExitCode;
        DWORD dwServiceSpecificExitCode; DWORD dwCheckPoint; DWORD dwWaitHint;
    } SERVICE_STATUS, *LPSERVICE_STATUS;
    typedef HANDLE SERVICE_STATUS_HANDLE;
    typedef void (WINAPI *LPSERVICE_MAIN_FUNCTIONW)(DWORD dwNumServicesArgs, LPWSTR *lpServiceArgVectors);
    typedef void (WINAPI *LPSERVICE_MAIN_FUNCTIONA)(DWORD dwNumServicesArgs, LPSTR *lpServiceArgVectors);
    typedef void (WINAPI *LPHANDLER_FUNCTION)(DWORD dwControl);
    typedef struct _SERVICE_TABLE_ENTRYW { LPWSTR lpServiceName; LPSERVICE_MAIN_FUNCTIONW lpServiceProc; } SERVICE_TABLE_ENTRYW;
    typedef struct _SERVICE_TABLE_ENTRYA { LPSTR lpServiceName; LPSERVICE_MAIN_FUNCTIONA lpServiceProc; } SERVICE_TABLE_ENTRYA;

    #define INVALID_HANDLE_VALUE ((HANDLE)(LONG_PTR)-1)
    #define MAX_PATH 260
    #define GENERIC_READ 0x80000000
    #define GENERIC_WRITE 0x40000000
    #define GENERIC_EXECUTE 0x20000000
    #define GENERIC_ALL 0x10000000
    #define FILE_SHARE_READ 0x00000001
    #define FILE_SHARE_WRITE 0x00000002
    #define FILE_SHARE_DELETE 0x00000004
    #define CREATE_NEW 1
    #define CREATE_ALWAYS 2
    #define OPEN_EXISTING 3
    #define OPEN_ALWAYS 4
    #define TRUNCATE_EXISTING 5
    #define FILE_ATTRIBUTE_READONLY 0x00000001
    #define FILE_ATTRIBUTE_HIDDEN 0x00000002
    #define FILE_ATTRIBUTE_SYSTEM 0x00000004
    #define FILE_ATTRIBUTE_DIRECTORY 0x00000010
    #define FILE_ATTRIBUTE_NORMAL 0x00000080
    #define FILE_FLAG_OVERLAPPED 0x40000000
    #define MEM_COMMIT 0x00001000
    #define MEM_RESERVE 0x00002000
    #define MEM_DECOMMIT 0x00004000
    #define MEM_RELEASE 0x00008000
    #define PAGE_NOACCESS 0x01
    #define PAGE_READONLY 0x02
    #define PAGE_READWRITE 0x04
    #define PAGE_EXECUTE 0x10
    #define PAGE_EXECUTE_READ 0x20
    #define PAGE_EXECUTE_READWRITE 0x40
    #define INFINITE 0xFFFFFFFF
    #define WAIT_OBJECT_0 0
    #define WAIT_TIMEOUT 258
    #define WAIT_FAILED 0xFFFFFFFF
    #define PROCESS_ALL_ACCESS 0x001FFFFF
    #define PROCESS_VM_READ 0x0010
    #define PROCESS_VM_WRITE 0x0020
    #define PROCESS_VM_OPERATION 0x0008
    #define PROCESS_QUERY_INFORMATION 0x0400
    #define CREATE_SUSPENDED 0x00000004
    #define TH32CS_SNAPPROCESS 0x00000002
    #define TH32CS_SNAPTHREAD 0x00000004
    #define TH32CS_SNAPMODULE 0x00000008
    #define HKEY_CLASSES_ROOT ((HKEY)(ULONG_PTR)((LONG)0x80000000))
    #define HKEY_CURRENT_USER ((HKEY)(ULONG_PTR)((LONG)0x80000001))
    #define HKEY_LOCAL_MACHINE ((HKEY)(ULONG_PTR)((LONG)0x80000002))
    #define KEY_READ 0x20019
    #define KEY_WRITE 0x20006
    #define KEY_ALL_ACCESS 0xF003F
    #define REG_SZ 1
    #define REG_EXPAND_SZ 2
    #define REG_BINARY 3
    #define REG_DWORD 4
    #define REG_MULTI_SZ 7
    #define REG_QWORD 11
    #define ERROR_SUCCESS 0
    #define ERROR_FILE_NOT_FOUND 2
    #define ERROR_ACCESS_DENIED 5
    #define ERROR_INVALID_HANDLE 6
    #define ERROR_INSUFFICIENT_BUFFER 122
    #define ERROR_ALREADY_EXISTS 183
    #define ERROR_MORE_DATA 234
    #define ERROR_NO_MORE_ITEMS 259
    #define STATUS_SUCCESS 0
    #define STATUS_ACCESS_DENIED 0xC0000022
    #define STATUS_INFO_LENGTH_MISMATCH 0xC0000004
    #define MB_OK 0x00000000
    #define MB_OKCANCEL 0x00000001
    #define MB_YESNO 0x00000004
    #define MB_ICONERROR 0x00000010
    #define MB_ICONWARNING 0x00000030
    #define MB_ICONINFORMATION 0x00000040
    #define WM_CREATE 0x0001
    #define WM_DESTROY 0x0002
    #define WM_PAINT 0x000F
    #define WM_CLOSE 0x0010
    #define WM_QUIT 0x0012
    #define WM_KEYDOWN 0x0100
    #define WM_KEYUP 0x0101
    #define WM_CHAR 0x0102
    #define WM_COMMAND 0x0111
    #define WM_TIMER 0x0113
    #define WM_USER 0x0400
    #define SW_HIDE 0
    #define SW_SHOWNORMAL 1
    #define SW_SHOW 5
    #define DLL_PROCESS_ATTACH 1
    #define DLL_THREAD_ATTACH 2
    #define DLL_THREAD_DETACH 3
    #define DLL_PROCESS_DETACH 0
    #define CP_ACP 0
    #define CP_UTF8 65001
    #define STD_INPUT_HANDLE ((DWORD)-10)
    #define STD_OUTPUT_HANDLE ((DWORD)-11)
    #define STD_ERROR_HANDLE ((DWORD)-12)
    """#

    static let kernel32 = #"""
    #line 1 "kernel32.h"
    HMODULE WINAPI LoadLibraryA(LPCSTR lpLibFileName);
    HMODULE WINAPI LoadLibraryW(LPCWSTR lpLibFileName);
    HMODULE WINAPI LoadLibraryExA(LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags);
    HMODULE WINAPI LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags);
    BOOL WINAPI FreeLibrary(HMODULE hLibModule);
    void WINAPI FreeLibraryAndExitThread(HMODULE hLibModule, DWORD dwExitCode);
    FARPROC WINAPI GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
    HMODULE WINAPI GetModuleHandleA(LPCSTR lpModuleName);
    HMODULE WINAPI GetModuleHandleW(LPCWSTR lpModuleName);
    BOOL WINAPI GetModuleHandleExW(DWORD dwFlags, LPCWSTR lpModuleName, HMODULE *phModule);
    DWORD WINAPI GetModuleFileNameA(HMODULE hModule, LPSTR lpFilename, DWORD nSize);
    DWORD WINAPI GetModuleFileNameW(HMODULE hModule, LPWSTR lpFilename, DWORD nSize);
    BOOL WINAPI DisableThreadLibraryCalls(HMODULE hLibModule);
    HANDLE WINAPI CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);
    HANDLE WINAPI CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);
    BOOL WINAPI ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead, LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped);
    BOOL WINAPI WriteFile(HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite, LPDWORD lpNumberOfBytesWritten, LPOVERLAPPED lpOverlapped);
    BOOL WINAPI ReadFileEx(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead, LPOVERLAPPED lpOverlapped, LPOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
    BOOL WINAPI WriteFileEx(HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite, LPOVERLAPPED lpOverlapped, LPOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);
    BOOL WINAPI CloseHandle(HANDLE hObject);
    BOOL WINAPI DuplicateHandle(HANDLE hSourceProcessHandle, HANDLE hSourceHandle, HANDLE hTargetProcessHandle, LPHANDLE lpTargetHandle, DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwOptions);
    BOOL WINAPI DeleteFileA(LPCSTR lpFileName);
    BOOL WINAPI DeleteFileW(LPCWSTR lpFileName);
    BOOL WINAPI CopyFileA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName, BOOL bFailIfExists);
    BOOL WINAPI CopyFileW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName, BOOL bFailIfExists);
    BOOL WINAPI MoveFileA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName);
    BOOL WINAPI MoveFileW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName);
    BOOL WINAPI MoveFileExW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName, DWORD dwFlags);
    BOOL WINAPI CreateDirectoryA(LPCSTR lpPathName, LPSECURITY_ATTRIBUTES lpSecurityAttributes);
    BOOL WINAPI CreateDirectoryW(LPCWSTR lpPathName, LPSECURITY_ATTRIBUTES lpSecurityAttributes);
    BOOL WINAPI RemoveDirectoryA(LPCSTR lpPathName);
    BOOL WINAPI RemoveDirectoryW(LPCWSTR lpPathName);
    HANDLE WINAPI FindFirstFileA(LPCSTR lpFileName, LPWIN32_FIND_DATAA lpFindFileData);
    HANDLE WINAPI FindFirstFileW(LPCWSTR lpFileName, LPWIN32_FIND_DATAW lpFindFileData);
    BOOL WINAPI FindNextFileA(HANDLE hFindFile, LPWIN32_FIND_DATAA lpFindFileData);
    BOOL WINAPI FindNextFileW(HANDLE hFindFile, LPWIN32_FIND_DATAW lpFindFileData);
    BOOL WINAPI FindClose(HANDLE hFindFile);
    DWORD WINAPI GetFileAttributesA(LPCSTR lpFileName);
    DWORD WINAPI GetFileAttributesW(LPCWSTR lpFileName);
    BOOL WINAPI SetFileAttributesW(LPCWSTR lpFileName, DWORD dwFileAttributes);
    DWORD WINAPI GetFileSize(HANDLE hFile, LPDWORD lpFileSizeHigh);
    BOOL WINAPI GetFileSizeEx(HANDLE hFile, PLARGE_INTEGER lpFileSize);
    DWORD WINAPI GetFileType(HANDLE hFile);
    BOOL WINAPI GetFileInformationByHandle(HANDLE hFile, LPBY_HANDLE_FILE_INFORMATION lpFileInformation);
    DWORD WINAPI SetFilePointer(HANDLE hFile, LONG lDistanceToMove, PLONG lpDistanceToMoveHigh, DWORD dwMoveMethod);
    BOOL WINAPI SetFilePointerEx(HANDLE hFile, LARGE_INTEGER liDistanceToMove, PLARGE_INTEGER lpNewFilePointer, DWORD dwMoveMethod);
    BOOL WINAPI SetEndOfFile(HANDLE hFile);
    BOOL WINAPI FlushFileBuffers(HANDLE hFile);
    BOOL WINAPI GetFileTime(HANDLE hFile, LPFILETIME lpCreationTime, LPFILETIME lpLastAccessTime, LPFILETIME lpLastWriteTime);
    BOOL WINAPI SetFileTime(HANDLE hFile, const FILETIME *lpCreationTime, const FILETIME *lpLastAccessTime, const FILETIME *lpLastWriteTime);
    BOOL WINAPI DeviceIoControl(HANDLE hDevice, DWORD dwIoControlCode, LPVOID lpInBuffer, DWORD nInBufferSize, LPVOID lpOutBuffer, DWORD nOutBufferSize, LPDWORD lpBytesReturned, LPOVERLAPPED lpOverlapped);
    BOOL WINAPI GetOverlappedResult(HANDLE hFile, LPOVERLAPPED lpOverlapped, LPDWORD lpNumberOfBytesTransferred, BOOL bWait);
    DWORD WINAPI GetTempPathA(DWORD nBufferLength, LPSTR lpBuffer);
    DWORD WINAPI GetTempPathW(DWORD nBufferLength, LPWSTR lpBuffer);
    UINT WINAPI GetTempFileNameW(LPCWSTR lpPathName, LPCWSTR lpPrefixString, UINT uUnique, LPWSTR lpTempFileName);
    DWORD WINAPI GetCurrentDirectoryA(DWORD nBufferLength, LPSTR lpBuffer);
    DWORD WINAPI GetCurrentDirectoryW(DWORD nBufferLength, LPWSTR lpBuffer);
    BOOL WINAPI SetCurrentDirectoryW(LPCWSTR lpPathName);
    DWORD WINAPI GetFullPathNameW(LPCWSTR lpFileName, DWORD nBufferLength, LPWSTR lpBuffer, LPWSTR *lpFilePart);
    UINT WINAPI GetSystemDirectoryA(LPSTR lpBuffer, UINT uSize);
    UINT WINAPI GetSystemDirectoryW(LPWSTR lpBuffer, UINT uSize);
    UINT WINAPI GetWindowsDirectoryW(LPWSTR lpBuffer, UINT uSize);
    HANDLE WINAPI CreateFileMappingA(HANDLE hFile, LPSECURITY_ATTRIBUTES lpFileMappingAttributes, DWORD flProtect, DWORD dwMaximumSizeHigh, DWORD dwMaximumSizeLow, LPCSTR lpName);
    HANDLE WINAPI CreateFileMappingW(HANDLE hFile, LPSECURITY_ATTRIBUTES lpFileMappingAttributes, DWORD flProtect, DWORD dwMaximumSizeHigh, DWORD dwMaximumSizeLow, LPCWSTR lpName);
    HANDLE WINAPI OpenFileMappingW(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName);
    LPVOID WINAPI MapViewOfFile(HANDLE hFileMappingObject, DWORD dwDesiredAccess, DWORD dwFileOffsetHigh, DWORD dwFileOffsetLow, SIZE_T dwNumberOfBytesToMap);
    BOOL WINAPI UnmapViewOfFile(LPCVOID lpBaseAddress);
    LPVOID WINAPI VirtualAlloc(LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect);
    LPVOID WINAPI VirtualAllocEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect);
    BOOL WINAPI VirtualFree(LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType);
    BOOL WINAPI VirtualFreeEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType);
    BOOL WINAPI VirtualProtect(LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect, PDWORD lpflOldProtect);
    BOOL WINAPI VirtualProtectEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect, PDWORD lpflOldProtect);
    SIZE_T WINAPI VirtualQuery(LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength);
    SIZE_T WINAPI VirtualQueryEx(HANDLE hProcess, LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength);
    BOOL WINAPI ReadProcessMemory(HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize, SIZE_T *lpNumberOfBytesRead);
    BOOL WINAPI WriteProcessMemory(HANDLE hProcess, LPVOID lpBaseAddress, LPCVOID lpBuffer, SIZE_T nSize, SIZE_T *lpNumberOfBytesWritten);
    BOOL WINAPI FlushInstructionCache(HANDLE hProcess, LPCVOID lpBaseAddress, SIZE_T dwSize);
    HANDLE WINAPI GetProcessHeap(void);
    HANDLE WINAPI HeapCreate(DWORD flOptions, SIZE_T dwInitialSize, SIZE_T dwMaximumSize);
    BOOL WINAPI HeapDestroy(HANDLE hHeap);
    LPVOID WINAPI HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
    LPVOID WINAPI HeapReAlloc(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem, SIZE_T dwBytes);
    BOOL WINAPI HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);
    SIZE_T WINAPI HeapSize(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem);
    HLOCAL WINAPI LocalAlloc(UINT uFlags, SIZE_T uBytes);
    HLOCAL WINAPI LocalFree(HLOCAL hMem);
    HGLOBAL WINAPI GlobalAlloc(UINT uFlags, SIZE_T dwBytes);
    HGLOBAL WINAPI GlobalFree(HGLOBAL hMem);
    LPVOID WINAPI GlobalLock(HGLOBAL hMem);
    BOOL WINAPI GlobalUnlock(HGLOBAL hMem);
    BOOL WINAPI CreateProcessA(LPCSTR lpApplicationName, LPSTR lpCommandLine, LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment, LPCSTR lpCurrentDirectory, LPSTARTUPINFOA lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation);
    BOOL WINAPI CreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine, LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation);
    HANDLE WINAPI OpenProcess(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId);
    BOOL WINAPI TerminateProcess(HANDLE hProcess, UINT uExitCode);
    void WINAPI ExitProcess(UINT uExitCode);
    BOOL WINAPI GetExitCodeProcess(HANDLE hProcess, LPDWORD lpExitCode);
    HANDLE WINAPI GetCurrentProcess(void);
    DWORD WINAPI GetCurrentProcessId(void);
    DWORD WINAPI GetProcessId(HANDLE Process);
    HANDLE WINAPI GetCurrentThread(void);
    DWORD WINAPI GetCurrentThreadId(void);
    HANDLE WINAPI CreateThread(LPSECURITY_ATTRIBUTES lpThreadAttributes, SIZE_T dwStackSize, LPTHREAD_START_ROUTINE lpStartAddress, LPVOID lpParameter, DWORD dwCreationFlags, LPDWORD lpThreadId);
    HANDLE WINAPI CreateRemoteThread(HANDLE hProcess, LPSECURITY_ATTRIBUTES lpThreadAttributes, SIZE_T dwStackSize, LPTHREAD_START_ROUTINE lpStartAddress, LPVOID lpParameter, DWORD dwCreationFlags, LPDWORD lpThreadId);
    HANDLE WINAPI OpenThread(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwThreadId);
    void WINAPI ExitThread(DWORD dwExitCode);
    BOOL WINAPI TerminateThread(HANDLE hThread, DWORD dwExitCode);
    BOOL WINAPI GetExitCodeThread(HANDLE hThread, LPDWORD lpExitCode);
    DWORD WINAPI SuspendThread(HANDLE hThread);
    DWORD WINAPI ResumeThread(HANDLE hThread);
    BOOL WINAPI GetThreadContext(HANDLE hThread, PCONTEXT lpContext);
    BOOL WINAPI SetThreadContext(HANDLE hThread, const CONTEXT *lpContext);
    BOOL WINAPI SetThreadPriority(HANDLE hThread, int nPriority);
    DWORD WINAPI QueueUserAPC(void (WINAPI *pfnAPC)(ULONG_PTR), HANDLE hThread, ULONG_PTR dwData);
    void WINAPI Sleep(DWORD dwMilliseconds);
    DWORD WINAPI SleepEx(DWORD dwMilliseconds, BOOL bAlertable);
    BOOL WINAPI SwitchToThread(void);
    DWORD WINAPI WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds);
    DWORD WINAPI WaitForSingleObjectEx(HANDLE hHandle, DWORD dwMilliseconds, BOOL bAlertable);
    DWORD WINAPI WaitForMultipleObjects(DWORD nCount, const HANDLE *lpHandles, BOOL bWaitAll, DWORD dwMilliseconds);
    HANDLE WINAPI CreateEventA(LPSECURITY_ATTRIBUTES lpEventAttributes, BOOL bManualReset, BOOL bInitialState, LPCSTR lpName);
    HANDLE WINAPI CreateEventW(LPSECURITY_ATTRIBUTES lpEventAttributes, BOOL bManualReset, BOOL bInitialState, LPCWSTR lpName);
    HANDLE WINAPI OpenEventW(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName);
    BOOL WINAPI SetEvent(HANDLE hEvent);
    BOOL WINAPI ResetEvent(HANDLE hEvent);
    HANDLE WINAPI CreateMutexA(LPSECURITY_ATTRIBUTES lpMutexAttributes, BOOL bInitialOwner, LPCSTR lpName);
    HANDLE WINAPI CreateMutexW(LPSECURITY_ATTRIBUTES lpMutexAttributes, BOOL bInitialOwner, LPCWSTR lpName);
    HANDLE WINAPI OpenMutexW(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCWSTR lpName);
    BOOL WINAPI ReleaseMutex(HANDLE hMutex);
    HANDLE WINAPI CreateSemaphoreW(LPSECURITY_ATTRIBUTES lpSemaphoreAttributes, LONG lInitialCount, LONG lMaximumCount, LPCWSTR lpName);
    BOOL WINAPI ReleaseSemaphore(HANDLE hSemaphore, LONG lReleaseCount, LPLONG lpPreviousCount);
    void WINAPI InitializeCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
    BOOL WINAPI InitializeCriticalSectionAndSpinCount(LPCRITICAL_SECTION lpCriticalSection, DWORD dwSpinCount);
    BOOL WINAPI InitializeCriticalSectionEx(LPCRITICAL_SECTION lpCriticalSection, DWORD dwSpinCount, DWORD Flags);
    void WINAPI EnterCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
    BOOL WINAPI TryEnterCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
    void WINAPI LeaveCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
    void WINAPI DeleteCriticalSection(LPCRITICAL_SECTION lpCriticalSection);
    void WINAPI InitializeSRWLock(PSRWLOCK SRWLock);
    void WINAPI AcquireSRWLockExclusive(PSRWLOCK SRWLock);
    void WINAPI ReleaseSRWLockExclusive(PSRWLOCK SRWLock);
    void WINAPI AcquireSRWLockShared(PSRWLOCK SRWLock);
    void WINAPI ReleaseSRWLockShared(PSRWLOCK SRWLock);
    void WINAPI InitializeConditionVariable(PCONDITION_VARIABLE ConditionVariable);
    BOOL WINAPI SleepConditionVariableSRW(PCONDITION_VARIABLE ConditionVariable, PSRWLOCK SRWLock, DWORD dwMilliseconds, ULONG Flags);
    BOOL WINAPI SleepConditionVariableCS(PCONDITION_VARIABLE ConditionVariable, LPCRITICAL_SECTION CriticalSection, DWORD dwMilliseconds);
    void WINAPI WakeConditionVariable(PCONDITION_VARIABLE ConditionVariable);
    void WINAPI WakeAllConditionVariable(PCONDITION_VARIABLE ConditionVariable);
    BOOL WINAPI InitOnceExecuteOnce(PINIT_ONCE InitOnce, PINIT_ONCE_FN InitFn, PVOID Parameter, LPVOID *Context);
    LONG WINAPI InterlockedIncrement(LONG volatile *Addend);
    LONG WINAPI InterlockedDecrement(LONG volatile *Addend);
    LONG WINAPI InterlockedExchange(LONG volatile *Target, LONG Value);
    LONG WINAPI InterlockedCompareExchange(LONG volatile *Destination, LONG ExChange, LONG Comperand);
    DWORD WINAPI TlsAlloc(void);
    BOOL WINAPI TlsFree(DWORD dwTlsIndex);
    LPVOID WINAPI TlsGetValue(DWORD dwTlsIndex);
    BOOL WINAPI TlsSetValue(DWORD dwTlsIndex, LPVOID lpTlsValue);
    DWORD WINAPI FlsAlloc(void (WINAPI *lpCallback)(PVOID));
    PVOID WINAPI FlsGetValue(DWORD dwFlsIndex);
    BOOL WINAPI FlsSetValue(DWORD dwFlsIndex, PVOID lpFlsData);
    BOOL WINAPI FlsFree(DWORD dwFlsIndex);
    DWORD WINAPI GetLastError(void);
    void WINAPI SetLastError(DWORD dwErrCode);
    DWORD WINAPI FormatMessageA(DWORD dwFlags, LPCVOID lpSource, DWORD dwMessageId, DWORD dwLanguageId, LPSTR lpBuffer, DWORD nSize, void *Arguments);
    DWORD WINAPI FormatMessageW(DWORD dwFlags, LPCVOID lpSource, DWORD dwMessageId, DWORD dwLanguageId, LPWSTR lpBuffer, DWORD nSize, void *Arguments);
    LPSTR WINAPI GetCommandLineA(void);
    LPWSTR WINAPI GetCommandLineW(void);
    LPWSTR WINAPI GetEnvironmentStringsW(void);
    BOOL WINAPI FreeEnvironmentStringsW(LPWSTR penv);
    DWORD WINAPI GetEnvironmentVariableA(LPCSTR lpName, LPSTR lpBuffer, DWORD nSize);
    DWORD WINAPI GetEnvironmentVariableW(LPCWSTR lpName, LPWSTR lpBuffer, DWORD nSize);
    BOOL WINAPI SetEnvironmentVariableA(LPCSTR lpName, LPCSTR lpValue);
    BOOL WINAPI SetEnvironmentVariableW(LPCWSTR lpName, LPCWSTR lpValue);
    DWORD WINAPI ExpandEnvironmentStringsW(LPCWSTR lpSrc, LPWSTR lpDst, DWORD nSize);
    HANDLE WINAPI GetStdHandle(DWORD nStdHandle);
    BOOL WINAPI SetStdHandle(DWORD nStdHandle, HANDLE hHandle);
    BOOL WINAPI WriteConsoleA(HANDLE hConsoleOutput, const void *lpBuffer, DWORD nNumberOfCharsToWrite, LPDWORD lpNumberOfCharsWritten, LPVOID lpReserved);
    BOOL WINAPI WriteConsoleW(HANDLE hConsoleOutput, const void *lpBuffer, DWORD nNumberOfCharsToWrite, LPDWORD lpNumberOfCharsWritten, LPVOID lpReserved);
    BOOL WINAPI ReadConsoleW(HANDLE hConsoleInput, LPVOID lpBuffer, DWORD nNumberOfCharsToRead, LPDWORD lpNumberOfCharsRead, LPVOID pInputControl);
    BOOL WINAPI GetConsoleMode(HANDLE hConsoleHandle, LPDWORD lpMode);
    BOOL WINAPI SetConsoleMode(HANDLE hConsoleHandle, DWORD dwMode);
    BOOL WINAPI AllocConsole(void);
    BOOL WINAPI FreeConsole(void);
    UINT WINAPI GetConsoleOutputCP(void);
    BOOL WINAPI SetConsoleOutputCP(UINT wCodePageID);
    BOOL WINAPI SetConsoleCtrlHandler(BOOL (WINAPI *HandlerRoutine)(DWORD), BOOL Add);
    void WINAPI GetSystemInfo(LPSYSTEM_INFO lpSystemInfo);
    void WINAPI GetNativeSystemInfo(LPSYSTEM_INFO lpSystemInfo);
    void WINAPI GetSystemTime(LPSYSTEMTIME lpSystemTime);
    void WINAPI GetLocalTime(LPSYSTEMTIME lpSystemTime);
    void WINAPI GetSystemTimeAsFileTime(LPFILETIME lpSystemTimeAsFileTime);
    void WINAPI GetSystemTimePreciseAsFileTime(LPFILETIME lpSystemTimeAsFileTime);
    BOOL WINAPI FileTimeToSystemTime(const FILETIME *lpFileTime, LPSYSTEMTIME lpSystemTime);
    BOOL WINAPI SystemTimeToFileTime(const SYSTEMTIME *lpSystemTime, LPFILETIME lpFileTime);
    BOOL WINAPI FileTimeToLocalFileTime(const FILETIME *lpFileTime, LPFILETIME lpLocalFileTime);
    DWORD WINAPI GetTickCount(void);
    ULONGLONG WINAPI GetTickCount64(void);
    BOOL WINAPI QueryPerformanceCounter(LARGE_INTEGER *lpPerformanceCount);
    BOOL WINAPI QueryPerformanceFrequency(LARGE_INTEGER *lpFrequency);
    BOOL WINAPI GetVersionExW(LPOSVERSIONINFOW lpVersionInformation);
    DWORD WINAPI GetVersion(void);
    BOOL WINAPI GetComputerNameA(LPSTR lpBuffer, LPDWORD nSize);
    BOOL WINAPI GetComputerNameW(LPWSTR lpBuffer, LPDWORD nSize);
    BOOL WINAPI IsDebuggerPresent(void);
    BOOL WINAPI CheckRemoteDebuggerPresent(HANDLE hProcess, PBOOL pbDebuggerPresent);
    void WINAPI OutputDebugStringA(LPCSTR lpOutputString);
    void WINAPI OutputDebugStringW(LPCWSTR lpOutputString);
    void WINAPI DebugBreak(void);
    BOOL WINAPI IsProcessorFeaturePresent(DWORD ProcessorFeature);
    BOOL WINAPI IsWow64Process(HANDLE hProcess, PBOOL Wow64Process);
    LPTOP_LEVEL_EXCEPTION_FILTER WINAPI SetUnhandledExceptionFilter(LPTOP_LEVEL_EXCEPTION_FILTER lpTopLevelExceptionFilter);
    LONG WINAPI UnhandledExceptionFilter(PEXCEPTION_POINTERS ExceptionInfo);
    PVOID WINAPI AddVectoredExceptionHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler);
    ULONG WINAPI RemoveVectoredExceptionHandler(PVOID Handle);
    void WINAPI RaiseException(DWORD dwExceptionCode, DWORD dwExceptionFlags, DWORD nNumberOfArguments, const ULONG_PTR *lpArguments);
    HANDLE WINAPI CreateToolhelp32Snapshot(DWORD dwFlags, DWORD th32ProcessID);
    BOOL WINAPI Process32First(HANDLE hSnapshot, LPPROCESSENTRY32 lppe);
    BOOL WINAPI Process32Next(HANDLE hSnapshot, LPPROCESSENTRY32 lppe);
    BOOL WINAPI Process32FirstW(HANDLE hSnapshot, LPPROCESSENTRY32W lppe);
    BOOL WINAPI Process32NextW(HANDLE hSnapshot, LPPROCESSENTRY32W lppe);
    int WINAPI MultiByteToWideChar(UINT CodePage, DWORD dwFlags, LPCSTR lpMultiByteStr, int cbMultiByte, LPWSTR lpWideCharStr, int cchWideChar);
    int WINAPI WideCharToMultiByte(UINT CodePage, DWORD dwFlags, LPCWSTR lpWideCharStr, int cchWideChar, LPSTR lpMultiByteStr, int cbMultiByte, LPCSTR lpDefaultChar, LPBOOL lpUsedDefaultChar);
    int WINAPI lstrlenA(LPCSTR lpString);
    int WINAPI lstrlenW(LPCWSTR lpString);
    LPSTR WINAPI lstrcpyA(LPSTR lpString1, LPCSTR lpString2);
    LPWSTR WINAPI lstrcpyW(LPWSTR lpString1, LPCWSTR lpString2);
    LPSTR WINAPI lstrcatA(LPSTR lpString1, LPCSTR lpString2);
    LPWSTR WINAPI lstrcatW(LPWSTR lpString1, LPCWSTR lpString2);
    int WINAPI lstrcmpA(LPCSTR lpString1, LPCSTR lpString2);
    int WINAPI lstrcmpW(LPCWSTR lpString1, LPCWSTR lpString2);
    int WINAPI lstrcmpiA(LPCSTR lpString1, LPCSTR lpString2);
    int WINAPI lstrcmpiW(LPCWSTR lpString1, LPCWSTR lpString2);
    UINT WINAPI GetACP(void);
    UINT WINAPI GetOEMCP(void);
    LCID WINAPI GetUserDefaultLCID(void);
    LANGID WINAPI GetUserDefaultUILanguage(void);
    HRSRC WINAPI FindResourceA(HMODULE hModule, LPCSTR lpName, LPCSTR lpType);
    HRSRC WINAPI FindResourceW(HMODULE hModule, LPCWSTR lpName, LPCWSTR lpType);
    HGLOBAL WINAPI LoadResource(HMODULE hModule, HRSRC hResInfo);
    LPVOID WINAPI LockResource(HGLOBAL hResData);
    DWORD WINAPI SizeofResource(HMODULE hModule, HRSRC hResInfo);
    HANDLE WINAPI CreateNamedPipeW(LPCWSTR lpName, DWORD dwOpenMode, DWORD dwPipeMode, DWORD nMaxInstances, DWORD nOutBufferSize, DWORD nInBufferSize, DWORD nDefaultTimeOut, LPSECURITY_ATTRIBUTES lpSecurityAttributes);
    BOOL WINAPI ConnectNamedPipe(HANDLE hNamedPipe, LPOVERLAPPED lpOverlapped);
    BOOL WINAPI DisconnectNamedPipe(HANDLE hNamedPipe);
    BOOL WINAPI CreatePipe(PHANDLE hReadPipe, PHANDLE hWritePipe, LPSECURITY_ATTRIBUTES lpPipeAttributes, DWORD nSize);
    BOOL WINAPI PeekNamedPipe(HANDLE hNamedPipe, LPVOID lpBuffer, DWORD nBufferSize, LPDWORD lpBytesRead, LPDWORD lpTotalBytesAvail, LPDWORD lpBytesLeftThisMessage);
    HANDLE WINAPI CreateIoCompletionPort(HANDLE FileHandle, HANDLE ExistingCompletionPort, ULONG_PTR CompletionKey, DWORD NumberOfConcurrentThreads);
    BOOL WINAPI GetQueuedCompletionStatus(HANDLE CompletionPort, LPDWORD lpNumberOfBytesTransferred, PULONG_PTR lpCompletionKey, LPOVERLAPPED *lpOverlapped, DWORD dwMilliseconds);
    BOOL WINAPI PostQueuedCompletionStatus(HANDLE CompletionPort, DWORD dwNumberOfBytesTransferred, ULONG_PTR dwCompletionKey, LPOVERLAPPED lpOverlapped);
    BOOL WINAPI GetDiskFreeSpaceExW(LPCWSTR lpDirectoryName, PULARGE_INTEGER lpFreeBytesAvailableToCaller, PULARGE_INTEGER lpTotalNumberOfBytes, PULARGE_INTEGER lpTotalNumberOfFreeBytes);
    UINT WINAPI GetDriveTypeW(LPCWSTR lpRootPathName);
    DWORD WINAPI GetLogicalDrives(void);
    BOOL WINAPI GetVolumeInformationW(LPCWSTR lpRootPathName, LPWSTR lpVolumeNameBuffer, DWORD nVolumeNameSize, LPDWORD lpVolumeSerialNumber, LPDWORD lpMaximumComponentLength, LPDWORD lpFileSystemFlags, LPWSTR lpFileSystemNameBuffer, DWORD nFileSystemNameSize);
    HANDLE WINAPI CreateWaitableTimerW(LPSECURITY_ATTRIBUTES lpTimerAttributes, BOOL bManualReset, LPCWSTR lpTimerName);
    BOOL WINAPI SetWaitableTimer(HANDLE hTimer, const LARGE_INTEGER *lpDueTime, LONG lPeriod, void *pfnCompletionRoutine, LPVOID lpArgToCompletionRoutine, BOOL fResume);
    PVOID WINAPI EncodePointer(PVOID Ptr);
    PVOID WINAPI DecodePointer(PVOID Ptr);
    """#

    static let user32 = #"""
    #line 1 "user32.h"
    int WINAPI MessageBoxA(HWND hWnd, LPCSTR lpText, LPCSTR lpCaption, UINT uType);
    int WINAPI MessageBoxW(HWND hWnd, LPCWSTR lpText, LPCWSTR lpCaption, UINT uType);
    ATOM WINAPI RegisterClassA(const WNDCLASSA *lpWndClass);
    ATOM WINAPI RegisterClassW(const WNDCLASSW *lpWndClass);
    ATOM WINAPI RegisterClassExA(const WNDCLASSEXA *lpWndClass);
    ATOM WINAPI RegisterClassExW(const WNDCLASSEXW *lpWndClass);
    BOOL WINAPI UnregisterClassW(LPCWSTR lpClassName, HINSTANCE hInstance);
    HWND WINAPI CreateWindowExA(DWORD dwExStyle, LPCSTR lpClassName, LPCSTR lpWindowName, DWORD dwStyle, int X, int Y, int nWidth, int nHeight, HWND hWndParent, HMENU hMenu, HINSTANCE hInstance, LPVOID lpParam);
    HWND WINAPI CreateWindowExW(DWORD dwExStyle, LPCWSTR lpClassName, LPCWSTR lpWindowName, DWORD dwStyle, int X, int Y, int nWidth, int nHeight, HWND hWndParent, HMENU hMenu, HINSTANCE hInstance, LPVOID lpParam);
    BOOL WINAPI DestroyWindow(HWND hWnd);
    BOOL WINAPI ShowWindow(HWND hWnd, int nCmdShow);
    BOOL WINAPI UpdateWindow(HWND hWnd);
    BOOL WINAPI EnableWindow(HWND hWnd, BOOL bEnable);
    BOOL WINAPI IsWindow(HWND hWnd);
    BOOL WINAPI IsWindowVisible(HWND hWnd);
    BOOL WINAPI MoveWindow(HWND hWnd, int X, int Y, int nWidth, int nHeight, BOOL bRepaint);
    BOOL WINAPI SetWindowPos(HWND hWnd, HWND hWndInsertAfter, int X, int Y, int cx, int cy, UINT uFlags);
    BOOL WINAPI GetWindowRect(HWND hWnd, LPRECT lpRect);
    BOOL WINAPI GetClientRect(HWND hWnd, LPRECT lpRect);
    HWND WINAPI FindWindowA(LPCSTR lpClassName, LPCSTR lpWindowName);
    HWND WINAPI FindWindowW(LPCWSTR lpClassName, LPCWSTR lpWindowName);
    HWND WINAPI FindWindowExW(HWND hWndParent, HWND hWndChildAfter, LPCWSTR lpszClass, LPCWSTR lpszWindow);
    HWND WINAPI GetForegroundWindow(void);
    BOOL WINAPI SetForegroundWindow(HWND hWnd);
    HWND WINAPI GetDesktopWindow(void);
    HWND WINAPI GetParent(HWND hWnd);
    HWND WINAPI GetDlgItem(HWND hDlg, int nIDDlgItem);
    int WINAPI GetWindowTextA(HWND hWnd, LPSTR lpString, int nMaxCount);
    int WINAPI GetWindowTextW(HWND hWnd, LPWSTR lpString, int nMaxCount);
    BOOL WINAPI SetWindowTextA(HWND hWnd, LPCSTR lpString);
    BOOL WINAPI SetWindowTextW(HWND hWnd, LPCWSTR lpString);
    DWORD WINAPI GetWindowThreadProcessId(HWND hWnd, LPDWORD lpdwProcessId);
    LONG_PTR WINAPI GetWindowLongPtrW(HWND hWnd, int nIndex);
    LONG_PTR WINAPI SetWindowLongPtrW(HWND hWnd, int nIndex, LONG_PTR dwNewLong);
    LONG WINAPI GetWindowLongW(HWND hWnd, int nIndex);
    LONG WINAPI SetWindowLongW(HWND hWnd, int nIndex, LONG dwNewLong);
    LRESULT WINAPI DefWindowProcA(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
    LRESULT WINAPI DefWindowProcW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
    LRESULT WINAPI CallWindowProcW(WNDPROC lpPrevWndFunc, HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
    BOOL WINAPI GetMessageA(LPMSG lpMsg, HWND hWnd, UINT wMsgFilterMin, UINT wMsgFilterMax);
    BOOL WINAPI GetMessageW(LPMSG lpMsg, HWND hWnd, UINT wMsgFilterMin, UINT wMsgFilterMax);
    BOOL WINAPI PeekMessageA(LPMSG lpMsg, HWND hWnd, UINT wMsgFilterMin, UINT wMsgFilterMax, UINT wRemoveMsg);
    BOOL WINAPI PeekMessageW(LPMSG lpMsg, HWND hWnd, UINT wMsgFilterMin, UINT wMsgFilterMax, UINT wRemoveMsg);
    BOOL WINAPI TranslateMessage(const MSG *lpMsg);
    LRESULT WINAPI DispatchMessageA(const MSG *lpMsg);
    LRESULT WINAPI DispatchMessageW(const MSG *lpMsg);
    void WINAPI PostQuitMessage(int nExitCode);
    BOOL WINAPI PostMessageA(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
    BOOL WINAPI PostMessageW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
    LRESULT WINAPI SendMessageA(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
    LRESULT WINAPI SendMessageW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
    BOOL WINAPI PostThreadMessageW(DWORD idThread, UINT Msg, WPARAM wParam, LPARAM lParam);
    UINT_PTR WINAPI SetTimer(HWND hWnd, UINT_PTR nIDEvent, UINT uElapse, void *lpTimerFunc);
    BOOL WINAPI KillTimer(HWND hWnd, UINT_PTR uIDEvent);
    HDC WINAPI GetDC(HWND hWnd);
    int WINAPI ReleaseDC(HWND hWnd, HDC hDC);
    HDC WINAPI BeginPaint(HWND hWnd, LPPAINTSTRUCT lpPaint);
    BOOL WINAPI EndPaint(HWND hWnd, const PAINTSTRUCT *lpPaint);
    BOOL WINAPI InvalidateRect(HWND hWnd, const RECT *lpRect, BOOL bErase);
    HICON WINAPI LoadIconW(HINSTANCE hInstance, LPCWSTR lpIconName);
    HCURSOR WINAPI LoadCursorW(HINSTANCE hInstance, LPCWSTR lpCursorName);
    HANDLE WINAPI LoadImageW(HINSTANCE hInst, LPCWSTR name, UINT type, int cx, int cy, UINT fuLoad);
    int WINAPI LoadStringA(HINSTANCE hInstance, UINT uID, LPSTR lpBuffer, int cchBufferMax);
    int WINAPI LoadStringW(HINSTANCE hInstance, UINT uID, LPWSTR lpBuffer, int cchBufferMax);
    INT_PTR WINAPI DialogBoxParamW(HINSTANCE hInstance, LPCWSTR lpTemplateName, HWND hWndParent, void *lpDialogFunc, LPARAM dwInitParam);
    BOOL WINAPI EndDialog(HWND hDlg, INT_PTR nResult);
    short WINAPI GetAsyncKeyState(int vKey);
    short WINAPI GetKeyState(int nVirtKey);
    BOOL WINAPI GetCursorPos(LPPOINT lpPoint);
    BOOL WINAPI SetCursorPos(int X, int Y);
    int WINAPI GetSystemMetrics(int nIndex);
    BOOL WINAPI OpenClipboard(HWND hWndNewOwner);
    BOOL WINAPI CloseClipboard(void);
    BOOL WINAPI EmptyClipboard(void);
    HANDLE WINAPI GetClipboardData(UINT uFormat);
    HANDLE WINAPI SetClipboardData(UINT uFormat, HANDLE hMem);
    void *WINAPI SetWindowsHookExW(int idHook, void *lpfn, HINSTANCE hmod, DWORD dwThreadId);
    BOOL WINAPI UnhookWindowsHookEx(void *hhk);
    LRESULT WINAPI CallNextHookEx(void *hhk, int nCode, WPARAM wParam, LPARAM lParam);
    int wsprintfA(LPSTR lpOut, LPCSTR lpFmt, ...);
    int wsprintfW(LPWSTR lpOut, LPCWSTR lpFmt, ...);
    LPSTR WINAPI CharUpperA(LPSTR lpsz);
    LPWSTR WINAPI CharLowerW(LPWSTR lpsz);
    """#

    static let advapi32 = #"""
    #line 1 "advapi32.h"
    LSTATUS WINAPI RegOpenKeyExA(HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);
    LSTATUS WINAPI RegOpenKeyExW(HKEY hKey, LPCWSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);
    LSTATUS WINAPI RegCreateKeyExA(HKEY hKey, LPCSTR lpSubKey, DWORD Reserved, LPSTR lpClass, DWORD dwOptions, REGSAM samDesired, const LPSECURITY_ATTRIBUTES lpSecurityAttributes, PHKEY phkResult, LPDWORD lpdwDisposition);
    LSTATUS WINAPI RegCreateKeyExW(HKEY hKey, LPCWSTR lpSubKey, DWORD Reserved, LPWSTR lpClass, DWORD dwOptions, REGSAM samDesired, const LPSECURITY_ATTRIBUTES lpSecurityAttributes, PHKEY phkResult, LPDWORD lpdwDisposition);
    LSTATUS WINAPI RegQueryValueExA(HKEY hKey, LPCSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
    LSTATUS WINAPI RegQueryValueExW(HKEY hKey, LPCWSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
    LSTATUS WINAPI RegSetValueExA(HKEY hKey, LPCSTR lpValueName, DWORD Reserved, DWORD dwType, const BYTE *lpData, DWORD cbData);
    LSTATUS WINAPI RegSetValueExW(HKEY hKey, LPCWSTR lpValueName, DWORD Reserved, DWORD dwType, const BYTE *lpData, DWORD cbData);
    LSTATUS WINAPI RegGetValueW(HKEY hkey, LPCWSTR lpSubKey, LPCWSTR lpValue, DWORD dwFlags, LPDWORD pdwType, PVOID pvData, LPDWORD pcbData);
    LSTATUS WINAPI RegDeleteKeyW(HKEY hKey, LPCWSTR lpSubKey);
    LSTATUS WINAPI RegDeleteValueW(HKEY hKey, LPCWSTR lpValueName);
    LSTATUS WINAPI RegEnumKeyExW(HKEY hKey, DWORD dwIndex, LPWSTR lpName, LPDWORD lpcchName, LPDWORD lpReserved, LPWSTR lpClass, LPDWORD lpcchClass, PFILETIME lpftLastWriteTime);
    LSTATUS WINAPI RegEnumValueW(HKEY hKey, DWORD dwIndex, LPWSTR lpValueName, LPDWORD lpcchValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
    LSTATUS WINAPI RegCloseKey(HKEY hKey);
    BOOL WINAPI OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, PHANDLE TokenHandle);
    BOOL WINAPI OpenThreadToken(HANDLE ThreadHandle, DWORD DesiredAccess, BOOL OpenAsSelf, PHANDLE TokenHandle);
    BOOL WINAPI GetTokenInformation(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass, LPVOID TokenInformation, DWORD TokenInformationLength, PDWORD ReturnLength);
    BOOL WINAPI AdjustTokenPrivileges(HANDLE TokenHandle, BOOL DisableAllPrivileges, PTOKEN_PRIVILEGES NewState, DWORD BufferLength, PTOKEN_PRIVILEGES PreviousState, PDWORD ReturnLength);
    BOOL WINAPI LookupPrivilegeValueA(LPCSTR lpSystemName, LPCSTR lpName, PLUID lpLuid);
    BOOL WINAPI LookupPrivilegeValueW(LPCWSTR lpSystemName, LPCWSTR lpName, PLUID lpLuid);
    BOOL WINAPI LookupAccountSidW(LPCWSTR lpSystemName, PSID Sid, LPWSTR Name, LPDWORD cchName, LPWSTR ReferencedDomainName, LPDWORD cchReferencedDomainName, PSID_NAME_USE peUse);
    BOOL WINAPI GetUserNameA(LPSTR lpBuffer, LPDWORD pcbBuffer);
    BOOL WINAPI GetUserNameW(LPWSTR lpBuffer, LPDWORD pcbBuffer);
    BOOL WINAPI ConvertSidToStringSidW(PSID Sid, LPWSTR *StringSid);
    BOOL WINAPI AllocateAndInitializeSid(void *pIdentifierAuthority, BYTE nSubAuthorityCount, DWORD nSubAuthority0, DWORD nSubAuthority1, DWORD nSubAuthority2, DWORD nSubAuthority3, DWORD nSubAuthority4, DWORD nSubAuthority5, DWORD nSubAuthority6, DWORD nSubAuthority7, PSID *pSid);
    PVOID WINAPI FreeSid(PSID pSid);
    BOOL WINAPI CheckTokenMembership(HANDLE TokenHandle, PSID SidToCheck, PBOOL IsMember);
    SC_HANDLE WINAPI OpenSCManagerW(LPCWSTR lpMachineName, LPCWSTR lpDatabaseName, DWORD dwDesiredAccess);
    SC_HANDLE WINAPI OpenServiceW(SC_HANDLE hSCManager, LPCWSTR lpServiceName, DWORD dwDesiredAccess);
    SC_HANDLE WINAPI CreateServiceW(SC_HANDLE hSCManager, LPCWSTR lpServiceName, LPCWSTR lpDisplayName, DWORD dwDesiredAccess, DWORD dwServiceType, DWORD dwStartType, DWORD dwErrorControl, LPCWSTR lpBinaryPathName, LPCWSTR lpLoadOrderGroup, LPDWORD lpdwTagId, LPCWSTR lpDependencies, LPCWSTR lpServiceStartName, LPCWSTR lpPassword);
    BOOL WINAPI StartServiceW(SC_HANDLE hService, DWORD dwNumServiceArgs, LPCWSTR *lpServiceArgVectors);
    BOOL WINAPI ControlService(SC_HANDLE hService, DWORD dwControl, LPSERVICE_STATUS lpServiceStatus);
    BOOL WINAPI DeleteService(SC_HANDLE hService);
    BOOL WINAPI CloseServiceHandle(SC_HANDLE hSCObject);
    BOOL WINAPI StartServiceCtrlDispatcherW(const SERVICE_TABLE_ENTRYW *lpServiceStartTable);
    BOOL WINAPI StartServiceCtrlDispatcherA(const SERVICE_TABLE_ENTRYA *lpServiceStartTable);
    SERVICE_STATUS_HANDLE WINAPI RegisterServiceCtrlHandlerW(LPCWSTR lpServiceName, LPHANDLER_FUNCTION lpHandlerProc);
    BOOL WINAPI SetServiceStatus(SERVICE_STATUS_HANDLE hServiceStatus, LPSERVICE_STATUS lpServiceStatus);
    BOOL WINAPI CryptAcquireContextA(HCRYPTPROV *phProv, LPCSTR szContainer, LPCSTR szProvider, DWORD dwProvType, DWORD dwFlags);
    BOOL WINAPI CryptAcquireContextW(HCRYPTPROV *phProv, LPCWSTR szContainer, LPCWSTR szProvider, DWORD dwProvType, DWORD dwFlags);
    BOOL WINAPI CryptReleaseContext(HCRYPTPROV hProv, DWORD dwFlags);
    BOOL WINAPI CryptGenRandom(HCRYPTPROV hProv, DWORD dwLen, BYTE *pbBuffer);
    BOOL WINAPI CryptCreateHash(HCRYPTPROV hProv, DWORD Algid, HCRYPTKEY hKey, DWORD dwFlags, HCRYPTHASH *phHash);
    BOOL WINAPI CryptHashData(HCRYPTHASH hHash, const BYTE *pbData, DWORD dwDataLen, DWORD dwFlags);
    BOOL WINAPI CryptGetHashParam(HCRYPTHASH hHash, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags);
    BOOL WINAPI CryptDestroyHash(HCRYPTHASH hHash);
    BOOL WINAPI CryptDeriveKey(HCRYPTPROV hProv, DWORD Algid, HCRYPTHASH hBaseData, DWORD dwFlags, HCRYPTKEY *phKey);
    BOOL WINAPI CryptEncrypt(HCRYPTKEY hKey, HCRYPTHASH hHash, BOOL Final, DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen, DWORD dwBufLen);
    BOOL WINAPI CryptDecrypt(HCRYPTKEY hKey, HCRYPTHASH hHash, BOOL Final, DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen);
    BOOL WINAPI CryptDestroyKey(HCRYPTKEY hKey);
    """#

    static let ntdll = #"""
    #line 1 "ntdll.h"
    NTSTATUS NTAPI NtClose(HANDLE Handle);
    NTSTATUS NTAPI NtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength);
    NTSTATUS NTAPI NtOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions);
    NTSTATUS NTAPI NtReadFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key);
    NTSTATUS NTAPI NtWriteFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key);
    NTSTATUS NTAPI NtDeviceIoControlFile(HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, ULONG IoControlCode, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength);
    NTSTATUS NTAPI NtQueryInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length, FILE_INFORMATION_CLASS FileInformationClass);
    NTSTATUS NTAPI NtAllocateVirtualMemory(HANDLE ProcessHandle, PVOID *BaseAddress, ULONG_PTR ZeroBits, PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect);
    NTSTATUS NTAPI NtFreeVirtualMemory(HANDLE ProcessHandle, PVOID *BaseAddress, PSIZE_T RegionSize, ULONG FreeType);
    NTSTATUS NTAPI NtProtectVirtualMemory(HANDLE ProcessHandle, PVOID *BaseAddress, PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect);
    NTSTATUS NTAPI NtReadVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T BufferSize, PSIZE_T NumberOfBytesRead);
    NTSTATUS NTAPI NtWriteVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T BufferSize, PSIZE_T NumberOfBytesWritten);
    NTSTATUS NTAPI NtQueryVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, ULONG MemoryInformationClass, PVOID MemoryInformation, SIZE_T MemoryInformationLength, PSIZE_T ReturnLength);
    NTSTATUS NTAPI NtCreateSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle);
    NTSTATUS NTAPI NtMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID *BaseAddress, ULONG_PTR ZeroBits, SIZE_T CommitSize, PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize, SECTION_INHERIT InheritDisposition, ULONG AllocationType, ULONG Win32Protect);
    NTSTATUS NTAPI NtUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress);
    NTSTATUS NTAPI NtOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PCLIENT_ID ClientId);
    NTSTATUS NTAPI NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus);
    NTSTATUS NTAPI NtQueryInformationProcess(HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength);
    NTSTATUS NTAPI NtSetInformationProcess(HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength);
    NTSTATUS NTAPI NtQueryInformationThread(HANDLE ThreadHandle, THREADINFOCLASS ThreadInformationClass, PVOID ThreadInformation, ULONG ThreadInformationLength, PULONG ReturnLength);
    NTSTATUS NTAPI NtSetInformationThread(HANDLE ThreadHandle, THREADINFOCLASS ThreadInformationClass, PVOID ThreadInformation, ULONG ThreadInformationLength);
    NTSTATUS NTAPI NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);
    NTSTATUS NTAPI NtCreateThreadEx(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, HANDLE ProcessHandle, PVOID StartRoutine, PVOID Argument, ULONG CreateFlags, SIZE_T ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize, PVOID AttributeList);
    NTSTATUS NTAPI NtResumeThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount);
    NTSTATUS NTAPI NtSuspendThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount);
    NTSTATUS NTAPI NtGetContextThread(HANDLE ThreadHandle, PCONTEXT ThreadContext);
    NTSTATUS NTAPI NtSetContextThread(HANDLE ThreadHandle, PCONTEXT ThreadContext);
    NTSTATUS NTAPI NtWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout);
    NTSTATUS NTAPI NtDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER DelayInterval);
    NTSTATUS NTAPI NtQueueApcThread(HANDLE ThreadHandle, PVOID ApcRoutine, PVOID ApcArgument1, PVOID ApcArgument2, PVOID ApcArgument3);
    NTSTATUS NTAPI NtOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes);
    NTSTATUS NTAPI NtQueryValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG KeyValueInformationClass, PVOID KeyValueInformation, ULONG Length, PULONG ResultLength);
    NTSTATUS NTAPI NtSetValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize);
    NTSTATUS NTAPI NtQueryObject(HANDLE Handle, ULONG ObjectInformationClass, PVOID ObjectInformation, ULONG ObjectInformationLength, PULONG ReturnLength);
    NTSTATUS NTAPI NtDuplicateObject(HANDLE SourceProcessHandle, HANDLE SourceHandle, HANDLE TargetProcessHandle, PHANDLE TargetHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Options);
    NTSTATUS NTAPI NtOpenProcessToken(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, PHANDLE TokenHandle);
    NTSTATUS NTAPI NtRaiseHardError(NTSTATUS ErrorStatus, ULONG NumberOfParameters, ULONG UnicodeStringParameterMask, PULONG_PTR Parameters, ULONG ValidResponseOptions, PULONG Response);
    void NTAPI RtlInitUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString);
    void NTAPI RtlInitAnsiString(PANSI_STRING DestinationString, PCSTR SourceString);
    NTSTATUS NTAPI RtlAnsiStringToUnicodeString(PUNICODE_STRING DestinationString, PANSI_STRING SourceString, BOOLEAN AllocateDestinationString);
    NTSTATUS NTAPI RtlUnicodeStringToAnsiString(PANSI_STRING DestinationString, PCUNICODE_STRING SourceString, BOOLEAN AllocateDestinationString);
    void NTAPI RtlFreeUnicodeString(PUNICODE_STRING UnicodeString);
    LONG NTAPI RtlCompareUnicodeString(PCUNICODE_STRING String1, PCUNICODE_STRING String2, BOOLEAN CaseInSensitive);
    BOOLEAN NTAPI RtlEqualUnicodeString(PCUNICODE_STRING String1, PCUNICODE_STRING String2, BOOLEAN CaseInSensitive);
    PVOID NTAPI RtlAllocateHeap(PVOID HeapHandle, ULONG Flags, SIZE_T Size);
    BOOLEAN NTAPI RtlFreeHeap(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress);
    PVOID NTAPI RtlReAllocateHeap(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress, SIZE_T Size);
    void NTAPI RtlCopyMemory(void *Destination, const void *Source, SIZE_T Length);
    void NTAPI RtlMoveMemory(void *Destination, const void *Source, SIZE_T Length);
    void NTAPI RtlFillMemory(void *Destination, SIZE_T Length, BYTE Fill);
    void NTAPI RtlZeroMemory(void *Destination, SIZE_T Length);
    SIZE_T NTAPI RtlCompareMemory(const void *Source1, const void *Source2, SIZE_T Length);
    ULONG NTAPI RtlNtStatusToDosError(NTSTATUS Status);
    NTSTATUS NTAPI RtlGetVersion(PRTL_OSVERSIONINFOW lpVersionInformation);
    NTSTATUS NTAPI RtlAdjustPrivilege(ULONG Privilege, BOOLEAN Enable, BOOLEAN CurrentThread, PBOOLEAN Enabled);
    PVOID NTAPI RtlAddVectoredExceptionHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler);
    void NTAPI RtlCaptureContext(PCONTEXT ContextRecord);
    PVOID NTAPI RtlImageNtHeader(PVOID Base);
    NTSTATUS NTAPI LdrLoadDll(PWSTR SearchPath, PULONG DllCharacteristics, PUNICODE_STRING DllName, PVOID *DllHandle);
    NTSTATUS NTAPI LdrGetProcedureAddress(PVOID DllHandle, PANSI_STRING ProcedureName, ULONG ProcedureNumber, PVOID *ProcedureAddress);
    NTSTATUS NTAPI LdrGetDllHandle(PWSTR DllPath, PULONG DllCharacteristics, PUNICODE_STRING DllName, PVOID *DllHandle);
    """#

    static let ws2_32 = #"""
    #line 1 "ws2_32.h"
    typedef UINT_PTR SOCKET;
    typedef unsigned short u_short;
    typedef unsigned int u_int;
    typedef unsigned long u_long;
    typedef unsigned short ADDRESS_FAMILY;
    typedef struct WSAData {
        WORD wVersion; WORD wHighVersion;
    #if defined(__x86_64__) || defined(__arm64__) || defined(__aarch64__)
        unsigned short iMaxSockets; unsigned short iMaxUdpDg; char *lpVendorInfo; char szDescription[257]; char szSystemStatus[129];
    #else
        char szDescription[257]; char szSystemStatus[129]; unsigned short iMaxSockets; unsigned short iMaxUdpDg; char *lpVendorInfo;
    #endif
    } WSADATA, *LPWSADATA;
    struct in_addr { union { struct { UCHAR s_b1, s_b2, s_b3, s_b4; } S_un_b; struct { USHORT s_w1, s_w2; } S_un_w; ULONG S_addr; } S_un; };
    typedef struct in_addr IN_ADDR;
    struct sockaddr { ADDRESS_FAMILY sa_family; CHAR sa_data[14]; };
    typedef struct sockaddr SOCKADDR;
    struct sockaddr_in { ADDRESS_FAMILY sin_family; USHORT sin_port; IN_ADDR sin_addr; CHAR sin_zero[8]; };
    typedef struct sockaddr_in SOCKADDR_IN;
    struct in6_addr { union { UCHAR Byte[16]; USHORT Word[8]; } u; };
    struct sockaddr_in6 { ADDRESS_FAMILY sin6_family; USHORT sin6_port; ULONG sin6_flowinfo; struct in6_addr sin6_addr; ULONG sin6_scope_id; };
    struct hostent { char *h_name; char **h_aliases; short h_addrtype; short h_length; char **h_addr_list; };
    typedef struct addrinfo {
        int ai_flags; int ai_family; int ai_socktype; int ai_protocol; SIZE_T ai_addrlen; char *ai_canonname;
        struct sockaddr *ai_addr; struct addrinfo *ai_next;
    } ADDRINFOA, *PADDRINFOA;
    typedef struct addrinfoW {
        int ai_flags; int ai_family; int ai_socktype; int ai_protocol; SIZE_T ai_addrlen; PWSTR ai_canonname;
        struct sockaddr *ai_addr; struct addrinfoW *ai_next;
    } ADDRINFOW, *PADDRINFOW;
    typedef struct fd_set { u_int fd_count; SOCKET fd_array[64]; } fd_set;
    struct timeval { long tv_sec; long tv_usec; };
    typedef struct _WSABUF { ULONG len; CHAR *buf; } WSABUF, *LPWSABUF;
    typedef OVERLAPPED WSAOVERLAPPED;
    typedef OVERLAPPED *LPWSAOVERLAPPED;
    #define INVALID_SOCKET (SOCKET)(~0)
    #define SOCKET_ERROR (-1)
    #define AF_UNSPEC 0
    #define AF_INET 2
    #define AF_INET6 23
    #define SOCK_STREAM 1
    #define SOCK_DGRAM 2
    #define SOCK_RAW 3
    #define IPPROTO_TCP 6
    #define IPPROTO_UDP 17
    #define SOL_SOCKET 0xffff
    #define SO_REUSEADDR 0x0004
    #define SO_KEEPALIVE 0x0008
    #define SO_RCVTIMEO 0x1006
    #define SO_SNDTIMEO 0x1005
    #define SD_RECEIVE 0
    #define SD_SEND 1
    #define SD_BOTH 2
    #define FIONBIO 0x8004667e
    int WSAAPI WSAStartup(WORD wVersionRequested, LPWSADATA lpWSAData);
    int WSAAPI WSACleanup(void);
    int WSAAPI WSAGetLastError(void);
    void WSAAPI WSASetLastError(int iError);
    SOCKET WSAAPI socket(int af, int type, int protocol);
    SOCKET WSAAPI WSASocketW(int af, int type, int protocol, void *lpProtocolInfo, unsigned int g, DWORD dwFlags);
    SOCKET WSAAPI WSASocketA(int af, int type, int protocol, void *lpProtocolInfo, unsigned int g, DWORD dwFlags);
    int WSAAPI closesocket(SOCKET s);
    int WSAAPI bind(SOCKET s, const struct sockaddr *name, int namelen);
    int WSAAPI listen(SOCKET s, int backlog);
    SOCKET WSAAPI accept(SOCKET s, struct sockaddr *addr, int *addrlen);
    int WSAAPI connect(SOCKET s, const struct sockaddr *name, int namelen);
    int WSAAPI WSAConnect(SOCKET s, const struct sockaddr *name, int namelen, LPWSABUF lpCallerData, LPWSABUF lpCalleeData, void *lpSQOS, void *lpGQOS);
    int WSAAPI send(SOCKET s, const char *buf, int len, int flags);
    int WSAAPI recv(SOCKET s, char *buf, int len, int flags);
    int WSAAPI sendto(SOCKET s, const char *buf, int len, int flags, const struct sockaddr *to, int tolen);
    int WSAAPI recvfrom(SOCKET s, char *buf, int len, int flags, struct sockaddr *from, int *fromlen);
    int WSAAPI WSASend(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesSent, DWORD dwFlags, LPWSAOVERLAPPED lpOverlapped, void *lpCompletionRoutine);
    int WSAAPI WSARecv(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount, LPDWORD lpNumberOfBytesRecvd, LPDWORD lpFlags, LPWSAOVERLAPPED lpOverlapped, void *lpCompletionRoutine);
    int WSAAPI shutdown(SOCKET s, int how);
    int WSAAPI select(int nfds, fd_set *readfds, fd_set *writefds, fd_set *exceptfds, const struct timeval *timeout);
    int WSAAPI setsockopt(SOCKET s, int level, int optname, const char *optval, int optlen);
    int WSAAPI getsockopt(SOCKET s, int level, int optname, char *optval, int *optlen);
    int WSAAPI ioctlsocket(SOCKET s, long cmd, u_long *argp);
    int WSAAPI getpeername(SOCKET s, struct sockaddr *name, int *namelen);
    int WSAAPI getsockname(SOCKET s, struct sockaddr *name, int *namelen);
    u_short WSAAPI htons(u_short hostshort);
    u_short WSAAPI ntohs(u_short netshort);
    u_long WSAAPI htonl(u_long hostlong);
    u_long WSAAPI ntohl(u_long netlong);
    unsigned long WSAAPI inet_addr(const char *cp);
    char *WSAAPI inet_ntoa(struct in_addr in);
    int WSAAPI inet_pton(int Family, PCSTR pszAddrString, PVOID pAddrBuf);
    PCSTR WSAAPI inet_ntop(int Family, const void *pAddr, PSTR pStringBuf, SIZE_T StringBufSize);
    struct hostent *WSAAPI gethostbyname(const char *name);
    struct hostent *WSAAPI gethostbyaddr(const char *addr, int len, int type);
    int WSAAPI gethostname(char *name, int namelen);
    int WSAAPI getaddrinfo(PCSTR pNodeName, PCSTR pServiceName, const ADDRINFOA *pHints, PADDRINFOA *ppResult);
    int WSAAPI GetAddrInfoW(PCWSTR pNodeName, PCWSTR pServiceName, const ADDRINFOW *pHints, PADDRINFOW *ppResult);
    void WSAAPI freeaddrinfo(PADDRINFOA pAddrInfo);
    void WSAAPI FreeAddrInfoW(PADDRINFOW pAddrInfo);
    int WSAAPI __WSAFDIsSet(SOCKET fd, fd_set *set);
    """#
}
