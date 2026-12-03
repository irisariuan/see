// More Windows API libraries and the MSVC C runtime, written for See from the documented API
// surface (names, parameter lists and layouts are interface facts; no SDK header text is
// copied). Each library shares `WindowsSources.base` and starts with its own `#line` marker.

extension WindowsSources {
    static let shell32 = #"""
    #line 1 "shell32.h"
    typedef struct _SHELLEXECUTEINFOW {
        DWORD cbSize; ULONG fMask; HWND hwnd; LPCWSTR lpVerb; LPCWSTR lpFile; LPCWSTR lpParameters;
        LPCWSTR lpDirectory; int nShow; HINSTANCE hInstApp; void *lpIDList; LPCWSTR lpClass; HKEY hkeyClass;
        DWORD dwHotKey; HANDLE hIcon; HANDLE hProcess;
    } SHELLEXECUTEINFOW, *LPSHELLEXECUTEINFOW;
    HINSTANCE WINAPI ShellExecuteA(HWND hwnd, LPCSTR lpOperation, LPCSTR lpFile, LPCSTR lpParameters, LPCSTR lpDirectory, INT nShowCmd);
    HINSTANCE WINAPI ShellExecuteW(HWND hwnd, LPCWSTR lpOperation, LPCWSTR lpFile, LPCWSTR lpParameters, LPCWSTR lpDirectory, INT nShowCmd);
    BOOL WINAPI ShellExecuteExW(SHELLEXECUTEINFOW *pExecInfo);
    LPWSTR *WINAPI CommandLineToArgvW(LPCWSTR lpCmdLine, int *pNumArgs);
    HRESULT WINAPI SHGetFolderPathA(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, LPSTR pszPath);
    HRESULT WINAPI SHGetFolderPathW(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, LPWSTR pszPath);
    HRESULT WINAPI SHGetKnownFolderPath(const GUID *rfid, DWORD dwFlags, HANDLE hToken, PWSTR *ppszPath);
    BOOL WINAPI SHGetSpecialFolderPathW(HWND hwnd, LPWSTR pszPath, int csidl, BOOL fCreate);
    int WINAPI SHFileOperationW(void *lpFileOp);
    UINT WINAPI DragQueryFileW(HANDLE hDrop, UINT iFile, LPWSTR lpszFile, UINT cch);
    HICON WINAPI ExtractIconW(HINSTANCE hInst, LPCWSTR pszExeFileName, UINT nIconIndex);
    #define SW_HIDE 0
    #define SW_SHOWNORMAL 1
    #define SW_SHOWMINIMIZED 2
    #define SW_SHOWMAXIMIZED 3
    #define SW_SHOW 5
    #define CSIDL_APPDATA 0x001a
    #define CSIDL_LOCAL_APPDATA 0x001c
    #define CSIDL_PROGRAM_FILES 0x0026
    #define CSIDL_SYSTEM 0x0025
    #define CSIDL_WINDOWS 0x0024
    """#

    static let ole32 = #"""
    #line 1 "ole32.h"
    typedef GUID IID;
    typedef GUID CLSID;
    typedef const GUID *REFIID;
    typedef const GUID *REFCLSID;
    typedef WCHAR OLECHAR;
    typedef OLECHAR *BSTR;
    typedef OLECHAR *LPOLESTR;
    typedef const OLECHAR *LPCOLESTR;
    typedef struct IUnknown IUnknown;
    typedef struct IUnknownVtbl {
        HRESULT (WINAPI *QueryInterface)(IUnknown *This, REFIID riid, void **ppvObject);
        ULONG (WINAPI *AddRef)(IUnknown *This);
        ULONG (WINAPI *Release)(IUnknown *This);
    } IUnknownVtbl;
    struct IUnknown { IUnknownVtbl *lpVtbl; };
    typedef IUnknown *LPUNKNOWN;
    HRESULT WINAPI CoInitialize(LPVOID pvReserved);
    HRESULT WINAPI CoInitializeEx(LPVOID pvReserved, DWORD dwCoInit);
    void WINAPI CoUninitialize(void);
    HRESULT WINAPI CoCreateInstance(REFCLSID rclsid, LPUNKNOWN pUnkOuter, DWORD dwClsContext, REFIID riid, LPVOID *ppv);
    HRESULT WINAPI CoInitializeSecurity(void *pSecDesc, LONG cAuthSvc, void *asAuthSvc, void *pReserved1, DWORD dwAuthnLevel,
                                        DWORD dwImpLevel, void *pAuthList, DWORD dwCapabilities, void *pReserved3);
    HRESULT WINAPI CoSetProxyBlanket(IUnknown *pProxy, DWORD dwAuthnSvc, DWORD dwAuthzSvc, OLECHAR *pServerPrincName,
                                     DWORD dwAuthnLevel, DWORD dwImpLevel, void *pAuthInfo, DWORD dwCapabilities);
    LPVOID WINAPI CoTaskMemAlloc(SIZE_T cb);
    void WINAPI CoTaskMemFree(LPVOID pv);
    HRESULT WINAPI CLSIDFromString(LPCOLESTR lpsz, CLSID *pclsid);
    HRESULT WINAPI CLSIDFromProgID(LPCOLESTR lpszProgID, CLSID *lpclsid);
    int WINAPI StringFromGUID2(const GUID *rguid, LPOLESTR lpsz, int cchMax);
    HRESULT WINAPI CoCreateGuid(GUID *pguid);
    BSTR WINAPI SysAllocString(const OLECHAR *psz);
    BSTR WINAPI SysAllocStringLen(const OLECHAR *strIn, UINT ui);
    void WINAPI SysFreeString(BSTR bstrString);
    UINT WINAPI SysStringLen(BSTR pbstr);
    #define COINIT_APARTMENTTHREADED 0x2
    #define COINIT_MULTITHREADED 0x0
    #define CLSCTX_INPROC_SERVER 0x1
    #define CLSCTX_LOCAL_SERVER 0x4
    #define CLSCTX_ALL 0x17
    #define S_OK 0
    #define S_FALSE 1
    """#

    static let gdi32 = #"""
    #line 1 "gdi32.h"
    typedef void *HGDIOBJ;
    typedef struct HBITMAP__ *HBITMAP;
    typedef struct HBRUSH__ *HBRUSH;
    typedef struct HPEN__ *HPEN;
    typedef struct HFONT__ *HFONT;
    typedef DWORD COLORREF;
    typedef struct tagBITMAPINFOHEADER {
        DWORD biSize; LONG biWidth; LONG biHeight; WORD biPlanes; WORD biBitCount; DWORD biCompression;
        DWORD biSizeImage; LONG biXPelsPerMeter; LONG biYPelsPerMeter; DWORD biClrUsed; DWORD biClrImportant;
    } BITMAPINFOHEADER;
    typedef struct tagRGBQUAD { BYTE rgbBlue; BYTE rgbGreen; BYTE rgbRed; BYTE rgbReserved; } RGBQUAD;
    typedef struct tagBITMAPINFO { BITMAPINFOHEADER bmiHeader; RGBQUAD bmiColors[1]; } BITMAPINFO;
    HDC WINAPI CreateCompatibleDC(HDC hdc);
    HBITMAP WINAPI CreateCompatibleBitmap(HDC hdc, int cx, int cy);
    HGDIOBJ WINAPI SelectObject(HDC hdc, HGDIOBJ h);
    BOOL WINAPI DeleteObject(HGDIOBJ ho);
    BOOL WINAPI DeleteDC(HDC hdc);
    BOOL WINAPI BitBlt(HDC hdc, int x, int y, int cx, int cy, HDC hdcSrc, int x1, int y1, DWORD rop);
    int WINAPI GetDIBits(HDC hdc, HBITMAP hbm, UINT start, UINT cLines, LPVOID lpvBits, BITMAPINFO *lpbmi, UINT usage);
    int WINAPI GetDeviceCaps(HDC hdc, int index);
    COLORREF WINAPI SetTextColor(HDC hdc, COLORREF color);
    COLORREF WINAPI SetBkColor(HDC hdc, COLORREF color);
    HBRUSH WINAPI CreateSolidBrush(COLORREF color);
    HPEN WINAPI CreatePen(int iStyle, int cWidth, COLORREF color);
    BOOL WINAPI TextOutW(HDC hdc, int x, int y, LPCWSTR lpString, int c);
    HGDIOBJ WINAPI GetStockObject(int i);
    #define SRCCOPY 0x00CC0020
    #define DIB_RGB_COLORS 0
    """#

    static let wininet = #"""
    #line 1 "wininet.h"
    typedef void *HINTERNET;
    typedef WORD INTERNET_PORT;
    HINTERNET WINAPI InternetOpenA(LPCSTR lpszAgent, DWORD dwAccessType, LPCSTR lpszProxy, LPCSTR lpszProxyBypass, DWORD dwFlags);
    HINTERNET WINAPI InternetOpenW(LPCWSTR lpszAgent, DWORD dwAccessType, LPCWSTR lpszProxy, LPCWSTR lpszProxyBypass, DWORD dwFlags);
    HINTERNET WINAPI InternetConnectA(HINTERNET hInternet, LPCSTR lpszServerName, INTERNET_PORT nServerPort, LPCSTR lpszUserName,
                                      LPCSTR lpszPassword, DWORD dwService, DWORD dwFlags, DWORD_PTR dwContext);
    HINTERNET WINAPI InternetConnectW(HINTERNET hInternet, LPCWSTR lpszServerName, INTERNET_PORT nServerPort, LPCWSTR lpszUserName,
                                      LPCWSTR lpszPassword, DWORD dwService, DWORD dwFlags, DWORD_PTR dwContext);
    HINTERNET WINAPI InternetOpenUrlA(HINTERNET hInternet, LPCSTR lpszUrl, LPCSTR lpszHeaders, DWORD dwHeadersLength, DWORD dwFlags, DWORD_PTR dwContext);
    HINTERNET WINAPI InternetOpenUrlW(HINTERNET hInternet, LPCWSTR lpszUrl, LPCWSTR lpszHeaders, DWORD dwHeadersLength, DWORD dwFlags, DWORD_PTR dwContext);
    BOOL WINAPI InternetReadFile(HINTERNET hFile, LPVOID lpBuffer, DWORD dwNumberOfBytesToRead, DWORD *lpdwNumberOfBytesRead);
    BOOL WINAPI InternetCloseHandle(HINTERNET hInternet);
    HINTERNET WINAPI HttpOpenRequestA(HINTERNET hConnect, LPCSTR lpszVerb, LPCSTR lpszObjectName, LPCSTR lpszVersion,
                                      LPCSTR lpszReferrer, LPCSTR *lplpszAcceptTypes, DWORD dwFlags, DWORD_PTR dwContext);
    HINTERNET WINAPI HttpOpenRequestW(HINTERNET hConnect, LPCWSTR lpszVerb, LPCWSTR lpszObjectName, LPCWSTR lpszVersion,
                                      LPCWSTR lpszReferrer, LPCWSTR *lplpszAcceptTypes, DWORD dwFlags, DWORD_PTR dwContext);
    BOOL WINAPI HttpSendRequestA(HINTERNET hRequest, LPCSTR lpszHeaders, DWORD dwHeadersLength, LPVOID lpOptional, DWORD dwOptionalLength);
    BOOL WINAPI HttpSendRequestW(HINTERNET hRequest, LPCWSTR lpszHeaders, DWORD dwHeadersLength, LPVOID lpOptional, DWORD dwOptionalLength);
    BOOL WINAPI HttpQueryInfoW(HINTERNET hRequest, DWORD dwInfoLevel, LPVOID lpBuffer, DWORD *lpdwBufferLength, DWORD *lpdwIndex);
    #define INTERNET_OPEN_TYPE_PRECONFIG 0
    #define INTERNET_OPEN_TYPE_DIRECT 1
    #define INTERNET_SERVICE_HTTP 3
    #define INTERNET_FLAG_RELOAD 0x80000000
    #define INTERNET_FLAG_SECURE 0x00800000
    #define INTERNET_FLAG_NO_CACHE_WRITE 0x04000000
    """#

    static let crypt32 = #"""
    #line 1 "crypt32.h"
    typedef ULONG_PTR HCRYPTPROV;
    typedef ULONG_PTR HCRYPTKEY;
    typedef ULONG_PTR HCRYPTHASH;
    typedef unsigned int ALG_ID;
    typedef struct _CRYPTOAPI_BLOB { DWORD cbData; BYTE *pbData; } DATA_BLOB, CRYPT_DATA_BLOB;
    typedef void *BCRYPT_ALG_HANDLE;
    typedef void *BCRYPT_KEY_HANDLE;
    typedef void *BCRYPT_HASH_HANDLE;
    typedef LONG NTSTATUS_BCRYPT;
    BOOL WINAPI CryptAcquireContextA(HCRYPTPROV *phProv, LPCSTR szContainer, LPCSTR szProvider, DWORD dwProvType, DWORD dwFlags);
    BOOL WINAPI CryptAcquireContextW(HCRYPTPROV *phProv, LPCWSTR szContainer, LPCWSTR szProvider, DWORD dwProvType, DWORD dwFlags);
    BOOL WINAPI CryptReleaseContext(HCRYPTPROV hProv, DWORD dwFlags);
    BOOL WINAPI CryptGenRandom(HCRYPTPROV hProv, DWORD dwLen, BYTE *pbBuffer);
    BOOL WINAPI CryptCreateHash(HCRYPTPROV hProv, ALG_ID Algid, HCRYPTKEY hKey, DWORD dwFlags, HCRYPTHASH *phHash);
    BOOL WINAPI CryptHashData(HCRYPTHASH hHash, const BYTE *pbData, DWORD dwDataLen, DWORD dwFlags);
    BOOL WINAPI CryptGetHashParam(HCRYPTHASH hHash, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags);
    BOOL WINAPI CryptDestroyHash(HCRYPTHASH hHash);
    BOOL WINAPI CryptDeriveKey(HCRYPTPROV hProv, ALG_ID Algid, HCRYPTHASH hBaseData, DWORD dwFlags, HCRYPTKEY *phKey);
    BOOL WINAPI CryptImportKey(HCRYPTPROV hProv, const BYTE *pbData, DWORD dwDataLen, HCRYPTKEY hPubKey, DWORD dwFlags, HCRYPTKEY *phKey);
    BOOL WINAPI CryptEncrypt(HCRYPTKEY hKey, HCRYPTHASH hHash, BOOL Final, DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen, DWORD dwBufLen);
    BOOL WINAPI CryptDecrypt(HCRYPTKEY hKey, HCRYPTHASH hHash, BOOL Final, DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen);
    BOOL WINAPI CryptDestroyKey(HCRYPTKEY hKey);
    BOOL WINAPI CryptProtectData(DATA_BLOB *pDataIn, LPCWSTR szDataDescr, DATA_BLOB *pOptionalEntropy, PVOID pvReserved,
                                 void *pPromptStruct, DWORD dwFlags, DATA_BLOB *pDataOut);
    BOOL WINAPI CryptUnprotectData(DATA_BLOB *pDataIn, LPWSTR *ppszDataDescr, DATA_BLOB *pOptionalEntropy, PVOID pvReserved,
                                   void *pPromptStruct, DWORD dwFlags, DATA_BLOB *pDataOut);
    BOOL WINAPI CryptStringToBinaryA(LPCSTR pszString, DWORD cchString, DWORD dwFlags, BYTE *pbBinary, DWORD *pcbBinary, DWORD *pdwSkip, DWORD *pdwFlags);
    BOOL WINAPI CryptBinaryToStringA(const BYTE *pbBinary, DWORD cbBinary, DWORD dwFlags, LPSTR pszString, DWORD *pcchString);
    LONG WINAPI BCryptOpenAlgorithmProvider(BCRYPT_ALG_HANDLE *phAlgorithm, LPCWSTR pszAlgId, LPCWSTR pszImplementation, ULONG dwFlags);
    LONG WINAPI BCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE hAlgorithm, ULONG dwFlags);
    LONG WINAPI BCryptGenRandom(BCRYPT_ALG_HANDLE hAlgorithm, UCHAR *pbBuffer, ULONG cbBuffer, ULONG dwFlags);
    LONG WINAPI BCryptGenerateSymmetricKey(BCRYPT_ALG_HANDLE hAlgorithm, BCRYPT_KEY_HANDLE *phKey, UCHAR *pbKeyObject,
                                           ULONG cbKeyObject, UCHAR *pbSecret, ULONG cbSecret, ULONG dwFlags);
    LONG WINAPI BCryptEncrypt(BCRYPT_KEY_HANDLE hKey, UCHAR *pbInput, ULONG cbInput, void *pPaddingInfo, UCHAR *pbIV, ULONG cbIV,
                              UCHAR *pbOutput, ULONG cbOutput, ULONG *pcbResult, ULONG dwFlags);
    LONG WINAPI BCryptDecrypt(BCRYPT_KEY_HANDLE hKey, UCHAR *pbInput, ULONG cbInput, void *pPaddingInfo, UCHAR *pbIV, ULONG cbIV,
                              UCHAR *pbOutput, ULONG cbOutput, ULONG *pcbResult, ULONG dwFlags);
    LONG WINAPI BCryptCreateHash(BCRYPT_ALG_HANDLE hAlgorithm, BCRYPT_HASH_HANDLE *phHash, UCHAR *pbHashObject, ULONG cbHashObject,
                                 UCHAR *pbSecret, ULONG cbSecret, ULONG dwFlags);
    LONG WINAPI BCryptHashData(BCRYPT_HASH_HANDLE hHash, UCHAR *pbInput, ULONG cbInput, ULONG dwFlags);
    LONG WINAPI BCryptFinishHash(BCRYPT_HASH_HANDLE hHash, UCHAR *pbOutput, ULONG cbOutput, ULONG dwFlags);
    LONG WINAPI BCryptDestroyHash(BCRYPT_HASH_HANDLE hHash);
    LONG WINAPI BCryptDestroyKey(BCRYPT_KEY_HANDLE hKey);
    #define PROV_RSA_FULL 1
    #define PROV_RSA_AES 24
    #define CRYPT_VERIFYCONTEXT 0xF0000000
    #define CALG_MD5 0x00008003
    #define CALG_SHA1 0x00008004
    #define CALG_SHA_256 0x0000800c
    #define CALG_AES_128 0x0000660e
    #define CALG_AES_256 0x00006610
    #define CALG_RC4 0x00006801
    #define CRYPT_STRING_BASE64 0x00000001
    """#

    static let version = #"""
    #line 1 "version.h"
    typedef struct tagVS_FIXEDFILEINFO {
        DWORD dwSignature; DWORD dwStrucVersion; DWORD dwFileVersionMS; DWORD dwFileVersionLS; DWORD dwProductVersionMS;
        DWORD dwProductVersionLS; DWORD dwFileFlagsMask; DWORD dwFileFlags; DWORD dwFileOS; DWORD dwFileType;
        DWORD dwFileSubtype; DWORD dwFileDateMS; DWORD dwFileDateLS;
    } VS_FIXEDFILEINFO;
    DWORD WINAPI GetFileVersionInfoSizeA(LPCSTR lptstrFilename, DWORD *lpdwHandle);
    DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR lptstrFilename, DWORD *lpdwHandle);
    BOOL WINAPI GetFileVersionInfoA(LPCSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData);
    BOOL WINAPI GetFileVersionInfoW(LPCWSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData);
    BOOL WINAPI VerQueryValueA(LPCVOID pBlock, LPCSTR lpSubBlock, LPVOID *lplpBuffer, UINT *puLen);
    BOOL WINAPI VerQueryValueW(LPCVOID pBlock, LPCWSTR lpSubBlock, LPVOID *lplpBuffer, UINT *puLen);
    """#

    /// The MSVC C runtime (ucrtbase / api-ms-win-crt-*, vcruntime140, legacy msvcrt): C library
    /// functions with the LLP64 types and MSVC's own entry points.
    static let msvcrt = #"""
    #line 1 "msvcrt.h"
    #if defined(__i386__)
    #define __cdecl_crt __cdecl
    #else
    #define __cdecl_crt
    #endif
    typedef SIZE_T size_t;
    typedef SSIZE_T ptrdiff_t;
    typedef long long __time64_t;
    typedef __time64_t time_t;
    typedef unsigned short wint_t;
    typedef unsigned short wctype_t;
    typedef int errno_t;
    typedef char *va_list;
    typedef struct _iobuf { void *_Placeholder; } FILE;
    struct tm { int tm_sec; int tm_min; int tm_hour; int tm_mday; int tm_mon; int tm_year; int tm_wday; int tm_yday; int tm_isdst; };
    typedef void (__cdecl_crt *_PVFV)(void);
    typedef int (__cdecl_crt *_PIFV)(void);
    void *__cdecl_crt malloc(size_t size);
    void *__cdecl_crt calloc(size_t count, size_t size);
    void *__cdecl_crt realloc(void *block, size_t size);
    void __cdecl_crt free(void *block);
    void *__cdecl_crt _aligned_malloc(size_t size, size_t alignment);
    void __cdecl_crt _aligned_free(void *block);
    size_t __cdecl_crt _msize(void *block);
    void *__cdecl_crt memcpy(void *dst, const void *src, size_t size);
    void *__cdecl_crt memmove(void *dst, const void *src, size_t size);
    void *__cdecl_crt memset(void *dst, int value, size_t size);
    int __cdecl_crt memcmp(const void *a, const void *b, size_t size);
    void *__cdecl_crt memchr(const void *buf, int value, size_t size);
    errno_t __cdecl_crt memcpy_s(void *dst, size_t dstSize, const void *src, size_t count);
    size_t __cdecl_crt strlen(const char *str);
    size_t __cdecl_crt strnlen(const char *str, size_t max);
    char *__cdecl_crt strcpy(char *dst, const char *src);
    char *__cdecl_crt strncpy(char *dst, const char *src, size_t count);
    errno_t __cdecl_crt strcpy_s(char *dst, size_t dstSize, const char *src);
    errno_t __cdecl_crt strcat_s(char *dst, size_t dstSize, const char *src);
    errno_t __cdecl_crt strncpy_s(char *dst, size_t dstSize, const char *src, size_t count);
    char *__cdecl_crt strcat(char *dst, const char *src);
    int __cdecl_crt strcmp(const char *a, const char *b);
    int __cdecl_crt strncmp(const char *a, const char *b, size_t count);
    int __cdecl_crt _stricmp(const char *a, const char *b);
    int __cdecl_crt _strnicmp(const char *a, const char *b, size_t count);
    char *__cdecl_crt strchr(const char *str, int c);
    char *__cdecl_crt strrchr(const char *str, int c);
    char *__cdecl_crt strstr(const char *str, const char *sub);
    char *__cdecl_crt strtok(char *str, const char *delim);
    char *__cdecl_crt strtok_s(char *str, const char *delim, char **context);
    char *__cdecl_crt _strdup(const char *src);
    size_t __cdecl_crt wcslen(const unsigned short *str);
    unsigned short *__cdecl_crt wcscpy(unsigned short *dst, const unsigned short *src);
    errno_t __cdecl_crt wcscpy_s(unsigned short *dst, size_t dstSize, const unsigned short *src);
    errno_t __cdecl_crt wcscat_s(unsigned short *dst, size_t dstSize, const unsigned short *src);
    int __cdecl_crt wcscmp(const unsigned short *a, const unsigned short *b);
    int __cdecl_crt _wcsicmp(const unsigned short *a, const unsigned short *b);
    unsigned short *__cdecl_crt wcschr(const unsigned short *str, unsigned short c);
    unsigned short *__cdecl_crt wcsstr(const unsigned short *str, const unsigned short *sub);
    unsigned short *__cdecl_crt _wcsdup(const unsigned short *src);
    int __cdecl_crt atoi(const char *str);
    long __cdecl_crt atol(const char *str);
    long __cdecl_crt strtol(const char *str, char **end, int radix);
    unsigned long __cdecl_crt strtoul(const char *str, char **end, int radix);
    long long __cdecl_crt _strtoi64(const char *str, char **end, int radix);
    unsigned long long __cdecl_crt _strtoui64(const char *str, char **end, int radix);
    double __cdecl_crt atof(const char *str);
    double __cdecl_crt strtod(const char *str, char **end);
    long __cdecl_crt wcstol(const unsigned short *str, unsigned short **end, int radix);
    int __cdecl_crt tolower(int c);
    int __cdecl_crt toupper(int c);
    int __cdecl_crt isalpha(int c);
    int __cdecl_crt isdigit(int c);
    int __cdecl_crt isspace(int c);
    int __cdecl_crt isxdigit(int c);
    int __cdecl_crt printf(const char *format, ...);
    int __cdecl_crt sprintf(char *buf, const char *format, ...);
    int __cdecl_crt snprintf(char *buf, size_t count, const char *format, ...);
    int __cdecl_crt _snprintf(char *buf, size_t count, const char *format, ...);
    int __cdecl_crt sprintf_s(char *buf, size_t size, const char *format, ...);
    int __cdecl_crt vsnprintf(char *buf, size_t count, const char *format, va_list args);
    int __cdecl_crt fprintf(FILE *stream, const char *format, ...);
    int __cdecl_crt swprintf_s(unsigned short *buf, size_t size, const unsigned short *format, ...);
    int __cdecl_crt wprintf(const unsigned short *format, ...);
    int __cdecl_crt sscanf(const char *buf, const char *format, ...);
    int __cdecl_crt puts(const char *str);
    int __cdecl_crt putchar(int c);
    int __cdecl_crt getchar(void);
    FILE *__cdecl_crt fopen(const char *name, const char *mode);
    errno_t __cdecl_crt fopen_s(FILE **stream, const char *name, const char *mode);
    FILE *__cdecl_crt _wfopen(const unsigned short *name, const unsigned short *mode);
    errno_t __cdecl_crt _wfopen_s(FILE **stream, const unsigned short *name, const unsigned short *mode);
    int __cdecl_crt fclose(FILE *stream);
    size_t __cdecl_crt fread(void *buf, size_t size, size_t count, FILE *stream);
    size_t __cdecl_crt fwrite(const void *buf, size_t size, size_t count, FILE *stream);
    int __cdecl_crt fseek(FILE *stream, long offset, int origin);
    int __cdecl_crt _fseeki64(FILE *stream, long long offset, int origin);
    long __cdecl_crt ftell(FILE *stream);
    long long __cdecl_crt _ftelli64(FILE *stream);
    char *__cdecl_crt fgets(char *buf, int count, FILE *stream);
    int __cdecl_crt fputs(const char *str, FILE *stream);
    int __cdecl_crt fflush(FILE *stream);
    int __cdecl_crt feof(FILE *stream);
    FILE *__cdecl_crt __acrt_iob_func(unsigned int index);
    int __cdecl_crt __stdio_common_vfprintf(unsigned long long options, FILE *stream, const char *format, void *locale, va_list args);
    int __cdecl_crt __stdio_common_vsprintf(unsigned long long options, char *buf, size_t count, const char *format, void *locale, va_list args);
    int __cdecl_crt __stdio_common_vsscanf(unsigned long long options, const char *buf, size_t count, const char *format, void *locale, va_list args);
    int __cdecl_crt _open(const char *name, int flags, ...);
    int __cdecl_crt _close(int fd);
    int __cdecl_crt _read(int fd, void *buf, unsigned int count);
    int __cdecl_crt _write(int fd, const void *buf, unsigned int count);
    int __cdecl_crt _access(const char *name, int mode);
    int __cdecl_crt _unlink(const char *name);
    int __cdecl_crt remove(const char *name);
    int __cdecl_crt rename(const char *from, const char *to);
    int __cdecl_crt _mkdir(const char *dir);
    char *__cdecl_crt getenv(const char *name);
    errno_t __cdecl_crt _dupenv_s(char **buf, size_t *size, const char *name);
    int __cdecl_crt _putenv(const char *envstring);
    int __cdecl_crt system(const char *command);
    void __cdecl_crt exit(int code);
    void __cdecl_crt _exit(int code);
    void __cdecl_crt abort(void);
    int __cdecl_crt atexit(_PVFV func);
    void __cdecl_crt qsort(void *base, size_t count, size_t size, int (__cdecl_crt *compare)(const void *, const void *));
    void *__cdecl_crt bsearch(const void *key, const void *base, size_t count, size_t size, int (__cdecl_crt *compare)(const void *, const void *));
    int __cdecl_crt rand(void);
    void __cdecl_crt srand(unsigned int seed);
    errno_t __cdecl_crt rand_s(unsigned int *value);
    time_t __cdecl_crt _time64(time_t *t);
    struct tm *__cdecl_crt _localtime64(const time_t *t);
    errno_t __cdecl_crt _localtime64_s(struct tm *out, const time_t *t);
    size_t __cdecl_crt strftime(char *buf, size_t size, const char *format, const struct tm *tm);
    long __cdecl_crt clock(void);
    int *__cdecl_crt _errno(void);
    unsigned long long __cdecl_crt _beginthreadex(void *security, unsigned int stackSize, unsigned int (__stdcall *start)(void *),
                                                   void *arg, unsigned int initFlag, unsigned int *threadId);
    void __cdecl_crt _endthreadex(unsigned int code);
    void __cdecl_crt _initterm(_PVFV *first, _PVFV *last);
    int __cdecl_crt _initterm_e(_PIFV *first, _PIFV *last);
    char **__cdecl_crt __p__acmdln(void);
    int *__cdecl_crt __p___argc(void);
    char ***__cdecl_crt __p___argv(void);
    unsigned short ***__cdecl_crt __p___wargv(void);
    int __cdecl_crt _configure_narrow_argv(int mode);
    int __cdecl_crt _initialize_narrow_environment(void);
    int __cdecl_crt _set_app_type(int type);
    int __cdecl_crt _seh_filter_exe(unsigned long code, void *info);
    void __cdecl_crt _cexit(void);
    void __cdecl_crt _c_exit(void);
    int __cdecl_crt _crt_atexit(_PVFV func);
    void __cdecl_crt _invalid_parameter_noinfo(void);
    void __cdecl_crt _invalid_parameter_noinfo_noreturn(void);
    void *__cdecl_crt _malloc_base(size_t size);
    void __cdecl_crt _free_base(void *block);
    void __cdecl_crt __std_terminate(void);
    void __cdecl_crt _CxxThrowException(void *object, void *throwInfo);
    void __cdecl_crt __std_exception_copy(const void *from, void *to);
    void __cdecl_crt __std_exception_destroy(void *data);
    int __cdecl_crt __C_specific_handler(void *record, void *frame, void *context, void *dispatch);
    void __cdecl_crt __security_check_cookie(ULONG_PTR cookie);
    void __cdecl_crt __report_rangecheckfailure(void);
    int __cdecl_crt _purecall(void);
    #define _O_RDONLY 0x0000
    #define _O_WRONLY 0x0001
    #define _O_RDWR 0x0002
    #define _O_APPEND 0x0008
    #define _O_CREAT 0x0100
    #define _O_TRUNC 0x0200
    #define _O_EXCL 0x0400
    #define _O_TEXT 0x4000
    #define _O_BINARY 0x8000
    #define SEEK_SET 0
    #define SEEK_CUR 1
    #define SEEK_END 2
    #define EXIT_SUCCESS 0
    #define EXIT_FAILURE 1
    """#
}
