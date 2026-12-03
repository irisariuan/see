// Objective-C and C++ API libraries, written for See from the documented interfaces (class,
// selector and function names, parameter lists and the Itanium C++ ABI are interface facts;
// no SDK or library header text is copied). Parsed by See's own Objective-C and C++ front end.

enum ObjCXXSources {
    /// The Itanium C++ ABI runtime (libc++abi / libsupc++) and the libc++/libstdc++ entry points
    /// every C++ binary imports: exceptions, guards, RTTI and the mangled `operator new/delete`.
    static let cxxabi = #"""
    #line 1 "cxxabi.h"
    typedef unsigned long size_t;
    namespace std {
        class type_info {
        public:
            virtual ~type_info();
            const char *__type_name;
        };
        class exception {
        public:
            virtual ~exception();
            virtual const char *what() const;
        };
        class bad_alloc : public exception {
        public:
            virtual ~bad_alloc();
            virtual const char *what() const;
        };
        class logic_error : public exception {
        public:
            virtual ~logic_error();
            virtual const char *what() const;
            const char *__imp;
        };
        class runtime_error : public exception {
        public:
            virtual ~runtime_error();
            virtual const char *what() const;
            const char *__imp;
        };
        struct nothrow_t { };
    }
    namespace __cxxabiv1 {
        class __class_type_info : public std::type_info {
        public:
            virtual ~__class_type_info();
        };
        class __si_class_type_info : public __class_type_info {
        public:
            virtual ~__si_class_type_info();
            const __class_type_info *__base_type;
        };
        struct __base_class_type_info {
            const __class_type_info *__base_type;
            long __offset_flags;
        };
        class __vmi_class_type_info : public __class_type_info {
        public:
            virtual ~__vmi_class_type_info();
            unsigned int __flags;
            unsigned int __base_count;
            __base_class_type_info __base_info[1];
        };
    }
    extern "C" {
    void *__cxa_allocate_exception(size_t thrown_size);
    void __cxa_free_exception(void *thrown_exception);
    void __cxa_throw(void *thrown_exception, std::type_info *tinfo, void (*dest)(void *));
    void *__cxa_begin_catch(void *exception_object);
    void __cxa_end_catch(void);
    void __cxa_rethrow(void);
    void *__cxa_get_exception_ptr(void *exception_object);
    std::type_info *__cxa_current_exception_type(void);
    void __cxa_call_unexpected(void *exception_object);
    int __cxa_guard_acquire(long long *guard_object);
    void __cxa_guard_release(long long *guard_object);
    void __cxa_guard_abort(long long *guard_object);
    int __cxa_atexit(void (*destructor)(void *), void *object, void *dso_handle);
    int __cxa_thread_atexit(void (*destructor)(void *), void *object, void *dso_handle);
    void __cxa_finalize(void *dso_handle);
    void __cxa_pure_virtual(void);
    void __cxa_deleted_virtual(void);
    void __cxa_bad_cast(void);
    void __cxa_bad_typeid(void);
    void *__dynamic_cast(const void *sub, const __cxxabiv1::__class_type_info *src,
                         const __cxxabiv1::__class_type_info *dst, long src2dst_offset);
    char *__cxa_demangle(const char *mangled_name, char *output_buffer, size_t *length, int *status);
    int __gxx_personality_v0(int version, int actions, unsigned long long exception_class, void *unwind_exception, void *context);
    void _Unwind_Resume(void *exception_object);
    void *_Znwm(size_t size);
    void *_Znam(size_t size);
    void *_ZnwmRKSt9nothrow_t(size_t size, const std::nothrow_t *tag);
    void *_ZnamRKSt9nothrow_t(size_t size, const std::nothrow_t *tag);
    void *_ZnwmSt11align_val_t(size_t size, size_t alignment);
    void _ZdlPv(void *p);
    void _ZdaPv(void *p);
    void _ZdlPvm(void *p, size_t size);
    void _ZdaPvm(void *p, size_t size);
    void _ZdlPvSt11align_val_t(void *p, size_t alignment);
    void _ZSt9terminatev(void);
    void _ZSt17__throw_bad_allocv(void);
    void _ZSt20__throw_length_errorPKc(const char *what);
    void _ZSt20__throw_out_of_rangePKc(const char *what);
    void _ZSt19__throw_logic_errorPKc(const char *what);
    void _ZSt24__throw_invalid_argumentPKc(const char *what);
    }
    """#

    /// Foundation's core classes as Objective-C interfaces: instance layouts for the roots and
    /// `-[Class selector]` prototypes for the methods, plus Foundation's C functions.
    static let foundation = #"""
    #line 1 "foundation.h"
    typedef long NSInteger;
    typedef unsigned long NSUInteger;
    typedef double NSTimeInterval;
    typedef struct _NSRange { NSUInteger location; NSUInteger length; } NSRange;
    typedef NSUInteger NSStringEncoding;
    enum {
        NSASCIIStringEncoding = 1, NSUTF8StringEncoding = 4, NSISOLatin1StringEncoding = 5,
        NSUnicodeStringEncoding = 10, NSUTF16LittleEndianStringEncoding = 0x94000100
    };
    @class NSString, NSArray, NSDictionary, NSData, NSError, NSURL, NSNumber;
    @protocol NSObject
    - (BOOL)isEqual:(id)object;
    - (NSUInteger)hash;
    - (Class)class;
    - (id)self;
    - (BOOL)isKindOfClass:(Class)aClass;
    - (BOOL)respondsToSelector:(SEL)aSelector;
    - (id)performSelector:(SEL)aSelector;
    - (id)retain;
    - (void)release;
    - (id)autorelease;
    - (NSUInteger)retainCount;
    - (NSString *)description;
    @end
    @protocol NSCopying
    - (id)copyWithZone:(void *)zone;
    @end
    @interface NSObject <NSObject> {
        Class isa;
    }
    + (id)alloc;
    + (id)new;
    + (Class)class;
    - (id)init;
    - (void)dealloc;
    - (id)copy;
    - (id)mutableCopy;
    @end
    @interface NSString : NSObject <NSCopying>
    @property (readonly) NSUInteger length;
    @property (readonly) const char *UTF8String;
    - (unsigned short)characterAtIndex:(NSUInteger)index;
    + (id)stringWithUTF8String:(const char *)nullTerminatedCString;
    + (id)stringWithFormat:(NSString *)format, ...;
    + (id)stringWithContentsOfFile:(NSString *)path encoding:(NSStringEncoding)enc error:(NSError **)error;
    - (id)initWithBytes:(const void *)bytes length:(NSUInteger)len encoding:(NSStringEncoding)encoding;
    - (id)initWithData:(NSData *)data encoding:(NSStringEncoding)encoding;
    - (id)initWithFormat:(NSString *)format, ...;
    - (BOOL)isEqualToString:(NSString *)aString;
    - (BOOL)hasPrefix:(NSString *)str;
    - (BOOL)hasSuffix:(NSString *)str;
    - (NSRange)rangeOfString:(NSString *)searchString;
    - (NSString *)substringFromIndex:(NSUInteger)from;
    - (NSString *)substringWithRange:(NSRange)range;
    - (NSString *)stringByAppendingString:(NSString *)aString;
    - (NSString *)stringByAppendingPathComponent:(NSString *)str;
    - (NSArray *)componentsSeparatedByString:(NSString *)separator;
    - (NSData *)dataUsingEncoding:(NSStringEncoding)encoding;
    - (NSInteger)integerValue;
    - (BOOL)writeToFile:(NSString *)path atomically:(BOOL)useAuxiliaryFile encoding:(NSStringEncoding)enc error:(NSError **)error;
    @end
    @interface NSMutableString : NSString
    - (void)appendString:(NSString *)aString;
    - (void)appendFormat:(NSString *)format, ...;
    @end
    @interface NSData : NSObject <NSCopying>
    @property (readonly) NSUInteger length;
    @property (readonly) const void *bytes;
    + (id)dataWithBytes:(const void *)bytes length:(NSUInteger)length;
    + (id)dataWithContentsOfFile:(NSString *)path;
    - (BOOL)writeToFile:(NSString *)path atomically:(BOOL)useAuxiliaryFile;
    - (NSString *)base64EncodedStringWithOptions:(NSUInteger)options;
    @end
    @interface NSMutableData : NSData
    - (void)appendBytes:(const void *)bytes length:(NSUInteger)length;
    - (void)appendData:(NSData *)other;
    @end
    @interface NSArray : NSObject <NSCopying>
    @property (readonly) NSUInteger count;
    - (id)objectAtIndex:(NSUInteger)index;
    - (id)objectAtIndexedSubscript:(NSUInteger)idx;
    + (id)arrayWithObjects:(const id *)objects count:(NSUInteger)cnt;
    - (BOOL)containsObject:(id)anObject;
    - (NSUInteger)countByEnumeratingWithState:(void *)state objects:(id *)buffer count:(NSUInteger)len;
    @end
    @interface NSMutableArray : NSArray
    - (void)addObject:(id)anObject;
    - (void)insertObject:(id)anObject atIndex:(NSUInteger)index;
    - (void)removeObjectAtIndex:(NSUInteger)index;
    - (void)removeAllObjects;
    @end
    @interface NSDictionary : NSObject <NSCopying>
    @property (readonly) NSUInteger count;
    - (id)objectForKey:(id)aKey;
    - (id)objectForKeyedSubscript:(id)key;
    + (id)dictionaryWithObjects:(const id *)objects forKeys:(const id *)keys count:(NSUInteger)cnt;
    - (NSArray *)allKeys;
    @end
    @interface NSMutableDictionary : NSDictionary
    - (void)setObject:(id)anObject forKey:(id)aKey;
    - (void)setObject:(id)obj forKeyedSubscript:(id)key;
    - (void)removeObjectForKey:(id)aKey;
    @end
    @interface NSNumber : NSObject <NSCopying>
    + (NSNumber *)numberWithInt:(int)value;
    + (NSNumber *)numberWithInteger:(NSInteger)value;
    + (NSNumber *)numberWithBool:(BOOL)value;
    + (NSNumber *)numberWithDouble:(double)value;
    - (int)intValue;
    - (NSInteger)integerValue;
    - (BOOL)boolValue;
    - (double)doubleValue;
    @end
    @interface NSError : NSObject <NSCopying>
    @property (readonly) NSString *domain;
    @property (readonly) NSInteger code;
    @property (readonly) NSDictionary *userInfo;
    @property (readonly) NSString *localizedDescription;
    + (id)errorWithDomain:(NSString *)domain code:(NSInteger)code userInfo:(NSDictionary *)dict;
    @end
    @interface NSURL : NSObject <NSCopying>
    + (id)URLWithString:(NSString *)URLString;
    + (id)fileURLWithPath:(NSString *)path;
    @property (readonly) NSString *absoluteString;
    @property (readonly) NSString *path;
    @property (readonly) NSString *host;
    @end
    @interface NSBundle : NSObject
    + (NSBundle *)mainBundle;
    @property (readonly) NSString *bundleIdentifier;
    @property (readonly) NSString *bundlePath;
    - (NSString *)pathForResource:(NSString *)name ofType:(NSString *)ext;
    - (id)objectForInfoDictionaryKey:(NSString *)key;
    @end
    @interface NSFileManager : NSObject
    + (NSFileManager *)defaultManager;
    - (BOOL)fileExistsAtPath:(NSString *)path;
    - (BOOL)createDirectoryAtPath:(NSString *)path withIntermediateDirectories:(BOOL)createIntermediates attributes:(NSDictionary *)attributes error:(NSError **)error;
    - (NSArray *)contentsOfDirectoryAtPath:(NSString *)path error:(NSError **)error;
    - (BOOL)removeItemAtPath:(NSString *)path error:(NSError **)error;
    @end
    @interface NSUserDefaults : NSObject
    + (NSUserDefaults *)standardUserDefaults;
    - (id)objectForKey:(NSString *)defaultName;
    - (void)setObject:(id)value forKey:(NSString *)defaultName;
    - (BOOL)boolForKey:(NSString *)defaultName;
    @end
    @interface NSProcessInfo : NSObject
    + (NSProcessInfo *)processInfo;
    @property (readonly) NSArray *arguments;
    @property (readonly) NSDictionary *environment;
    @property (readonly) int processIdentifier;
    @end
    @interface NSAutoreleasePool : NSObject
    - (void)drain;
    @end
    void NSLog(NSString *format, ...);
    NSString *NSStringFromClass(Class aClass);
    Class NSClassFromString(NSString *aClassName);
    NSString *NSStringFromSelector(SEL aSelector);
    SEL NSSelectorFromString(NSString *aSelectorName);
    NSString *NSTemporaryDirectory(void);
    NSString *NSHomeDirectory(void);
    NSString *NSUserName(void);
    NSArray *NSSearchPathForDirectoriesInDomains(NSUInteger directory, NSUInteger domainMask, BOOL expandTilde);
    """#
}
