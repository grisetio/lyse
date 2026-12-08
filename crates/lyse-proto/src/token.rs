#![forbid(unsafe_code)]

//! Closed Token IR and trusted host tables (§6.2, §6.3, INV-RED-2, INV-RED-3).
//!
//! Workers never emit free text for display. Every token carries either a closed
//! enum, a numeric index into a host-owned static table, a number/slot/address,
//! or a canonical [`Handle`].

use core::fmt;

use crate::handle::Handle;

/// Errors when validating a [`Token`] against host tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    InvalidMnemonicIndex(u16),
    InvalidRegisterIndex(u16),
    InvalidSafeTokenIndex(u16),
    InvalidNumberWidth(u8),
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMnemonicIndex(i) => write!(f, "mnemonic table index out of bounds: {i}"),
            Self::InvalidRegisterIndex(i) => write!(f, "register table index out of bounds: {i}"),
            Self::InvalidSafeTokenIndex(i) => {
                write!(f, "safe-token allowlist index out of bounds: {i}")
            }
            Self::InvalidNumberWidth(w) => write!(f, "invalid numeric bit width: {w}"),
        }
    }
}

impl std::error::Error for TokenError {}

/// Closed set of pseudocode / C keywords.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Keyword {
    If = 1,
    Else = 2,
    While = 3,
    For = 4,
    Do = 5,
    Switch = 6,
    Case = 7,
    Default = 8,
    Break = 9,
    Continue = 10,
    Return = 11,
    Goto = 12,
    Struct = 13,
    Union = 14,
    Enum = 15,
    Typedef = 16,
    Const = 17,
    Volatile = 18,
    Static = 19,
    Extern = 20,
    Inline = 21,
    Signed = 22,
    Unsigned = 23,
    Void = 24,
    Bool = 25,
    Char = 26,
    Short = 27,
    Int = 28,
    Long = 29,
    Int8 = 30,
    Int16 = 31,
    Int32 = 32,
    Int64 = 33,
    Uint8 = 34,
    Uint16 = 35,
    Uint32 = 36,
    Uint64 = 37,
    SizeT = 38,
    SsizeT = 39,
    IntptrT = 40,
    UintptrT = 41,
    Float = 42,
    Double = 43,
    Sizeof = 44,
    True = 45,
    False = 46,
    Null = 47,
}

impl Keyword {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::If),
            2 => Some(Self::Else),
            3 => Some(Self::While),
            4 => Some(Self::For),
            5 => Some(Self::Do),
            6 => Some(Self::Switch),
            7 => Some(Self::Case),
            8 => Some(Self::Default),
            9 => Some(Self::Break),
            10 => Some(Self::Continue),
            11 => Some(Self::Return),
            12 => Some(Self::Goto),
            13 => Some(Self::Struct),
            14 => Some(Self::Union),
            15 => Some(Self::Enum),
            16 => Some(Self::Typedef),
            17 => Some(Self::Const),
            18 => Some(Self::Volatile),
            19 => Some(Self::Static),
            20 => Some(Self::Extern),
            21 => Some(Self::Inline),
            22 => Some(Self::Signed),
            23 => Some(Self::Unsigned),
            24 => Some(Self::Void),
            25 => Some(Self::Bool),
            26 => Some(Self::Char),
            27 => Some(Self::Short),
            28 => Some(Self::Int),
            29 => Some(Self::Long),
            30 => Some(Self::Int8),
            31 => Some(Self::Int16),
            32 => Some(Self::Int32),
            33 => Some(Self::Int64),
            34 => Some(Self::Uint8),
            35 => Some(Self::Uint16),
            36 => Some(Self::Uint32),
            37 => Some(Self::Uint64),
            38 => Some(Self::SizeT),
            39 => Some(Self::SsizeT),
            40 => Some(Self::IntptrT),
            41 => Some(Self::UintptrT),
            42 => Some(Self::Float),
            43 => Some(Self::Double),
            44 => Some(Self::Sizeof),
            45 => Some(Self::True),
            46 => Some(Self::False),
            47 => Some(Self::Null),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::If => "if",
            Self::Else => "else",
            Self::While => "while",
            Self::For => "for",
            Self::Do => "do",
            Self::Switch => "switch",
            Self::Case => "case",
            Self::Default => "default",
            Self::Break => "break",
            Self::Continue => "continue",
            Self::Return => "return",
            Self::Goto => "goto",
            Self::Struct => "struct",
            Self::Union => "union",
            Self::Enum => "enum",
            Self::Typedef => "typedef",
            Self::Const => "const",
            Self::Volatile => "volatile",
            Self::Static => "static",
            Self::Extern => "extern",
            Self::Inline => "inline",
            Self::Signed => "signed",
            Self::Unsigned => "unsigned",
            Self::Void => "void",
            Self::Bool => "bool",
            Self::Char => "char",
            Self::Short => "short",
            Self::Int => "int",
            Self::Long => "long",
            Self::Int8 => "int8_t",
            Self::Int16 => "int16_t",
            Self::Int32 => "int32_t",
            Self::Int64 => "int64_t",
            Self::Uint8 => "uint8_t",
            Self::Uint16 => "uint16_t",
            Self::Uint32 => "uint32_t",
            Self::Uint64 => "uint64_t",
            Self::SizeT => "size_t",
            Self::SsizeT => "ssize_t",
            Self::IntptrT => "intptr_t",
            Self::UintptrT => "uintptr_t",
            Self::Float => "float",
            Self::Double => "double",
            Self::Sizeof => "sizeof",
            Self::True => "true",
            Self::False => "false",
            Self::Null => "NULL",
        }
    }
}

/// Closed set of operators.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operator {
    Assign = 1,
    AddAssign = 2,
    SubAssign = 3,
    MulAssign = 4,
    DivAssign = 5,
    ModAssign = 6,
    BitAndAssign = 7,
    BitOrAssign = 8,
    BitXorAssign = 9,
    ShlAssign = 10,
    ShrAssign = 11,
    Add = 12,
    Sub = 13,
    Mul = 14,
    Div = 15,
    Mod = 16,
    BitAnd = 17,
    BitOr = 18,
    BitXor = 19,
    BitNot = 20,
    Shl = 21,
    Shr = 22,
    LogAnd = 23,
    LogOr = 24,
    LogNot = 25,
    Eq = 26,
    Ne = 27,
    Lt = 28,
    Le = 29,
    Gt = 30,
    Ge = 31,
    Inc = 32,
    Dec = 33,
    Arrow = 34,
    Dot = 35,
    Question = 36,
    Deref = 37,
    AddrOf = 38,
}

impl Operator {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Assign),
            2 => Some(Self::AddAssign),
            3 => Some(Self::SubAssign),
            4 => Some(Self::MulAssign),
            5 => Some(Self::DivAssign),
            6 => Some(Self::ModAssign),
            7 => Some(Self::BitAndAssign),
            8 => Some(Self::BitOrAssign),
            9 => Some(Self::BitXorAssign),
            10 => Some(Self::ShlAssign),
            11 => Some(Self::ShrAssign),
            12 => Some(Self::Add),
            13 => Some(Self::Sub),
            14 => Some(Self::Mul),
            15 => Some(Self::Div),
            16 => Some(Self::Mod),
            17 => Some(Self::BitAnd),
            18 => Some(Self::BitOr),
            19 => Some(Self::BitXor),
            20 => Some(Self::BitNot),
            21 => Some(Self::Shl),
            22 => Some(Self::Shr),
            23 => Some(Self::LogAnd),
            24 => Some(Self::LogOr),
            25 => Some(Self::LogNot),
            26 => Some(Self::Eq),
            27 => Some(Self::Ne),
            28 => Some(Self::Lt),
            29 => Some(Self::Le),
            30 => Some(Self::Gt),
            31 => Some(Self::Ge),
            32 => Some(Self::Inc),
            33 => Some(Self::Dec),
            34 => Some(Self::Arrow),
            35 => Some(Self::Dot),
            36 => Some(Self::Question),
            37 => Some(Self::Deref),
            38 => Some(Self::AddrOf),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Assign => "=",
            Self::AddAssign => "+=",
            Self::SubAssign => "-=",
            Self::MulAssign => "*=",
            Self::DivAssign => "/=",
            Self::ModAssign => "%=",
            Self::BitAndAssign => "&=",
            Self::BitOrAssign => "|=",
            Self::BitXorAssign => "^=",
            Self::ShlAssign => "<<=",
            Self::ShrAssign => ">>=",
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Mod => "%",
            Self::BitAnd => "&",
            Self::BitOr => "|",
            Self::BitXor => "^",
            Self::BitNot => "~",
            Self::Shl => "<<",
            Self::Shr => ">>",
            Self::LogAnd => "&&",
            Self::LogOr => "||",
            Self::LogNot => "!",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Inc => "++",
            Self::Dec => "--",
            Self::Arrow => "->",
            Self::Dot => ".",
            Self::Question => "?",
            Self::Deref => "*",
            Self::AddrOf => "&",
        }
    }
}

/// Closed set of punctuation tokens.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Punct {
    LParen = 1,
    RParen = 2,
    LBrace = 3,
    RBrace = 4,
    LBracket = 5,
    RBracket = 6,
    Semi = 7,
    Comma = 8,
    Colon = 9,
    Ellipsis = 10,
    Hash = 11,
    Bang = 12,
}

impl Punct {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::LParen),
            2 => Some(Self::RParen),
            3 => Some(Self::LBrace),
            4 => Some(Self::RBrace),
            5 => Some(Self::LBracket),
            6 => Some(Self::RBracket),
            7 => Some(Self::Semi),
            8 => Some(Self::Comma),
            9 => Some(Self::Colon),
            10 => Some(Self::Ellipsis),
            11 => Some(Self::Hash),
            12 => Some(Self::Bang),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LParen => "(",
            Self::RParen => ")",
            Self::LBrace => "{",
            Self::RBrace => "}",
            Self::LBracket => "[",
            Self::RBracket => "]",
            Self::Semi => ";",
            Self::Comma => ",",
            Self::Colon => ":",
            Self::Ellipsis => "...",
            Self::Hash => "#",
            Self::Bang => "!",
        }
    }
}

/// Closed set of formatting layout tokens.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layout {
    Space = 1,
    Newline = 2,
    Indent = 3,
    Dedent = 4,
    BlankLine = 5,
    Tab = 6,
}

impl Layout {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Space),
            2 => Some(Self::Newline),
            3 => Some(Self::Indent),
            4 => Some(Self::Dedent),
            5 => Some(Self::BlankLine),
            6 => Some(Self::Tab),
            _ => None,
        }
    }
}

/// Display radix for numeric immediate tokens.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Radix {
    Dec = 1,
    Hex = 2,
    Bin = 3,
    Oct = 4,
}

impl Radix {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Dec),
            2 => Some(Self::Hex),
            3 => Some(Self::Bin),
            4 => Some(Self::Oct),
            _ => None,
        }
    }
}

/// Closed set of engine diagnostic warning codes (INV-RED-5).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiagCode {
    UnresolvedIndirectCall = 1,
    UnresolvedJumpTable = 2,
    StackFrameIncomplete = 3,
    TypeInferenceFallback = 4,
    DecompilerTimeout = 5,
    DecompilerFallbackAsm = 6,
    TruncatedFunction = 7,
    NonReturningCall = 8,
    TailCallDetected = 9,
    ObfuscatedControlFlow = 10,
    FloatingPointOmitted = 11,
    SimdOmitted = 12,
    UnalignedAccess = 13,
    UnknownIntrinsic = 14,
    PacStripped = 15,
}

impl DiagCode {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::UnresolvedIndirectCall),
            2 => Some(Self::UnresolvedJumpTable),
            3 => Some(Self::StackFrameIncomplete),
            4 => Some(Self::TypeInferenceFallback),
            5 => Some(Self::DecompilerTimeout),
            6 => Some(Self::DecompilerFallbackAsm),
            7 => Some(Self::TruncatedFunction),
            8 => Some(Self::NonReturningCall),
            9 => Some(Self::TailCallDetected),
            10 => Some(Self::ObfuscatedControlFlow),
            11 => Some(Self::FloatingPointOmitted),
            12 => Some(Self::SimdOmitted),
            13 => Some(Self::UnalignedAccess),
            14 => Some(Self::UnknownIntrinsic),
            15 => Some(Self::PacStripped),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnresolvedIndirectCall => "unresolved_indirect_call",
            Self::UnresolvedJumpTable => "unresolved_jump_table",
            Self::StackFrameIncomplete => "stack_frame_incomplete",
            Self::TypeInferenceFallback => "type_inference_fallback",
            Self::DecompilerTimeout => "decompiler_timeout",
            Self::DecompilerFallbackAsm => "decompiler_fallback_asm",
            Self::TruncatedFunction => "truncated_function",
            Self::NonReturningCall => "non_returning_call",
            Self::TailCallDetected => "tail_call_detected",
            Self::ObfuscatedControlFlow => "obfuscated_control_flow",
            Self::FloatingPointOmitted => "floating_point_omitted",
            Self::SimdOmitted => "simd_omitted",
            Self::UnalignedAccess => "unaligned_access",
            Self::UnknownIntrinsic => "unknown_intrinsic",
            Self::PacStripped => "pac_stripped",
        }
    }
}

/// Closed Token IR (§6.2, INV-RED-2).
///
/// By construction, `Token` is `Copy + 'static` and contains ZERO string literal
/// or free-byte variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Token {
    Keyword(Keyword),
    Operator(Operator),
    Punct(Punct),
    Layout(Layout),
    Mnemonic(u16),
    Register(u16),
    Number { value: u64, width: u8, radix: Radix },
    Local(u32),
    Label(u32),
    FnRef(u64),
    DataRef(u64),
    TypeRef { type_id: u32, offset: u32 },
    FieldRef { type_id: u32, offset: u32 },
    StrRef(Handle),
    SymRef(Handle),
    SafeToken(u16),
    Diag(DiagCode),
}

impl Token {
    /// Validate table indices and numeric width against host tables (INV-RED-3).
    pub fn validate(&self) -> Result<(), TokenError> {
        match *self {
            Self::Mnemonic(idx) => {
                if mnemonic_name(idx).is_none() {
                    return Err(TokenError::InvalidMnemonicIndex(idx));
                }
            }
            Self::Register(idx) => {
                if register_name(idx).is_none() {
                    return Err(TokenError::InvalidRegisterIndex(idx));
                }
            }
            Self::SafeToken(idx) => {
                if safe_token_name(idx).is_none() {
                    return Err(TokenError::InvalidSafeTokenIndex(idx));
                }
            }
            Self::Number { width, .. } => {
                if width == 0 || width > 64 {
                    return Err(TokenError::InvalidNumberWidth(width));
                }
            }
            Self::Keyword(_)
            | Self::Operator(_)
            | Self::Punct(_)
            | Self::Layout(_)
            | Self::Local(_)
            | Self::Label(_)
            | Self::FnRef(_)
            | Self::DataRef(_)
            | Self::TypeRef { .. }
            | Self::FieldRef { .. }
            | Self::StrRef(_)
            | Self::SymRef(_)
            | Self::Diag(_) => {}
        }
        Ok(())
    }
}

/// Trusted host-owned library-signature allowlist (INV-RED-3, INV-DB-5).
///
/// Workers select entries strictly by `u16` index and never transmit name bytes.
pub const SAFE_TOKENS: &[&str] = &[
    // Memory allocation and manipulation
    "malloc",
    "calloc",
    "realloc",
    "free",
    "memcpy",
    "memmove",
    "memset",
    "memcmp",
    "memchr",
    "bzero",
    "bcmp",
    // C strings
    "strlen",
    "strnlen",
    "strcmp",
    "strncmp",
    "strcpy",
    "strncpy",
    "strcat",
    "strncat",
    "strchr",
    "strrchr",
    "strstr",
    "strdup",
    "strndup",
    "strtol",
    "strtoul",
    "strtoll",
    "strtoull",
    "atoi",
    "atol",
    // Stdio
    "printf",
    "fprintf",
    "sprintf",
    "snprintf",
    "vprintf",
    "vfprintf",
    "vsprintf",
    "vsnprintf",
    "puts",
    "fputs",
    "putchar",
    "getchar",
    "fgets",
    "fopen",
    "fclose",
    "fread",
    "fwrite",
    "fseek",
    "ftell",
    "fflush",
    // POSIX file & memory syscalls
    "open",
    "openat",
    "read",
    "pread",
    "write",
    "pwrite",
    "close",
    "lseek",
    "stat",
    "fstat",
    "lstat",
    "mmap",
    "munmap",
    "mprotect",
    "ioctl",
    "fcntl",
    "pipe",
    "dup",
    "dup2",
    "fork",
    "execve",
    "waitpid",
    "kill",
    "signal",
    "sigaction",
    // Process & environment
    "exit",
    "_exit",
    "abort",
    "atexit",
    "getenv",
    "setenv",
    "getpid",
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    "syscall",
    // Networking
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "send",
    "recv",
    "sendto",
    "recvfrom",
    "setsockopt",
    "getsockopt",
    "shutdown",
    "poll",
    "select",
    "epoll_create1",
    "epoll_ctl",
    "epoll_wait",
    "kqueue",
    "kevent",
    // Threads
    "pthread_create",
    "pthread_join",
    "pthread_detach",
    "pthread_mutex_init",
    "pthread_mutex_destroy",
    "pthread_mutex_lock",
    "pthread_mutex_unlock",
    "pthread_cond_init",
    "pthread_cond_wait",
    "pthread_cond_signal",
    "pthread_cond_broadcast",
    "pthread_once",
    // Dynamic linking & runtime support
    "dlopen",
    "dlsym",
    "dlclose",
    "errno",
    "__errno_location",
    "__error",
    "__stack_chk_fail",
    "__stack_chk_guard",
    "__assert_fail",
    "__cxa_atexit",
    "__cxa_finalize",
    "__cxa_throw",
    "__cxa_begin_catch",
    "__cxa_end_catch",
    "_Unwind_Resume",
    // Objective-C & Swift runtime
    "objc_msgSend",
    "objc_retain",
    "objc_release",
    "objc_autorelease",
    "objc_autoreleaseReturnValue",
    "objc_retainAutoreleasedReturnValue",
    "objc_storeStrong",
    "objc_destroyWeak",
    "objc_loadWeakRetained",
    "objc_alloc",
    "objc_alloc_init",
    "objc_opt_class",
    "objc_opt_isKindOfClass",
    "objc_opt_respondsToSelector",
    "swift_retain",
    "swift_release",
    "swift_allocObject",
    "swift_deallocObject",
    // Rust & CRT entry / utilities
    "rust_eh_personality",
    "__rust_alloc",
    "__rust_dealloc",
    "__rust_realloc",
    "main",
    "_start",
    "qsort",
    "bsearch",
    "abs",
    "labs",
    "clock_gettime",
    "gettimeofday",
    "nanosleep",
    "usleep",
    "sleep",
    // Process, exec, signals, identity, environment (appended; indices above are frozen)
    "system",
    "popen",
    "pclose",
    "execl",
    "execle",
    "execlp",
    "execv",
    "execvp",
    "execvpe",
    "posix_spawn",
    "posix_spawnp",
    "vfork",
    "wait",
    "raise",
    "sigemptyset",
    "sigaddset",
    "sigprocmask",
    "alarm",
    "getppid",
    "setuid",
    "seteuid",
    "setgid",
    "setegid",
    "setreuid",
    "setregid",
    "setsid",
    "chroot",
    "chdir",
    "fchdir",
    "getcwd",
    "umask",
    "unsetenv",
    "putenv",
    "prctl",
    "ptrace",
    "dlerror",
    "on_exit",
    "_Exit",
    // String, format, memory, ctype, conversion
    "sscanf",
    "vsscanf",
    "scanf",
    "fscanf",
    "asprintf",
    "vasprintf",
    "dprintf",
    "fputc",
    "fgetc",
    "getc",
    "getline",
    "getdelim",
    "strtok",
    "strtok_r",
    "strsep",
    "strcasecmp",
    "strncasecmp",
    "strcasestr",
    "strspn",
    "strcspn",
    "strpbrk",
    "strlcpy",
    "strlcat",
    "stpcpy",
    "stpncpy",
    "memmem",
    "memrchr",
    "memccpy",
    "mempcpy",
    "bcopy",
    "explicit_bzero",
    "strtod",
    "strtof",
    "atoll",
    "atof",
    "tolower",
    "toupper",
    "isalpha",
    "isdigit",
    "isalnum",
    "isspace",
    "isprint",
    "isxdigit",
    "isupper",
    "islower",
    "strerror",
    "strerror_r",
    "perror",
    // Files, directories, stdio streams, mmap, logging
    "creat",
    "readv",
    "writev",
    "ftruncate",
    "truncate",
    "fsync",
    "fdatasync",
    "dup3",
    "pipe2",
    "fstatat",
    "access",
    "faccessat",
    "unlink",
    "unlinkat",
    "rename",
    "renameat",
    "mkdir",
    "mkdirat",
    "rmdir",
    "chmod",
    "fchmod",
    "chown",
    "fchown",
    "lchown",
    "link",
    "symlink",
    "readlink",
    "realpath",
    "opendir",
    "fdopendir",
    "readdir",
    "closedir",
    "rewinddir",
    "mkstemp",
    "mkdtemp",
    "tmpfile",
    "fileno",
    "fdopen",
    "freopen",
    "rewind",
    "feof",
    "ferror",
    "clearerr",
    "setvbuf",
    "setbuf",
    "madvise",
    "msync",
    "mlock",
    "munlock",
    "brk",
    "sbrk",
    "posix_memalign",
    "aligned_alloc",
    "getopt",
    "getopt_long",
    "syslog",
    "openlog",
    "closelog",
    "setlogmask",
    // Sockets, multiplexing, DNS, interfaces
    "socketpair",
    "accept4",
    "sendmsg",
    "recvmsg",
    "getsockname",
    "getpeername",
    "pselect",
    "ppoll",
    "epoll_create",
    "inet_pton",
    "inet_ntop",
    "inet_aton",
    "inet_ntoa",
    "inet_addr",
    "htons",
    "ntohs",
    "htonl",
    "ntohl",
    "getaddrinfo",
    "freeaddrinfo",
    "gai_strerror",
    "getnameinfo",
    "gethostbyname",
    "gethostbyaddr",
    "gethostname",
    "getifaddrs",
    "freeifaddrs",
    "if_nametoindex",
    "if_indextoname",
    // Time, randomness, threads, libm
    "time",
    "clock",
    "gmtime",
    "gmtime_r",
    "localtime",
    "localtime_r",
    "mktime",
    "strftime",
    "difftime",
    "rand",
    "srand",
    "random",
    "srandom",
    "getrandom",
    "arc4random",
    "arc4random_buf",
    "arc4random_uniform",
    "pthread_exit",
    "pthread_self",
    "pthread_mutex_trylock",
    "pthread_cond_destroy",
    "pthread_rwlock_rdlock",
    "pthread_rwlock_wrlock",
    "pthread_rwlock_unlock",
    "sin",
    "cos",
    "tan",
    "sqrt",
    "pow",
    "exp",
    "log",
    "log2",
    "log10",
    "floor",
    "ceil",
    "round",
    "fabs",
    "fmod",
    "ldexp",
    "frexp",
    // OpenSSL / libcrypto, zlib
    "EVP_DigestInit",
    "EVP_DigestInit_ex",
    "EVP_DigestUpdate",
    "EVP_DigestFinal",
    "EVP_DigestFinal_ex",
    "EVP_MD_CTX_new",
    "EVP_MD_CTX_free",
    "EVP_EncryptInit_ex",
    "EVP_EncryptUpdate",
    "EVP_EncryptFinal_ex",
    "EVP_DecryptInit_ex",
    "EVP_DecryptUpdate",
    "EVP_DecryptFinal_ex",
    "EVP_CIPHER_CTX_new",
    "EVP_CIPHER_CTX_free",
    "EVP_sha256",
    "EVP_sha512",
    "EVP_md5",
    "EVP_aes_128_cbc",
    "EVP_aes_256_cbc",
    "EVP_aes_128_gcm",
    "EVP_aes_256_gcm",
    "SHA256",
    "SHA256_Init",
    "SHA256_Update",
    "SHA256_Final",
    "SHA1",
    "MD5",
    "HMAC",
    "RAND_bytes",
    "SSL_new",
    "SSL_free",
    "SSL_connect",
    "SSL_accept",
    "SSL_read",
    "SSL_write",
    "SSL_CTX_new",
    "SSL_CTX_free",
    "BIO_new",
    "BIO_free",
    "BIO_read",
    "BIO_write",
    "deflate",
    "deflateInit",
    "deflateEnd",
    "inflate",
    "inflateInit",
    "inflateEnd",
    "compress",
    "uncompress",
    "crc32",
    // Win32 / PE core APIs
    "CreateFileA",
    "CreateFileW",
    "ReadFile",
    "WriteFile",
    "CloseHandle",
    "DeleteFileA",
    "DeleteFileW",
    "MoveFileA",
    "MoveFileW",
    "GetFileSize",
    "SetFilePointer",
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualFree",
    "VirtualProtect",
    "VirtualProtectEx",
    "HeapAlloc",
    "HeapFree",
    "GetProcessHeap",
    "LocalAlloc",
    "LocalFree",
    "GlobalAlloc",
    "GlobalFree",
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "GetProcAddress",
    "FreeLibrary",
    "GetModuleHandleA",
    "GetModuleHandleW",
    "GetModuleFileNameA",
    "GetModuleFileNameW",
    "CreateProcessA",
    "CreateProcessW",
    "OpenProcess",
    "TerminateProcess",
    "ExitProcess",
    "GetCurrentProcess",
    "GetCurrentProcessId",
    "CreateThread",
    "CreateRemoteThread",
    "WaitForSingleObject",
    "Sleep",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
    "WSAStartup",
    "WSACleanup",
    "WSASocketA",
    "WSASocketW",
    "InternetOpenA",
    "InternetOpenW",
    "InternetConnectA",
    "InternetConnectW",
    "HttpOpenRequestA",
    "HttpOpenRequestW",
    "HttpSendRequestA",
    "HttpSendRequestW",
    "InternetReadFile",
    "WinHttpOpen",
    "WinHttpConnect",
    "WinHttpOpenRequest",
    "WinHttpSendRequest",
    "RegOpenKeyExA",
    "RegOpenKeyExW",
    "RegQueryValueExA",
    "RegQueryValueExW",
    "RegSetValueExA",
    "RegSetValueExW",
    "RegCloseKey",
    "CryptAcquireContextA",
    "CryptAcquireContextW",
    "CryptCreateHash",
    "CryptHashData",
    "CryptEncrypt",
    "CryptDecrypt",
    "CryptGenRandom",
    "BCryptOpenAlgorithmProvider",
    "BCryptEncrypt",
    "BCryptDecrypt",
    "BCryptGenRandom",
    "GetLastError",
    "SetLastError",
    "GetTickCount",
    "GetTickCount64",
    "QueryPerformanceCounter",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "OutputDebugStringA",
    "OutputDebugStringW",
    "MessageBoxA",
    "MessageBoxW",
    "GetCommandLineA",
    "GetCommandLineW",
    "GetEnvironmentVariableA",
    "GetEnvironmentVariableW",
    "MultiByteToWideChar",
    "WideCharToMultiByte",
    // C/C++ runtime support, fortify wrappers, Objective-C, Swift, Rust runtime
    "__libc_start_main",
    "__cxa_allocate_exception",
    "__cxa_free_exception",
    "__cxa_rethrow",
    "__cxa_pure_virtual",
    "__cxa_guard_acquire",
    "__cxa_guard_release",
    "__cxa_guard_abort",
    "__gxx_personality_v0",
    "_Unwind_RaiseException",
    "__memcpy_chk",
    "__memmove_chk",
    "__memset_chk",
    "__strcpy_chk",
    "__strcat_chk",
    "__sprintf_chk",
    "__snprintf_chk",
    "__vsnprintf_chk",
    "__printf_chk",
    "__fprintf_chk",
    "objc_msgSendSuper2",
    "objc_getClass",
    "objc_lookUpClass",
    "sel_registerName",
    "objc_retainAutorelease",
    "objc_retainAutoreleaseReturnValue",
    "objc_autoreleasePoolPush",
    "objc_autoreleasePoolPop",
    "objc_storeWeak",
    "objc_initWeak",
    "objc_copyWeak",
    "objc_moveWeak",
    "objc_retainBlock",
    "objc_enumerationMutation",
    "objc_exception_throw",
    "swift_retain_n",
    "swift_release_n",
    "swift_bridgeObjectRetain",
    "swift_bridgeObjectRelease",
    "swift_unknownObjectRetain",
    "swift_unknownObjectRelease",
    "swift_once",
    "swift_beginAccess",
    "swift_endAccess",
    "swift_getObjCClassMetadata",
    "swift_getTypeByMangledNameInContext",
    "swift_errorRelease",
    "swift_willThrow",
    "__rust_alloc_zeroed",
    "__rust_alloc_error_handler",
    "__rust_start_panic",
];

/// Host-owned mnemonic table covering x86-64 and ARM64 Wave 1 disassembly.
pub const MNEMONICS: &[&str] = &[
    // Shared / x86-64 core
    "mov",
    "movzx",
    "movsx",
    "movsxd",
    "lea",
    "push",
    "pop",
    "add",
    "sub",
    "adc",
    "sbb",
    "inc",
    "dec",
    "neg",
    "mul",
    "imul",
    "div",
    "idiv",
    "and",
    "or",
    "xor",
    "not",
    "test",
    "cmp",
    "shl",
    "shr",
    "sal",
    "sar",
    "rol",
    "ror",
    "bt",
    "bts",
    "btr",
    "btc",
    "bsf",
    "bsr",
    "bswap",
    "cmove",
    "cmovne",
    "cmovl",
    "cmovle",
    "cmovg",
    "cmovge",
    "cmova",
    "cmovae",
    "cmovb",
    "cmovbe",
    "cmovs",
    "cmovns",
    "sete",
    "setne",
    "setl",
    "setle",
    "setg",
    "setge",
    "seta",
    "setae",
    "setb",
    "setbe",
    "jmp",
    "je",
    "jne",
    "jl",
    "jle",
    "jg",
    "jge",
    "ja",
    "jae",
    "jb",
    "jbe",
    "js",
    "jns",
    "jo",
    "jno",
    "jp",
    "jnp",
    "call",
    "ret",
    "leave",
    "enter",
    "nop",
    "int3",
    "ud2",
    "syscall",
    "cpuid",
    "rdtsc",
    "cdq",
    "cqo",
    "cdqe",
    "cwde",
    "cbw",
    "rep",
    "movsb",
    "movsq",
    "stosb",
    "stosq",
    "scasb",
    "cmpsb",
    "xchg",
    "cmpxchg",
    "xadd",
    "lock",
    "endbr64",
    // x86-64 SSE / FP
    "movaps",
    "movups",
    "movdqa",
    "movdqu",
    "movss",
    "movsd",
    "pxor",
    "xorps",
    "xorpd",
    "addss",
    "addsd",
    "subss",
    "subsd",
    "mulss",
    "mulsd",
    "divss",
    "divsd",
    "ucomiss",
    "ucomisd",
    "cvtsi2sd",
    "cvtsi2ss",
    "cvttsd2si",
    "cvttss2si",
    // ARM64 core
    "movz",
    "movk",
    "movn",
    "mvn",
    "adr",
    "adrp",
    "ldr",
    "ldrb",
    "ldrh",
    "ldrsb",
    "ldrsh",
    "ldrsw",
    "ldp",
    "ldur",
    "str",
    "strb",
    "strh",
    "stp",
    "stur",
    "adds",
    "subs",
    "adcs",
    "sbc",
    "sbcs",
    "madd",
    "msub",
    "smull",
    "umull",
    "sdiv",
    "udiv",
    "ands",
    "orr",
    "orn",
    "eor",
    "eon",
    "bic",
    "bics",
    "tst",
    "cmn",
    "lsl",
    "lsr",
    "asr",
    "extr",
    "ubfm",
    "sbfm",
    "bfm",
    "ubfx",
    "sbfx",
    "bfi",
    "bfxil",
    "sxtw",
    "sxth",
    "sxtb",
    "uxth",
    "uxtb",
    "csel",
    "csinc",
    "csinv",
    "csneg",
    "cset",
    "csetm",
    "cinc",
    "cinv",
    "cneg",
    "ccmp",
    "ccmn",
    "clz",
    "cls",
    "rbit",
    "rev",
    "rev16",
    "rev32",
    "b",
    "bl",
    "br",
    "blr",
    "cbz",
    "cbnz",
    "tbz",
    "tbnz",
    "b.eq",
    "b.ne",
    "b.cs",
    "b.cc",
    "b.mi",
    "b.pl",
    "b.vs",
    "b.vc",
    "b.hi",
    "b.ls",
    "b.ge",
    "b.lt",
    "b.gt",
    "b.le",
    "svc",
    "brk",
    "hlt",
    "dmb",
    "dsb",
    "isb",
    "ldaxr",
    "stlxr",
    "ldxr",
    "stxr",
    "cas",
    "casa",
    "casal",
    "ldadd",
    // ARM64 PAC / BTI
    "paciasp",
    "pacibsp",
    "autiasp",
    "autibsp",
    "retab",
    "retaa",
    "blraa",
    "blrab",
    "braa",
    "brab",
    "xpacd",
    "xpaci",
    "bti",
    // ARM64 FP / NEON
    "fmov",
    "fadd",
    "fsub",
    "fmul",
    "fdiv",
    "fcmp",
    "fcvt",
    "scvtf",
    "ucvtf",
    "fcvtzs",
    "fcvtzu",
    "dup",
    "ld1",
    "st1",
];

/// Host-owned register table covering x86-64 and ARM64 Wave 1 disassembly.
pub const REGISTERS: &[&str] = &[
    // x86-64 64-bit GPRs
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15", // x86-64 32-bit GPRs
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "r8d", "r9d", "r10d", "r11d", "r12d",
    "r13d", "r14d", "r15d", // x86-64 16-bit GPRs
    "ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w",
    "r14w", "r15w", // x86-64 8-bit GPRs
    "al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl", "r8b", "r9b", "r10b", "r11b", "r12b",
    "r13b", "r14b", "r15b", "ah", "bh", "ch", "dh", // x86-64 special & segment
    "rip", "eip", "rflags", "eflags", "cs", "ds", "es", "fs", "gs", "ss",
    // x86-64 SIMD
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
    "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5",
    "ymm6", "ymm7", "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15",
    // ARM64 64-bit GPRs
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
    "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
    "x28", "x29", "x30", // ARM64 32-bit GPRs
    "w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7", "w8", "w9", "w10", "w11", "w12", "w13", "w14",
    "w15", "w16", "w17", "w18", "w19", "w20", "w21", "w22", "w23", "w24", "w25", "w26", "w27",
    "w28", "w29", "w30", // ARM64 special (note "sp" is already present above)
    "wsp", "xzr", "wzr", "pc", "lr", "fp", "nzcv", // ARM64 SIMD/FP
    "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13", "v14",
    "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27",
    "v28", "v29", "v30", "v31", "q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7", "q8", "q9", "q10",
    "q11", "q12", "q13", "q14", "q15", "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9",
    "d10", "d11", "d12", "d13", "d14", "d15", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8",
    "s9", "s10", "s11", "s12", "s13", "s14", "s15", "h0", "h1", "h2", "h3", "h4", "h5", "h6", "h7",
    "b0", "b1", "b2", "b3", "b4", "b5", "b6", "b7",
];

pub fn safe_token_name(idx: u16) -> Option<&'static str> {
    SAFE_TOKENS.get(idx as usize).copied()
}

pub fn lookup_safe_token(name: &str) -> Option<u16> {
    SAFE_TOKENS
        .iter()
        .position(|&entry| entry == name)
        .and_then(|i| u16::try_from(i).ok())
}

pub fn is_safe_token(name: &str) -> bool {
    lookup_safe_token(name).is_some()
}

pub fn mnemonic_name(idx: u16) -> Option<&'static str> {
    MNEMONICS.get(idx as usize).copied()
}

pub fn lookup_mnemonic(name: &str) -> Option<u16> {
    MNEMONICS
        .iter()
        .position(|&entry| entry == name)
        .and_then(|i| u16::try_from(i).ok())
}

pub fn register_name(idx: u16) -> Option<&'static str> {
    REGISTERS.get(idx as usize).copied()
}

pub fn lookup_register(name: &str) -> Option<u16> {
    REGISTERS
        .iter()
        .position(|&entry| entry == name)
        .and_then(|i| u16::try_from(i).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle::{HandleKind, HandleLoc};
    use std::collections::HashSet;

    fn assert_copy_static<T: Copy + 'static>(_: T) {}

    /// INV-RED-2 compile-time exhaustiveness proof:
    /// lists every variant of `Token` without wildcards and asserts that every
    /// payload is a closed `Copy + 'static` type (never `String`, `Vec<u8>`, or `&str`).
    #[test]
    fn inv_red_2_token_exhaustiveness_no_free_bytes() {
        assert_copy_static(Token::Keyword(Keyword::Return));

        fn check_variant(tok: Token) -> u8 {
            match tok {
                Token::Keyword(k) => {
                    let _: Keyword = k;
                    assert_copy_static(k);
                    1
                }
                Token::Operator(op) => {
                    let _: Operator = op;
                    assert_copy_static(op);
                    2
                }
                Token::Punct(p) => {
                    let _: Punct = p;
                    assert_copy_static(p);
                    3
                }
                Token::Layout(l) => {
                    let _: Layout = l;
                    assert_copy_static(l);
                    4
                }
                Token::Mnemonic(m) => {
                    let _: u16 = m;
                    assert_copy_static(m);
                    5
                }
                Token::Register(r) => {
                    let _: u16 = r;
                    assert_copy_static(r);
                    6
                }
                Token::Number {
                    value,
                    width,
                    radix,
                } => {
                    let _: u64 = value;
                    let _: u8 = width;
                    let _: Radix = radix;
                    assert_copy_static((value, width, radix));
                    7
                }
                Token::Local(slot) => {
                    let _: u32 = slot;
                    assert_copy_static(slot);
                    8
                }
                Token::Label(ord) => {
                    let _: u32 = ord;
                    assert_copy_static(ord);
                    9
                }
                Token::FnRef(va) => {
                    let _: u64 = va;
                    assert_copy_static(va);
                    10
                }
                Token::DataRef(va) => {
                    let _: u64 = va;
                    assert_copy_static(va);
                    11
                }
                Token::TypeRef { type_id, offset } => {
                    let _: u32 = type_id;
                    let _: u32 = offset;
                    assert_copy_static((type_id, offset));
                    12
                }
                Token::FieldRef { type_id, offset } => {
                    let _: u32 = type_id;
                    let _: u32 = offset;
                    assert_copy_static((type_id, offset));
                    13
                }
                Token::StrRef(h) => {
                    let _: Handle = h;
                    assert_copy_static(h);
                    14
                }
                Token::SymRef(h) => {
                    let _: Handle = h;
                    assert_copy_static(h);
                    15
                }
                Token::SafeToken(idx) => {
                    let _: u16 = idx;
                    assert_copy_static(idx);
                    16
                }
                Token::Diag(code) => {
                    let _: DiagCode = code;
                    assert_copy_static(code);
                    17
                }
            }
        }

        let h = Handle::from_raw_bytes(HandleKind::Str, HandleLoc::Va(0x1000), b"secret");
        assert_eq!(check_variant(Token::StrRef(h)), 14);
    }

    /// Number of `SAFE_TOKENS` entries shipped before the Wave 1 W1-B expansion.
    /// Their indices are persisted in `facts.db` and on the wire and must never move.
    const FROZEN_SAFE_TOKEN_PREFIX_LEN: usize = 166;
    /// SHA-256 over the frozen prefix, each entry followed by a NUL byte.
    const FROZEN_SAFE_TOKEN_PREFIX_SHA256: &str =
        "c2d98a5fe713148cc488f4c256b88df4e8303e41c79364a570d8fd67b07aa25c";

    #[test]
    fn safe_token_indices_are_append_only() {
        assert!(SAFE_TOKENS.len() >= FROZEN_SAFE_TOKEN_PREFIX_LEN);
        assert!(SAFE_TOKENS.len() <= usize::from(u16::MAX));
        let mut prefix = Vec::new();
        for &s in &SAFE_TOKENS[..FROZEN_SAFE_TOKEN_PREFIX_LEN] {
            prefix.extend_from_slice(s.as_bytes());
            prefix.push(0);
        }
        assert_eq!(
            crate::id::Sha256::digest(&prefix).to_hex(),
            FROZEN_SAFE_TOKEN_PREFIX_SHA256,
            "an existing SAFE_TOKENS entry was moved, renamed, or removed; only append"
        );
        // Spot-check indices that other crates and stored facts already depend on.
        assert_eq!(lookup_safe_token("malloc"), Some(0));
        assert_eq!(lookup_safe_token("sleep"), Some(165));
        // Spot-check the appended range.
        for name in [
            "system",
            "posix_spawn",
            "strtok_r",
            "getaddrinfo",
            "pthread_rwlock_unlock",
            "EVP_DigestFinal_ex",
            "crc32",
            "CreateRemoteThread",
            "WideCharToMultiByte",
            "objc_msgSendSuper2",
            "swift_once",
        ] {
            let idx = lookup_safe_token(name).unwrap_or_else(|| panic!("missing {name}"));
            assert!(usize::from(idx) >= FROZEN_SAFE_TOKEN_PREFIX_LEN, "{name}");
            assert!(Token::SafeToken(idx).validate().is_ok());
        }
    }

    #[test]
    fn host_tables_have_no_duplicates_and_bounds_check() {
        let mut seen = HashSet::new();
        for &s in SAFE_TOKENS {
            assert!(seen.insert(s), "duplicate SAFE_TOKEN: {s}");
            // Valid C / linker symbol identifier: [A-Za-z_][A-Za-z0-9_]*
            let first = s.as_bytes().first().copied();
            assert!(
                matches!(first, Some(b) if b.is_ascii_alphabetic() || b == b'_'),
                "SAFE_TOKEN must start with a letter or '_': {s:?}"
            );
            assert!(
                s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "SAFE_TOKEN must be an ASCII identifier: {s:?}"
            );
        }
        seen.clear();
        for &m in MNEMONICS {
            assert!(seen.insert(m), "duplicate MNEMONIC: {m}");
            assert!(!m.is_empty());
            assert!(
                m.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.')
            );
        }
        seen.clear();
        for &r in REGISTERS {
            assert!(seen.insert(r), "duplicate REGISTER: {r}");
            assert!(!r.is_empty());
            assert!(
                r.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            );
        }

        let malloc_idx = lookup_safe_token("malloc").unwrap();
        assert_eq!(safe_token_name(malloc_idx), Some("malloc"));
        assert!(Token::SafeToken(malloc_idx).validate().is_ok());
        assert!(Token::SafeToken(u16::MAX).validate().is_err());

        let mov_idx = lookup_mnemonic("mov").unwrap();
        assert!(Token::Mnemonic(mov_idx).validate().is_ok());
        assert!(Token::Mnemonic(u16::MAX).validate().is_err());

        let rax_idx = lookup_register("rax").unwrap();
        let x0_idx = lookup_register("x0").unwrap();
        assert!(Token::Register(rax_idx).validate().is_ok());
        assert!(Token::Register(x0_idx).validate().is_ok());
        assert!(Token::Register(u16::MAX).validate().is_err());

        assert!(
            Token::Number {
                value: 42,
                width: 0,
                radix: Radix::Dec
            }
            .validate()
            .is_err()
        );
        assert!(
            Token::Number {
                value: 42,
                width: 65,
                radix: Radix::Hex
            }
            .validate()
            .is_err()
        );
    }
}
