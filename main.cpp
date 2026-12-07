#ifndef _WIN32
#error "This file targets Windows x64 only."
#endif

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC optimize("O3,unroll-loops")
#pragma GCC target("avx2,bmi,bmi2,lzcnt,popcnt")
#endif

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <immintrin.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <memory>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

// r2p_ultra_v11.cpp
//
// v11 syscall-minimal hybrid (on top of the v10 design):
//  - NT-native enumeration: NtQueryDirectoryFile with 256KB buffers and
//    FileIdFullDirectoryInformation (sizes + file IDs come with the names)
//  - Relative opens: every file/subdirectory opens via NtOpenFile with
//    RootDirectory = its parent's kept-open handle, skipping full path
//    parsing in the object manager (the dominant kernel cost per file)
//  - No absolute paths stored at all — less CPU, far less metadata memory
//  - Output file excluded by file ID instead of path comparison
//  - Overlapped double-buffered streaming for huge files
//  - Per-thread metadata arenas
//  - Batch directory stealing for lower scheduler contention
//  - Lock-free handoff for ordered writer using atomic::wait/notify
//  - Per-worker LFH heaps for payloads
//  - Direct-small-file path, buffered-medium path, streamed-large-file path
//  - Header auto-omits giant file list for large repos
//  - Collision-safe ext/lang tables

// ================================================================
// Constants
// ================================================================

static constexpr size_t PROBE_BYTES                = 8192;
static constexpr size_t WORK_CHUNK                 = 16;
static constexpr size_t ENUM_BUF_BYTES             = 256 * 1024;
static constexpr size_t WRITE_BUFFER_LIMIT         = 8 * 1024 * 1024;
static constexpr size_t SMALL_WRITE_COALESCE_LIMIT = 64 * 1024;
static constexpr size_t STREAM_IO_CHUNK            = 4 * 1024 * 1024;
static constexpr size_t DEFAULT_STREAM_LARGE_MB    = 8;
static constexpr int    HOT_SPIN_LIMIT             = 64;
static constexpr char   FENCE[]                    = "~~~~~~~~~~~~~~~~";
static constexpr size_t FENCE_LEN                  = sizeof(FENCE) - 1;

// ================================================================
// Helpers
// ================================================================

static size_t align_up_size(size_t v, size_t a) {
    return (v + (a - 1)) & ~(a - 1);
}

static void trim_trailing_separators_preserve_root(std::wstring& p) {
    while (p.size() > 1) {
        wchar_t c = p.back();
        if (c != L'\\' && c != L'/') break;

        if (p.size() == 3 && p[1] == L':' && (p[2] == L'\\' || p[2] == L'/'))
            break;

        if (p.size() >= 2 && p[0] == L'\\' && p[1] == L'\\') {
            size_t slash_count = 0;
            for (wchar_t ch : p) {
                if (ch == L'\\' || ch == L'/') ++slash_count;
            }
            if (slash_count <= 3) break;
        }

        p.pop_back();
    }
}

static void normalize_slashes(std::string& s) {
    for (char& c : s) if (c == '\\') c = '/';
}

static std::string wstring_to_utf8(const wchar_t* ws, size_t wlen) {
    if (wlen == 0) return {};
    int need = WideCharToMultiByte(CP_UTF8, 0, ws, static_cast<int>(wlen), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, static_cast<int>(wlen), out.data(), need, nullptr, nullptr);
    return out;
}

static bool wstr_to_utf8_fast(const wchar_t* ws, size_t wlen, char* out, size_t out_cap, size_t& out_len) {
    out_len = 0;

    bool ascii = true;
    size_t i = 0;
#ifdef __AVX2__
    const __m256i high = _mm256_set1_epi16(static_cast<short>(0xFF80));
    size_t fast_end = (wlen >= 16) ? (wlen - 15) : 0;
    for (; i < fast_end; i += 16) {
        __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ws + i));
        if (!_mm256_testz_si256(v, high)) {
            ascii = false;
            break;
        }
        __m128i lo = _mm256_castsi256_si128(v);
        __m128i hi = _mm256_extracti128_si256(v, 1);
        __m128i packed = _mm_packus_epi16(lo, hi);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + i), packed);
    }
#endif
    if (ascii) {
        for (; i < wlen; ++i) {
            if (ws[i] > 127) {
                ascii = false;
                break;
            }
            out[i] = static_cast<char>(ws[i]);
        }
        if (ascii) {
            if (wlen > out_cap) return false;
            out_len = wlen;
            return true;
        }
    }

    int n = WideCharToMultiByte(CP_UTF8, 0, ws, static_cast<int>(wlen), out, static_cast<int>(out_cap), nullptr, nullptr);
    if (n <= 0) return false;
    out_len = static_cast<size_t>(n);
    return true;
}

static bool equals_ignore_case_ascii(const wchar_t* a, const char* b_lower) {
    while (*a && *b_lower) {
        wchar_t c = *a;
        if (c >= L'A' && c <= L'Z') c |= 0x20;
        if (c != static_cast<wchar_t>(*b_lower)) return false;
        ++a;
        ++b_lower;
    }
    return *a == L'\0' && *b_lower == '\0';
}

static void ascii_lower_inplace(char* s, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c >= 'A' && c <= 'Z') s[i] = static_cast<char>(c | 0x20);
    }
}

static bool ascii_ieq(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca |= 0x20;
        if (cb >= 'A' && cb <= 'Z') cb |= 0x20;
        if (ca != cb) return false;
    }
    return true;
}

// ================================================================
// NT native API (ntdll) — used for enumeration and relative opens.
// Relative opens (RootDirectory != null) skip full path parsing in
// the object manager, which dominates kernel time for small files.
// ================================================================

extern "C" {
typedef LONG NTSTATUS;

typedef struct NT_UNICODE_STRING_ {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} NT_UNICODE_STRING;

typedef struct NT_OBJECT_ATTRIBUTES_ {
    ULONG              Length;
    HANDLE             RootDirectory;
    NT_UNICODE_STRING* ObjectName;
    ULONG              Attributes;
    PVOID              SecurityDescriptor;
    PVOID              SecurityQualityOfService;
} NT_OBJECT_ATTRIBUTES;

typedef struct NT_IO_STATUS_BLOCK_ {
    union {
        NTSTATUS Status;
        PVOID    Pointer;
    } u;
    ULONG_PTR Information;
} NT_IO_STATUS_BLOCK;

typedef VOID(NTAPI* NT_PIO_APC_ROUTINE)(PVOID, NT_IO_STATUS_BLOCK*, ULONG);

NTSTATUS NTAPI NtOpenFile(PHANDLE FileHandle,
                          ACCESS_MASK DesiredAccess,
                          NT_OBJECT_ATTRIBUTES* ObjectAttributes,
                          NT_IO_STATUS_BLOCK* IoStatusBlock,
                          ULONG ShareAccess,
                          ULONG OpenOptions);

NTSTATUS NTAPI NtQueryDirectoryFile(HANDLE FileHandle,
                                    HANDLE Event,
                                    NT_PIO_APC_ROUTINE ApcRoutine,
                                    PVOID ApcContext,
                                    NT_IO_STATUS_BLOCK* IoStatusBlock,
                                    PVOID FileInformation,
                                    ULONG Length,
                                    int FileInformationClass,
                                    BOOLEAN ReturnSingleEntry,
                                    NT_UNICODE_STRING* FileName,
                                    BOOLEAN RestartScan);
}

#if defined(_MSC_VER)
#pragma comment(lib, "ntdll.lib")
#endif

static constexpr NTSTATUS NT_STATUS_NO_MORE_FILES     = static_cast<NTSTATUS>(0x80000006L);
static constexpr NTSTATUS NT_STATUS_INVALID_INFO      = static_cast<NTSTATUS>(0xC0000003L);
static constexpr NTSTATUS NT_STATUS_INVALID_PARAMETER = static_cast<NTSTATUS>(0xC000000DL);
static constexpr NTSTATUS NT_STATUS_NOT_SUPPORTED     = static_cast<NTSTATUS>(0xC00000BBL);

static constexpr ULONG NT_FILE_DIRECTORY_FILE         = 0x00000001;
static constexpr ULONG NT_FILE_SEQUENTIAL_ONLY        = 0x00000004;
static constexpr ULONG NT_FILE_SYNCHRONOUS_IO_NONALRT = 0x00000020;
static constexpr ULONG NT_FILE_NON_DIRECTORY_FILE     = 0x00000040;
static constexpr ULONG NT_OBJ_CASE_INSENSITIVE        = 0x00000040;

static constexpr int NT_FileDirectoryInformation       = 1;
static constexpr int NT_FileIdFullDirectoryInformation = 38;

static bool nt_success(NTSTATUS s) { return s >= 0; }

// FileIdFullDirectoryInformation layout (FileId at offset 72, name at 80).
struct NtFileIdFullDirInfo {
    ULONG         NextEntryOffset;
    ULONG         FileIndex;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER EndOfFile;
    LARGE_INTEGER AllocationSize;
    ULONG         FileAttributes;
    ULONG         FileNameLength;
    ULONG         EaSize;
    LARGE_INTEGER FileId;
    WCHAR         FileName[1];
};
static_assert(offsetof(NtFileIdFullDirInfo, FileId) == 72, "NtFileIdFullDirInfo layout");
static_assert(offsetof(NtFileIdFullDirInfo, FileName) == 80, "NtFileIdFullDirInfo layout");

// FileDirectoryInformation shares the prefix through FileNameLength; its
// name starts right after (offset 64). Used as fallback when the volume
// does not support file IDs in directory enumeration.
static constexpr size_t NT_DIR_INFO_BASIC_NAME_OFFSET = 64;

// True while enumerating with FileIdFullDirectoryInformation.
static std::atomic<bool> g_enum_use_ids{true};

static HANDLE nt_open_rel(HANDLE parent, const wchar_t* name, size_t name_wchars,
                          ACCESS_MASK access, ULONG options) {
    NT_UNICODE_STRING us;
    us.Length        = static_cast<USHORT>(name_wchars * sizeof(wchar_t));
    us.MaximumLength = us.Length;
    us.Buffer        = const_cast<PWSTR>(name);

    NT_OBJECT_ATTRIBUTES oa;
    oa.Length                   = sizeof(oa);
    oa.RootDirectory            = parent;
    oa.ObjectName               = &us;
    oa.Attributes               = NT_OBJ_CASE_INSENSITIVE;
    oa.SecurityDescriptor       = nullptr;
    oa.SecurityQualityOfService = nullptr;

    NT_IO_STATUS_BLOCK iosb;
    HANDLE h = nullptr;
    NTSTATUS st = NtOpenFile(&h, access, &oa, &iosb,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             options);
    return nt_success(st) ? h : INVALID_HANDLE_VALUE;
}

static HANDLE nt_open_file_for_read(HANDLE parent, const wchar_t* name, size_t name_wchars, bool async) {
    ULONG options = NT_FILE_NON_DIRECTORY_FILE | NT_FILE_SEQUENTIAL_ONLY;
    if (!async) options |= NT_FILE_SYNCHRONOUS_IO_NONALRT;
    return nt_open_rel(parent, name, name_wchars, FILE_READ_DATA | SYNCHRONIZE, options);
}

static HANDLE nt_open_dir_for_list(HANDLE parent, const wchar_t* name, size_t name_wchars) {
    return nt_open_rel(parent, name, name_wchars,
                       FILE_LIST_DIRECTORY | SYNCHRONIZE,
                       NT_FILE_DIRECTORY_FILE | NT_FILE_SYNCHRONOUS_IO_NONALRT);
}

// ================================================================
// Native sync
// ================================================================

struct FastMutex {
    SRWLOCK lock = SRWLOCK_INIT;
    void acquire() { AcquireSRWLockExclusive(&lock); }
    void release() { ReleaseSRWLockExclusive(&lock); }
};

struct FastCondVar {
    CONDITION_VARIABLE cv = CONDITION_VARIABLE_INIT;
    void wait(FastMutex& mtx) { SleepConditionVariableSRW(&cv, &mtx.lock, INFINITE, 0); }
    void notify_one() { WakeConditionVariable(&cv); }
    void notify_all() { WakeAllConditionVariable(&cv); }
};

struct MutexGuard {
    FastMutex& m;
    explicit MutexGuard(FastMutex& m_) : m(m_) { m.acquire(); }
    ~MutexGuard() { m.release(); }
};

// ================================================================
// Private heaps / payload allocation
// ================================================================

static HANDLE create_private_lfh_heap() {
    HANDLE h = HeapCreate(0, 0, 0);
    if (!h) return nullptr;
    ULONG mode = 2;
    HeapSetInformation(h, HeapCompatibilityInformation, &mode, sizeof(mode));
    return h;
}

static char* heap_alloc_or_abort(HANDLE heap, size_t n) {
    if (n == 0) n = 1;
    void* p = HeapAlloc(heap, 0, n);
    if (!p) std::abort();
    return static_cast<char*>(p);
}

static void heap_free(HANDLE heap, void* p) {
    if (p) HeapFree(heap, 0, p);
}

enum AllocKind : uint8_t {
    ALLOC_NONE = 0,
    ALLOC_HEAP = 1,
    ALLOC_VM   = 2
};

// ================================================================
// Recycling cache for large payload blocks.
//
// Payloads >= 64KB used to be VirtualAlloc'd per file and released by
// the writer right after writing — every medium/large file paid page
// zeroing plus soft faults twice (worker fill + writer copy). Blocks
// are pow2-classed and recycled through a small locked freelist, so
// steady state runs on a handful of warm buffers.
// ================================================================

static constexpr size_t BIGCACHE_MIN       = 64 * 1024;        // below: private LFH heap
static constexpr int    BIGCACHE_NCLASS    = 9;                // 64KB << 0..8  (up to 16MB)
static constexpr size_t BIGCACHE_MAX_BYTES = 16 * 1024 * 1024;

static int bigcache_class(size_t n) {
    // smallest k with (BIGCACHE_MIN << k) >= n, or -1 if too large
    for (int k = 0; k < BIGCACHE_NCLASS; ++k)
        if ((BIGCACHE_MIN << k) >= n) return k;
    return -1;
}

class BigCache {
    SRWLOCK locks_[BIGCACHE_NCLASS];
    std::vector<void*> blocks_[BIGCACHE_NCLASS];
    std::atomic<size_t> cached_bytes_{0};

public:
    BigCache() {
        for (auto& l : locks_) l = SRWLOCK_INIT;
    }

    char* acquire(int k) {
        void* p = nullptr;
        AcquireSRWLockExclusive(&locks_[k]);
        if (!blocks_[k].empty()) {
            p = blocks_[k].back();
            blocks_[k].pop_back();
        }
        ReleaseSRWLockExclusive(&locks_[k]);
        if (p) {
            cached_bytes_.fetch_sub(BIGCACHE_MIN << k, std::memory_order_relaxed);
            return static_cast<char*>(p);
        }
        p = VirtualAlloc(nullptr, BIGCACHE_MIN << k, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) std::abort();
        return static_cast<char*>(p);
    }

    void release(int k, void* p) {
        size_t sz = BIGCACHE_MIN << k;
        if (cached_bytes_.load(std::memory_order_relaxed) + sz > BIGCACHE_MAX_BYTES) {
            VirtualFree(p, 0, MEM_RELEASE);
            return;
        }
        cached_bytes_.fetch_add(sz, std::memory_order_relaxed);
        AcquireSRWLockExclusive(&locks_[k]);
        blocks_[k].push_back(p);
        ReleaseSRWLockExclusive(&locks_[k]);
    }
};

static BigCache g_bigcache;

static char* payload_alloc_or_abort(HANDLE heap, size_t n, AllocKind& kind) {
    if (n >= BIGCACHE_MIN) {
        kind = ALLOC_VM;
        int k = bigcache_class(n);
        if (k >= 0) return g_bigcache.acquire(k);
        void* p = VirtualAlloc(nullptr, align_up_size(n, 64 * 1024), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) std::abort();
        return static_cast<char*>(p);
    }
    kind = ALLOC_HEAP;
    return heap_alloc_or_abort(heap, n);
}

// n must be the size originally requested from payload_alloc_or_abort.
static void payload_free(HANDLE heap, void* p, AllocKind kind, size_t n) {
    if (!p) return;
    if (kind == ALLOC_VM) {
        int k = (n >= BIGCACHE_MIN) ? bigcache_class(n) : -1;
        if (k >= 0) g_bigcache.release(k, p);
        else        VirtualFree(p, 0, MEM_RELEASE);
    } else if (kind == ALLOC_HEAP) {
        heap_free(heap, p);
    }
}

// ================================================================
// Enumeration arenas
// ================================================================

struct ArenaBlock {
    void* ptr = nullptr;
    size_t cap = 0;
};

struct Arena {
    std::vector<ArenaBlock> blocks;
    size_t next_block_size = 64 * 1024;
    size_t current_cap = 0;
    size_t offset = 0;

    Arena() = default;
    ~Arena() {
        for (const auto& b : blocks)
            if (b.ptr) VirtualFree(b.ptr, 0, MEM_RELEASE);
    }

    Arena(const Arena&) = delete;
    Arena& operator=(const Arena&) = delete;

    void add_block(size_t min_size) {
        size_t cap = std::max(next_block_size, align_up_size(min_size, 64 * 1024));
        next_block_size = std::min<size_t>(next_block_size * 2, 4 * 1024 * 1024);
        void* p = VirtualAlloc(nullptr, cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) std::abort();
        blocks.push_back({ p, cap });
        current_cap = cap;
        offset = 0;
    }

    void* alloc_bytes(size_t bytes, size_t align) {
        size_t off = align_up_size(offset, align);
        if (off + bytes > current_cap) {
            add_block(bytes + align);
            off = align_up_size(0, align);
        }
        char* dst = static_cast<char*>(blocks.back().ptr) + off;
        offset = off + bytes;
        return dst;
    }

    char* alloc_char(size_t len) {
        return static_cast<char*>(alloc_bytes(len, 1));
    }

    wchar_t* alloc_wchar(size_t len) {
        return static_cast<wchar_t*>(alloc_bytes(len * sizeof(wchar_t), alignof(wchar_t)));
    }
};

// ================================================================
// Collision-safe FNV tables
// ================================================================

static constexpr uint32_t FNV_OFFSET = 2166136261u;
static constexpr uint32_t FNV_PRIME  = 16777619u;

static constexpr uint32_t fnv1a_ct(const char* s) {
    uint32_t h = FNV_OFFSET;
    while (*s) {
        h ^= static_cast<uint8_t>(*s++);
        h *= FNV_PRIME;
    }
    return h;
}

static uint32_t fnv1a_rt(const char* s, size_t len) {
    uint32_t h = FNV_OFFSET;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint8_t>(s[i]);
        h *= FNV_PRIME;
    }
    return h;
}

struct LangEntry {
    uint32_t hash = 0;
    const char* ext = nullptr;
    const char* lang = nullptr;
};

struct BinEntry {
    uint32_t hash = 0;
    const char* ext = nullptr;
};

static constexpr size_t LANG_BUCKETS = 128;
static constexpr size_t BIN_BUCKETS  = 128;

static LangEntry g_lang_table[LANG_BUCKETS];
static BinEntry  g_bin_table[BIN_BUCKETS];
static bool g_lang_init = false;
static bool g_bin_init  = false;

static void lang_insert(const char* ext, const char* lang) {
    uint32_t h = fnv1a_ct(ext);
    size_t idx = h & (LANG_BUCKETS - 1);
    while (g_lang_table[idx].ext != nullptr)
        idx = (idx + 1) & (LANG_BUCKETS - 1);
    g_lang_table[idx] = { h, ext, lang };
}

static void bin_insert(const char* ext) {
    uint32_t h = fnv1a_ct(ext);
    size_t idx = h & (BIN_BUCKETS - 1);
    while (g_bin_table[idx].ext != nullptr)
        idx = (idx + 1) & (BIN_BUCKETS - 1);
    g_bin_table[idx] = { h, ext };
}

static void init_tables() {
    if (g_lang_init) return;
    g_lang_init = true;
    g_bin_init = true;
    std::memset(g_lang_table, 0, sizeof(g_lang_table));
    std::memset(g_bin_table, 0, sizeof(g_bin_table));

    lang_insert(".c","c");
    lang_insert(".cpp","cpp"); lang_insert(".cc","cpp"); lang_insert(".cxx","cpp");
    lang_insert(".h","cpp"); lang_insert(".hpp","cpp"); lang_insert(".hh","cpp");
    lang_insert(".cs","csharp"); lang_insert(".java","java");
    lang_insert(".js","javascript"); lang_insert(".jsx","javascript"); lang_insert(".mjs","javascript");
    lang_insert(".ts","typescript"); lang_insert(".tsx","typescript");
    lang_insert(".json","json");
    lang_insert(".yml","yaml"); lang_insert(".yaml","yaml");
    lang_insert(".xml","xml");
    lang_insert(".html","html"); lang_insert(".htm","html");
    lang_insert(".css","css"); lang_insert(".scss","scss"); lang_insert(".less","less");
    lang_insert(".md","markdown"); lang_insert(".markdown","markdown");
    lang_insert(".py","python"); lang_insert(".pyw","python");
    lang_insert(".rb","ruby"); lang_insert(".php","php");
    lang_insert(".go","go"); lang_insert(".rs","rust");
    lang_insert(".sh","bash"); lang_insert(".bash","bash"); lang_insert(".zsh","bash");
    lang_insert(".ps1","powershell");
    lang_insert(".bat","bat"); lang_insert(".cmd","bat");
    lang_insert(".ini","ini"); lang_insert(".cfg","ini");
    lang_insert(".toml","toml"); lang_insert(".sql","sql");
    lang_insert(".txt","text"); lang_insert(".log","text");
    lang_insert(".lua","lua"); lang_insert(".r","r");
    lang_insert(".swift","swift");
    lang_insert(".kt","kotlin"); lang_insert(".kts","kotlin");
    lang_insert(".dart","dart"); lang_insert(".scala","scala");
    lang_insert(".zig","zig"); lang_insert(".v","v");
    lang_insert(".nim","nim");
    lang_insert(".ex","elixir"); lang_insert(".exs","elixir");
    lang_insert(".erl","erlang"); lang_insert(".hs","haskell");
    lang_insert(".ml","ocaml");
    lang_insert(".fs","fsharp"); lang_insert(".fsx","fsharp");
    lang_insert(".dockerfile","dockerfile");
    lang_insert(".proto","protobuf"); lang_insert(".cmake","cmake");
    lang_insert(".gradle","gradle"); lang_insert(".tf","hcl");
    lang_insert(".vue","vue"); lang_insert(".svelte","svelte");

    const char* bin_exts[] = {
        ".exe",".dll",".obj",".o",".a",".lib",".so",".dylib",
        ".png",".jpg",".jpeg",".gif",".bmp",".ico",".webp",".tiff",".tif",
        ".mp3",".mp4",".wav",".avi",".mkv",".flac",".ogg",".mov",".wmv",".aac",".m4a",
        ".zip",".tar",".gz",".bz2",".7z",".rar",".xz",".zst",".lz4",".lzma",
        ".pdf",".doc",".docx",".xls",".xlsx",".ppt",".pptx",
        ".woff",".woff2",".ttf",".otf",".eot",
        ".pyc",".pyd",".pyo",".class",".jar",
        ".node",".wasm",
        ".db",".sqlite",".sqlite3",".mdb",".ldb",
        ".bin",".dat",".pak",".bundle",".cache",
        ".rbxl",".rbxm",".rbxlx",".rbxmx",
        ".dds",".ktx",".ktx2",".pvr",".astc",
        ".psd",".ai",".sketch",".fig",
        ".iso",".img",".dmg",".vhd",".vmdk"
    };
    for (const char* e : bin_exts) bin_insert(e);
}

static const char* lookup_lang(const char* ext_lower, size_t len) {
    uint32_t h = fnv1a_rt(ext_lower, len);
    size_t idx = h & (LANG_BUCKETS - 1);
    for (size_t probe = 0; probe < LANG_BUCKETS; ++probe) {
        if (g_lang_table[idx].ext == nullptr) return "text";
        if (g_lang_table[idx].hash == h && std::strcmp(g_lang_table[idx].ext, ext_lower) == 0)
            return g_lang_table[idx].lang;
        idx = (idx + 1) & (LANG_BUCKETS - 1);
    }
    return "text";
}

static bool is_known_binary_ext(const char* ext_lower, size_t len) {
    uint32_t h = fnv1a_rt(ext_lower, len);
    size_t idx = h & (BIN_BUCKETS - 1);
    for (size_t probe = 0; probe < BIN_BUCKETS; ++probe) {
        if (g_bin_table[idx].ext == nullptr) return false;
        if (g_bin_table[idx].hash == h && std::strcmp(g_bin_table[idx].ext, ext_lower) == 0)
            return true;
        idx = (idx + 1) & (BIN_BUCKETS - 1);
    }
    return false;
}

// ================================================================
// Lang / binary detect
// ================================================================

static bool is_known_binary(const char* name, size_t length) {
    size_t start = length;
    while (start && name[start - 1] != '.') --start;
    if (start == 0) return false;
    --start;

    char ext[32];
    size_t len = length - start;
    if (len >= sizeof(ext)) return false;
    std::memcpy(ext, name + start, len);
    ascii_lower_inplace(ext, len);
    ext[len] = '\0';
    return is_known_binary_ext(ext, len);
}

static const char* detect_lang_from_path(const char* rel_path, size_t rel_len) {
    // Ordinary extensions only need a backwards scan over the suffix.
    size_t start = rel_len;
    while (start && rel_path[start - 1] != '.' && rel_path[start - 1] != '/') --start;
    if (!start || rel_path[start - 1] == '/') {
        const char* name = rel_path + start;
        const size_t len = rel_len - start;
        if (len == 10 && ascii_ieq(name, "dockerfile", len)) return "dockerfile";
        if (len == 8 && ascii_ieq(name, "makefile", len)) return "makefile";
        if (len == 11 && ascii_ieq(name, "jenkinsfile", len)) return "groovy";
        if (len == 11 && ascii_ieq(name, "vagrantfile", len)) return "ruby";
        return "text";
    }

    const size_t dot = start - 1;
    const size_t len = rel_len - dot;
    char ext[32];
    if (len >= sizeof(ext)) return "text";
    std::memcpy(ext, rel_path + dot, len);
    ascii_lower_inplace(ext, len);
    ext[len] = '\0';

    if (dot == 0 || rel_path[dot - 1] == '/') {
        if (std::strcmp(ext, ".gitignore") == 0) return "gitignore";
        if (std::strcmp(ext, ".env") == 0) return "bash";
        if (std::strcmp(ext, ".editorconfig") == 0) return "ini";
        if (std::strcmp(ext, ".prettierrc") == 0 || std::strcmp(ext, ".eslintrc") == 0) return "json";
    } else if (len == 4 && std::strcmp(ext, ".txt") == 0 && dot >= 10 &&
               (dot == 10 || rel_path[dot - 11] == '/') &&
               ascii_ieq(rel_path + dot - 10, "cmakelists", 10)) {
        return "cmake";
    }
    return lookup_lang(ext, len);
}

// ================================================================
// SIMD null-byte scanner (safe)
// ================================================================

static bool has_null_byte(const char* buf, size_t len) {
    size_t i = 0;

#ifdef __AVX2__
    const __m256i zero = _mm256_setzero_si256();

    size_t fast_end = len & ~255ULL;
    for (; i < fast_end; i += 256) {
        _mm_prefetch(buf + i + 512, _MM_HINT_T0);
        _mm_prefetch(buf + i + 576, _MM_HINT_T0);
        _mm_prefetch(buf + i + 640, _MM_HINT_T0);
        _mm_prefetch(buf + i + 704, _MM_HINT_T0);

        __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i));
        __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 32));
        __m256i c = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 64));
        __m256i d = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 96));
        __m256i e = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 128));
        __m256i f = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 160));
        __m256i g = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 192));
        __m256i h = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 224));

        __m256i m0 = _mm256_min_epu8(a, b);
        __m256i m1 = _mm256_min_epu8(c, d);
        __m256i m2 = _mm256_min_epu8(e, f);
        __m256i m3 = _mm256_min_epu8(g, h);
        __m256i m4 = _mm256_min_epu8(m0, m1);
        __m256i m5 = _mm256_min_epu8(m2, m3);
        __m256i m6 = _mm256_min_epu8(m4, m5);

        if (_mm256_movemask_epi8(_mm256_cmpeq_epi8(m6, zero)) != 0) return true;
    }

    size_t mid_end = len & ~127ULL;
    for (; i < mid_end; i += 128) {
        __m256i a = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i));
        __m256i b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 32));
        __m256i c = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 64));
        __m256i d = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(buf + i + 96));
        __m256i m = _mm256_min_epu8(_mm256_min_epu8(a, b), _mm256_min_epu8(c, d));
        if (_mm256_movemask_epi8(_mm256_cmpeq_epi8(m, zero)) != 0) return true;
    }
#endif

    const __m128i z128 = _mm_setzero_si128();
    size_t sse_end = len & ~63ULL;
    for (; i < sse_end; i += 64) {
        __m128i a = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + i));
        __m128i b = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + i + 16));
        __m128i c = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + i + 32));
        __m128i d = _mm_loadu_si128(reinterpret_cast<const __m128i*>(buf + i + 48));
        __m128i m = _mm_min_epu8(_mm_min_epu8(a, b), _mm_min_epu8(c, d));
        if (_mm_movemask_epi8(_mm_cmpeq_epi8(m, z128)) != 0) return true;
    }

    for (; i < len; ++i)
        if (buf[i] == '\0') return true;

    return false;
}

// ================================================================
// Metadata structures
// ================================================================

struct FileEntry {
    const char*    rel_path = nullptr; // UTF-8, arena-owned
    const wchar_t* name = nullptr;     // filename only, arena-owned, null-terminated
    HANDLE         parent = nullptr;   // open directory handle (owned by the run)
    uint64_t       size = 0;
    uint32_t       rel_len = 0;
    uint16_t       name_len = 0;       // wchars, excluding terminator
    bool           known_binary = false;
};

// Child relative paths end in '/'. Every descendant then compares as one
// contiguous range against the other entries in the same directory.
struct Directory {
    HANDLE parent;
    const wchar_t* name;
    const char* rel;
    uint32_t rel_len;
    uint16_t name_len;
    std::vector<FileEntry> files;
    std::vector<Directory> children;
};

// ================================================================
// Skip filters
// ================================================================

static bool should_skip_dir_name(const wchar_t* name) {
    if (name[0] == L'.' && name[1] == L'\0') return true;
    if (name[0] == L'.' && name[1] == L'.' && name[2] == L'\0') return true;

    if (equals_ignore_case_ascii(name, ".git"))          return true;
    if (equals_ignore_case_ascii(name, "node_modules"))  return true;
    if (equals_ignore_case_ascii(name, "dist"))          return true;
    if (equals_ignore_case_ascii(name, "build"))         return true;
    if (equals_ignore_case_ascii(name, "out"))           return true;
    if (equals_ignore_case_ascii(name, "target"))        return true;
    if (equals_ignore_case_ascii(name, ".next"))         return true;
    if (equals_ignore_case_ascii(name, ".cache"))        return true;
    if (equals_ignore_case_ascii(name, ".turbo"))        return true;
    if (equals_ignore_case_ascii(name, ".parcel-cache")) return true;
    if (equals_ignore_case_ascii(name, ".svelte-kit"))   return true;
    if (equals_ignore_case_ascii(name, "coverage"))      return true;
    if (equals_ignore_case_ascii(name, ".idea"))         return true;
    if (equals_ignore_case_ascii(name, ".vs"))           return true;
    if (equals_ignore_case_ascii(name, "__pycache__"))   return true;
    if (equals_ignore_case_ascii(name, ".venv"))         return true;
    if (equals_ignore_case_ascii(name, "venv"))          return true;
    if (equals_ignore_case_ascii(name, ".nuxt"))         return true;
    if (equals_ignore_case_ascii(name, ".output"))       return true;
    if (equals_ignore_case_ascii(name, ".terraform"))    return true;
    if (equals_ignore_case_ascii(name, ".mypy_cache"))   return true;
    if (equals_ignore_case_ascii(name, ".pytest_cache")) return true;
    if (equals_ignore_case_ascii(name, ".tox"))          return true;

    return false;
}

// ================================================================
// Enumeration queue
// ================================================================

struct DirQueue {
    FastMutex mtx;
    FastCondVar cv;
    std::vector<Directory*> pending;
    size_t outstanding = 0;

    Directory* pop() {
        MutexGuard guard(mtx);
        while (pending.empty() && outstanding) cv.wait(mtx);
        if (pending.empty()) return nullptr;
        Directory* dir = pending.back();
        pending.pop_back();
        return dir;
    }

    void finish(Directory& dir) {
        bool wake_all;
        {
            MutexGuard guard(mtx);
            --outstanding;
            for (auto& child : dir.children) pending.push_back(&child);
            outstanding += dir.children.size();
            wake_all = !outstanding || dir.children.size() > 1;
        }
        if (wake_all) cv.notify_all();
        else if (!dir.children.empty()) cv.notify_one();
    }
};

struct EnumScratch {
    Arena arena;
    std::unique_ptr<char[]> buffer;
    size_t file_count = 0;
};

static void scan_directory(Directory& dir, EnumScratch& scratch, uint64_t exclude_id,
                           const std::string& out_rel_lower) {
    // The worker that consumes a child also opens it. A wide parent can
    // hand off all its children without issuing any child open itself.
    HANDLE h = dir.name ? nt_open_dir_for_list(dir.parent, dir.name, dir.name_len) : dir.parent;
    if (h == INVALID_HANDLE_VALUE) return;
    if (!scratch.buffer) scratch.buffer.reset(new char[ENUM_BUF_BYTES]);
    char* buf = scratch.buffer.get();

    bool use_ids = exclude_id && g_enum_use_ids.load(std::memory_order_relaxed);
    bool first_query = true;
    for (;;) {
        NT_IO_STATUS_BLOCK iosb;
        NTSTATUS st = NtQueryDirectoryFile(
            h, nullptr, nullptr, nullptr, &iosb, buf, static_cast<ULONG>(ENUM_BUF_BYTES),
            use_ids ? NT_FileIdFullDirectoryInformation : NT_FileDirectoryInformation,
            FALSE, nullptr, FALSE);
        if (!nt_success(st)) {
            if (first_query && use_ids &&
                (st == NT_STATUS_INVALID_INFO || st == NT_STATUS_INVALID_PARAMETER ||
                 st == NT_STATUS_NOT_SUPPORTED)) {
                use_ids = false;
                g_enum_use_ids.store(false, std::memory_order_relaxed);
                continue;
            }
            break;
        }
        first_query = false;

        for (ULONG next = 0, offset = 0;; offset += next) {
            const char* record = buf + offset;
            auto* e = reinterpret_cast<const NtFileIdFullDirInfo*>(record);
            next = e->NextEntryOffset;
            const wchar_t* nm = use_ids ? e->FileName :
                reinterpret_cast<const wchar_t*>(record + NT_DIR_INFO_BASIC_NAME_OFFSET);
            const size_t name_len = e->FileNameLength / sizeof(wchar_t);
            const bool is_dir = (e->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            if (name_len && name_len < 512 && !(e->FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                const uint64_t fid = use_ids ? static_cast<uint64_t>(e->FileId.QuadPart) : 0;
                bool skip = !is_dir && exclude_id && fid == exclude_id;
                if (is_dir) {
                    wchar_t name[512];
                    std::memcpy(name, nm, name_len * sizeof(wchar_t));
                    name[name_len] = L'\0';
                    skip = should_skip_dir_name(name);
                }

                char utf8[2048];
                size_t utf8_len = 0;
                if (!skip && wstr_to_utf8_fast(nm, name_len, utf8, sizeof(utf8), utf8_len)) {
                    const size_t len = dir.rel_len + utf8_len;
                    char* path = scratch.arena.alloc_char(len + (is_dir ? 2 : 1));
                    std::memcpy(path, dir.rel, dir.rel_len);
                    std::memcpy(path + dir.rel_len, utf8, utf8_len);
                    if (is_dir) path[len] = '/';
                    path[len + is_dir] = '\0';
                    const bool is_output = !is_dir && !fid && len == out_rel_lower.size() &&
                        ascii_ieq(path, out_rel_lower.data(), len);
                    if (!is_output) {
                        const uint64_t size = static_cast<uint64_t>(e->EndOfFile.QuadPart);
                        bool binary = !is_dir && is_known_binary(utf8, utf8_len);
                        // Known binaries and empty files need no subsequent open.
                        wchar_t* name = nullptr;
                        if (is_dir || (!binary && size)) {
                            name = scratch.arena.alloc_wchar(name_len + 1);
                            std::memcpy(name, nm, name_len * sizeof(wchar_t));
                            name[name_len] = L'\0';
                        }
                        if (is_dir) {
                            dir.children.push_back({h, name, path, static_cast<uint32_t>(len + 1),
                                                    static_cast<uint16_t>(name_len), {}, {}});
                        } else {
                            dir.files.push_back({path, name, h, size, static_cast<uint32_t>(len),
                                                 static_cast<uint16_t>(name_len), binary});
                        }
                    }
                }
            }
            if (!next) break;
        }
    }
    scratch.file_count += dir.files.size();

    // Filesystems often return already ordered names; only sort when the
    // actual UTF-8 byte ordering differs. The shared prefix is never compared.
    const auto by_file_name = [&](const FileEntry& a, const FileEntry& b) {
        return std::strcmp(a.rel_path + dir.rel_len, b.rel_path + dir.rel_len) < 0;
    };
    if (!std::is_sorted(dir.files.begin(), dir.files.end(), by_file_name))
        std::sort(dir.files.begin(), dir.files.end(), by_file_name);
    const auto by_dir_name = [&](const Directory& a, const Directory& b) {
        return std::strcmp(a.rel + dir.rel_len, b.rel + dir.rel_len) < 0;
    };
    if (!std::is_sorted(dir.children.begin(), dir.children.end(), by_dir_name))
        std::sort(dir.children.begin(), dir.children.end(), by_dir_name);
}

static std::vector<FileEntry> collect_files(Directory& root, size_t file_count) {
    if (root.children.empty()) return std::move(root.files);
    std::vector<FileEntry> files;
    files.reserve(file_count);

    // Emit contiguous file runs between child subtrees. An explicit stack
    // also handles deep repositories without consuming the thread stack.
    struct Cursor { Directory* dir; size_t file; size_t child; };
    std::vector<Cursor> stack{{&root, 0, 0}};
    while (!stack.empty()) {
        Cursor& cur = stack.back();
        Directory& dir = *cur.dir;
        auto first = dir.files.begin() + cur.file;
        if (cur.child == dir.children.size()) {
            files.insert(files.end(), first, dir.files.end());
            stack.pop_back();
        } else {
            Directory& child = dir.children[cur.child++];
            const char* child_key = child.rel + dir.rel_len;  // includes the final '/'
            while (cur.file < dir.files.size() &&
                   std::strcmp(dir.files[cur.file].rel_path + dir.rel_len, child_key) < 0)
                ++cur.file;
            files.insert(files.end(), first, dir.files.begin() + cur.file);
            stack.push_back({&child, 0, 0});
        }
    }
    return files;
}

// ================================================================
// File list modes
// ================================================================

enum FileListMode : int {
    FILE_LIST_AUTO = 0,
    FILE_LIST_FULL = 1,
    FILE_LIST_NONE = 2
};

// ================================================================
// Memory budget / slots / scratch
// ================================================================

// Byte budget for in-flight payloads.
//
// A worker whose file is at the head of the write order may always
// proceed regardless of the budget — the ordered writer can only free
// memory by consuming the head slot, so blocking the head worker on
// budget held by out-of-order slots would deadlock the pipeline.
// Waiters sleep on a version counter bumped by both releases and
// head-of-line advances (the writer pokes after each drained run).
class alignas(64) MemoryBudget {
    std::atomic<size_t> used_{0};
    std::atomic<uint32_t> version_{0};
    size_t limit_ = 0;

    void bump() {
        version_.fetch_add(1, std::memory_order_release);
        version_.notify_all();
    }

public:
    explicit MemoryBudget(size_t bytes) : limit_(bytes) {}

    void acquire(size_t n, size_t idx, const std::atomic<size_t>& head) {
        for (;;) {
            uint32_t v = version_.load(std::memory_order_acquire);
            size_t cur = used_.load(std::memory_order_relaxed);
            bool bypass = head.load(std::memory_order_acquire) == idx;
            if (cur + n <= limit_ || bypass || (cur == 0 && n > limit_)) {
                if (used_.compare_exchange_weak(cur, cur + n, std::memory_order_acq_rel, std::memory_order_relaxed))
                    return;
                continue;
            }
            version_.wait(v, std::memory_order_relaxed);
        }
    }

    void release(size_t n) {
        used_.fetch_sub(n, std::memory_order_acq_rel);
        bump();
    }

    // Wake budget waiters so they can re-check head-of-line bypass.
    void poke() { bump(); }
};

enum SlotKind : uint8_t {
    SLOT_EMPTY  = 0,
    SLOT_BUFFER = 1,
    SLOT_STREAM = 2
};

struct alignas(64) ResultSlot {
    std::atomic<uint8_t> ready{0};
    uint8_t kind = SLOT_EMPTY;
    uint8_t alloc_kind = ALLOC_NONE;
    uint8_t _pad[6] = {0};
    char* data = nullptr;
    size_t size = 0;
    size_t budget = 0;
    HANDLE heap = nullptr;
};
static_assert(sizeof(ResultSlot) == 64, "ResultSlot must fit one cache line");

struct Scratch {
    HANDLE heap;
    char* ptr = nullptr;
    size_t cap = 0;

    explicit Scratch(HANDLE h) : heap(h) {}
    ~Scratch() { if (ptr) heap_free(heap, ptr); }

    char* ensure(size_t n) {
        if (cap < n) {
            if (ptr) heap_free(heap, ptr);
            ptr = heap_alloc_or_abort(heap, n);
            cap = n;
        }
        return ptr;
    }
};

// ================================================================
// I/O helpers
// ================================================================

static bool read_exact(HANDLE h, char* dst, size_t bytes) {
    size_t done = 0;
    while (done < bytes) {
        DWORD want = static_cast<DWORD>(std::min<size_t>(bytes - done, 64ull * 1024ull * 1024ull));
        DWORD got = 0;
        if (!ReadFile(h, dst + done, want, &got, nullptr)) return false;
        if (got == 0) return false;
        done += got;
    }
    return true;
}

static bool write_all(HANDLE h, const char* data, size_t len) {
    while (len > 0) {
        DWORD want = static_cast<DWORD>(std::min<size_t>(len, 128ull * 1024ull * 1024ull));
        DWORD written = 0;
        if (!WriteFile(h, data, want, &written, nullptr) || written == 0)
            return false;
        data += written;
        len  -= written;
    }
    return true;
}

// ================================================================
// Header builder
// ================================================================

static std::string build_repo_header(const std::wstring& root_abs,
                                     const std::vector<FileEntry>& files,
                                     FileListMode mode) {
    std::string root_utf8 = wstring_to_utf8(root_abs.c_str(), root_abs.size());
    normalize_slashes(root_utf8);

    size_t file_list_bytes = 0;
    bool include_file_list = mode == FILE_LIST_FULL ||
                             (mode == FILE_LIST_AUTO && files.size() <= 20000);
    if (include_file_list) {
        for (const auto& f : files) file_list_bytes += size_t(f.rel_len) + 3;
        if (mode == FILE_LIST_AUTO && file_list_bytes > 8 * 1024 * 1024)
            include_file_list = false;
    }

    SYSTEMTIME st;
    GetLocalTime(&st);

    char line[256];
    int n = std::snprintf(
        line, sizeof(line),
        "\nGenerated: %04u-%02u-%02u %02u:%02u:%02u\n\n"
        "Total files: %zu\n\n",
        static_cast<unsigned>(st.wYear),
        static_cast<unsigned>(st.wMonth),
        static_cast<unsigned>(st.wDay),
        static_cast<unsigned>(st.wHour),
        static_cast<unsigned>(st.wMinute),
        static_cast<unsigned>(st.wSecond),
        files.size());

    std::string out;
    out.reserve(root_utf8.size() + static_cast<size_t>(n) +
                (include_file_list ? (64 + file_list_bytes) : 128));
    out += "# Repository Snapshot\n\nRoot: ";
    out += root_utf8;
    out.append(line, static_cast<size_t>(n));
    out += "## File List\n\n";

    if (include_file_list) {
        for (const auto& f : files) {
            out += "- ";
            out.append(f.rel_path, f.rel_len);
            out += '\n';
        }
        out += '\n';
    } else {
        char msg[192];
        int m = std::snprintf(
            msg, sizeof(msg),
            "_Omitted for performance (%zu files). Use --full-file-list to force._\n\n",
            files.size());
        out.append(msg, static_cast<size_t>(m));
    }

    return out;
}

// ================================================================
// Message builders
// ================================================================

static size_t append_file_prefix(char* out, const FileEntry& fe, const char* lang) {
    size_t pos = 0;
    size_t lang_len = std::strlen(lang);

    std::memcpy(out + pos, "## File: ", 9); pos += 9;
    std::memcpy(out + pos, fe.rel_path, fe.rel_len); pos += fe.rel_len;
    std::memcpy(out + pos, "\n\n", 2); pos += 2;
    std::memcpy(out + pos, FENCE, FENCE_LEN); pos += FENCE_LEN;
    std::memcpy(out + pos, lang, lang_len); pos += lang_len;
    out[pos++] = '\n';

    return pos;
}

static void publish_buffer(ResultSlot& slot,
                           HANDLE heap,
                           char* data,
                           size_t size,
                           size_t budget,
                           AllocKind alloc_kind) {
    slot.data = data;
    slot.size = size;
    slot.budget = budget;
    slot.heap = heap;
    slot.alloc_kind = static_cast<uint8_t>(alloc_kind);
    slot.kind = SLOT_BUFFER;
    slot.ready.store(1, std::memory_order_release);
    slot.ready.notify_one();
}

static void publish_stream(ResultSlot& slot) {
    slot.data = nullptr;
    slot.size = 0;
    slot.budget = 0;
    slot.heap = nullptr;
    slot.alloc_kind = ALLOC_NONE;
    slot.kind = SLOT_STREAM;
    slot.ready.store(1, std::memory_order_release);
    slot.ready.notify_one();
}

static void build_small_message(ResultSlot& slot,
                                HANDLE heap,
                                const char* rel_path,
                                size_t rel_len,
                                const char* msg) {
    size_t msg_len = std::strlen(msg);
    size_t total = 9 + rel_len + 2 + msg_len;
    AllocKind ak = ALLOC_HEAP;
    char* out = payload_alloc_or_abort(heap, total, ak);

    size_t pos = 0;
    std::memcpy(out + pos, "## File: ", 9); pos += 9;
    std::memcpy(out + pos, rel_path, rel_len); pos += rel_len;
    std::memcpy(out + pos, "\n\n", 2); pos += 2;
    std::memcpy(out + pos, msg, msg_len); pos += msg_len;

    publish_buffer(slot, heap, out, pos, 0, ak);
}

static void build_binary_skip(ResultSlot& slot,
                              HANDLE heap,
                              const FileEntry& fe) {
    char msg[128];
    std::memcpy(msg, "_Binary file skipped (", 22);
    auto r = std::to_chars(msg + 22, msg + 96, fe.size);
    size_t digits = (r.ec == std::errc()) ? static_cast<size_t>(r.ptr - (msg + 22)) : 1;
    if (r.ec != std::errc()) msg[22] = '0';
    std::memcpy(msg + 22 + digits, " bytes)._\n\n", 11);
    size_t msg_len = 22 + digits + 11;

    size_t total = 9 + fe.rel_len + 2 + msg_len;
    AllocKind ak = ALLOC_HEAP;
    char* out = payload_alloc_or_abort(heap, total, ak);

    size_t pos = 0;
    std::memcpy(out + pos, "## File: ", 9); pos += 9;
    std::memcpy(out + pos, fe.rel_path, fe.rel_len); pos += fe.rel_len;
    std::memcpy(out + pos, "\n\n", 2); pos += 2;
    std::memcpy(out + pos, msg, msg_len); pos += msg_len;

    publish_buffer(slot, heap, out, pos, 0, ak);
}

// ================================================================
// Processing
// ================================================================

static void process_file(const FileEntry& fe,
                         Scratch& scratch,
                         ResultSlot& slot,
                         MemoryBudget& budget,
                         HANDLE heap,
                         size_t stream_large_threshold_bytes,
                         size_t file_idx,
                         const std::atomic<size_t>& head) {
    if (fe.known_binary) {
        build_binary_skip(slot, heap, fe);
        return;
    }

    const char* lang = detect_lang_from_path(fe.rel_path, fe.rel_len);
    size_t lang_len = std::strlen(lang);

    if (fe.size == 0) {
        size_t total = 9 + fe.rel_len + 2 + FENCE_LEN + lang_len + 1 + FENCE_LEN + 2;
        budget.acquire(total, file_idx, head);
        AllocKind ak = ALLOC_HEAP;
        char* out = payload_alloc_or_abort(heap, total, ak);

        size_t pos = append_file_prefix(out, fe, lang);
        std::memcpy(out + pos, FENCE, FENCE_LEN); pos += FENCE_LEN;
        std::memcpy(out + pos, "\n\n", 2); pos += 2;

        publish_buffer(slot, heap, out, pos, total, ak);
        return;
    }

    HANDLE h = nt_open_file_for_read(fe.parent, fe.name, fe.name_len, false);

    if (h == INVALID_HANDLE_VALUE) {
        build_small_message(slot, heap, fe.rel_path, fe.rel_len, "_Unable to read file._\n\n");
        return;
    }

    size_t header_len = 9 + fe.rel_len + 2;
    size_t open_len   = FENCE_LEN + lang_len + 1;
    size_t close_len  = 1 + FENCE_LEN + 2;
    size_t total      = header_len + open_len + static_cast<size_t>(fe.size) + close_len;

    if (fe.size <= PROBE_BYTES) {
        budget.acquire(total, file_idx, head);
        AllocKind ak = ALLOC_HEAP;
        char* out = payload_alloc_or_abort(heap, total, ak);

        size_t pos = append_file_prefix(out, fe, lang);
        if (!read_exact(h, out + pos, static_cast<size_t>(fe.size))) {
            payload_free(heap, out, ak, total);
            budget.release(total);
            CloseHandle(h);
            build_small_message(slot, heap, fe.rel_path, fe.rel_len, "_Unable to read file._\n\n");
            return;
        }

        if (has_null_byte(out + pos, static_cast<size_t>(fe.size))) {
            payload_free(heap, out, ak, total);
            budget.release(total);
            CloseHandle(h);
            build_binary_skip(slot, heap, fe);
            return;
        }

        pos += static_cast<size_t>(fe.size);
        CloseHandle(h);

        if (out[pos - 1] != '\n') out[pos++] = '\n';
        std::memcpy(out + pos, FENCE, FENCE_LEN); pos += FENCE_LEN;
        std::memcpy(out + pos, "\n\n", 2); pos += 2;

        publish_buffer(slot, heap, out, pos, total, ak);
        return;
    }

    char* probe_buf = scratch.ensure(PROBE_BYTES);
    if (!read_exact(h, probe_buf, PROBE_BYTES)) {
        CloseHandle(h);
        build_small_message(slot, heap, fe.rel_path, fe.rel_len, "_Unable to read file._\n\n");
        return;
    }

    if (has_null_byte(probe_buf, PROBE_BYTES)) {
        CloseHandle(h);
        build_binary_skip(slot, heap, fe);
        return;
    }

    if (fe.size >= stream_large_threshold_bytes) {
        CloseHandle(h);
        publish_stream(slot);
        return;
    }

    budget.acquire(total, file_idx, head);
    AllocKind ak = ALLOC_HEAP;
    char* out = payload_alloc_or_abort(heap, total, ak);

    size_t pos = append_file_prefix(out, fe, lang);
    std::memcpy(out + pos, probe_buf, PROBE_BYTES); pos += PROBE_BYTES;

    size_t remaining = static_cast<size_t>(fe.size) - PROBE_BYTES;
    if (remaining > 0) {
        if (!read_exact(h, out + pos, remaining)) {
            payload_free(heap, out, ak, total);
            budget.release(total);
            CloseHandle(h);
            build_small_message(slot, heap, fe.rel_path, fe.rel_len, "_Unable to read file._\n\n");
            return;
        }
        pos += remaining;
    }

    CloseHandle(h);

    if (out[pos - 1] != '\n') out[pos++] = '\n';
    std::memcpy(out + pos, FENCE, FENCE_LEN); pos += FENCE_LEN;
    std::memcpy(out + pos, "\n\n", 2); pos += 2;

    publish_buffer(slot, heap, out, pos, total, ak);
}

// ================================================================
// Writer helper for streaming large files
// ================================================================

static bool write_streamed_file(HANDLE hOut, const FileEntry& fe,
                                char* buf_a, char* buf_b, size_t io_cap,
                                HANDLE ev_a, HANDLE ev_b) {
    const char* lang = detect_lang_from_path(fe.rel_path, fe.rel_len);

    std::string prefix(9 + size_t(fe.rel_len) + 2 + FENCE_LEN + std::strlen(lang) + 1, '\0');
    append_file_prefix(prefix.data(), fe, lang);
    if (!write_all(hOut, prefix.data(), prefix.size())) return false;

    // Async handle: double-buffered overlapped reads hide read latency
    // behind output writes.
    HANDLE h = nt_open_file_for_read(fe.parent, fe.name, fe.name_len, true);

    if (h == INVALID_HANDLE_VALUE) {
        prefix.assign("_Unable to read file._\n");
        prefix.append(FENCE, FENCE_LEN);
        prefix += "\n\n";
        return write_all(hOut, prefix.data(), prefix.size());
    }

    bool wrote_any = false;
    char last = '\n';
    bool failed = false;
    bool out_error = false;

    char* bufs[2] = { buf_a, buf_b };
    OVERLAPPED ovs[2]{};
    ovs[0].hEvent = ev_a;
    ovs[1].hEvent = ev_b;
    DWORD inflight[2] = { 0, 0 };

    uint64_t write_left = fe.size;
    uint64_t issue_off = 0;
    int cur = 0;

    auto issue = [&](int idx) -> bool {
        DWORD want = static_cast<DWORD>(std::min<uint64_t>(fe.size - issue_off, io_cap));
        if (want == 0) return true;
        OVERLAPPED& o = ovs[idx];
        o.Internal = 0;
        o.InternalHigh = 0;
        o.Offset = static_cast<DWORD>(issue_off);
        o.OffsetHigh = static_cast<DWORD>(issue_off >> 32);
        if (!ReadFile(h, bufs[idx], want, nullptr, &o) && GetLastError() != ERROR_IO_PENDING)
            return false;
        inflight[idx] = want;
        issue_off += want;
        return true;
    };

    if (!issue(cur)) failed = true;

    while (!failed && write_left > 0 && inflight[cur] > 0) {
        DWORD got = 0;
        BOOL ok = GetOverlappedResult(h, &ovs[cur], &got, TRUE);
        const DWORD requested = inflight[cur];
        inflight[cur] = 0;
        if (!ok || got == 0) {
            failed = true;
            break;
        }

        // Only advance to the next offset after receiving this whole range.
        failed = got < requested || !issue(cur ^ 1);

        if (!write_all(hOut, bufs[cur], got)) {
            out_error = true;
            break;
        }
        wrote_any = true;
        last = bufs[cur][got - 1];
        write_left -= got;
        cur ^= 1;
    }

    // Drain in-flight I/O before the stack OVERLAPPEDs go out of scope.
    if (inflight[0] || inflight[1]) {
        CancelIoEx(h, nullptr);
        for (int i = 0; i < 2; ++i) {
            if (inflight[i]) {
                DWORD tmp = 0;
                GetOverlappedResult(h, &ovs[i], &tmp, TRUE);
            }
        }
    }
    CloseHandle(h);

    if (out_error) return false;
    if (write_left > 0) failed = true;

    prefix.clear();
    if (!wrote_any || last != '\n') prefix += '\n';
    if (failed) prefix += "_Unable to read file completely._\n";
    prefix.append(FENCE, FENCE_LEN);
    prefix += "\n\n";
    return write_all(hOut, prefix.data(), prefix.size());
}

// ================================================================
// Default memory budget
// ================================================================

static size_t compute_default_inflight_mb() {
    // 128MB measured as fast as multi-GB budgets (the ordered writer
    // drains far faster than workers produce, so the budget only
    // smooths bursts), while bounding peak working set. Head-of-line
    // bypass in MemoryBudget makes a small budget safe even for files
    // larger than the whole budget.
    return 128;
}

// ================================================================
// Main
// ================================================================

static double qpc_ms(LARGE_INTEGER a, LARGE_INTEGER b, LARGE_INTEGER f) {
    return (b.QuadPart - a.QuadPart) * 1000.0 / f.QuadPart;
}

int wmain(int argc, wchar_t* argv[]) {
    init_tables();

    const bool profile = GetEnvironmentVariableW(L"R2P_PROFILE", nullptr, 0) != 0;
    LARGE_INTEGER pf, p0, p1, p2, p3;
    QueryPerformanceFrequency(&pf);
    QueryPerformanceCounter(&p0);

    std::wstring root_w = L".";
    std::wstring output_w;
    size_t inflight_limit_mb = compute_default_inflight_mb();
    size_t stream_large_mb = DEFAULT_STREAM_LARGE_MB;
    FileListMode file_list_mode = FILE_LIST_AUTO;
    unsigned threads_override = 0;

    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"-h" || arg == L"--help") {
            std::printf(
                "r2p v11\n"
                "Usage: r2p [-r <root>] [-o <output.md>] [--inflight-mb <N>] [--stream-large-mb <N>]\n"
                "           [--threads <N>] [--full-file-list | --no-file-list]\n"
                "Defaults: inflight=%zuMB, stream-large=%zuMB, threads=auto, file-list=auto\n",
                inflight_limit_mb, stream_large_mb);
            return 0;
        } else if ((arg == L"-r" || arg == L"--root") && i + 1 < argc) {
            root_w = argv[++i];
        } else if ((arg == L"-o" || arg == L"--output") && i + 1 < argc) {
            output_w = argv[++i];
        } else if (arg == L"--inflight-mb" && i + 1 < argc) {
            inflight_limit_mb = std::wcstoull(argv[++i], nullptr, 10);
            if (inflight_limit_mb == 0) inflight_limit_mb = 256;
        } else if (arg == L"--stream-large-mb" && i + 1 < argc) {
            stream_large_mb = std::wcstoull(argv[++i], nullptr, 10);
            if (stream_large_mb == 0) stream_large_mb = DEFAULT_STREAM_LARGE_MB;
        } else if (arg == L"--full-file-list") {
            file_list_mode = FILE_LIST_FULL;
        } else if (arg == L"--no-file-list") {
            file_list_mode = FILE_LIST_NONE;
        } else if (arg == L"--threads" && i + 1 < argc) {
            threads_override = static_cast<unsigned>(std::wcstoul(argv[++i], nullptr, 10));
        }
    }

    wchar_t abs_buf[32768];
    DWORD len = GetFullPathNameW(root_w.c_str(), 32768, abs_buf, nullptr);
    if (len == 0 || len >= 32768) {
        std::fputs("Error: cannot resolve root path.\n", stderr);
        return 1;
    }
    std::wstring root_abs(abs_buf, len);
    trim_trailing_separators_preserve_root(root_abs);

    std::wstring output_abs;
    if (output_w.empty()) {
        output_abs = root_abs + L"\\repo.md";
    } else {
        len = GetFullPathNameW(output_w.c_str(), 32768, abs_buf, nullptr);
        if (len == 0 || len >= 32768) {
            std::fputs("Error: cannot resolve output path.\n", stderr);
            return 1;
        }
        output_abs.assign(abs_buf, len);
    }

    const unsigned hw_threads   = std::max(1u, std::thread::hardware_concurrency());
    const unsigned enum_threads = std::max(2u, std::min(hw_threads, 16u));
    const unsigned proc_threads = threads_override
        ? threads_override
        : std::max(1u, std::min(hw_threads * 2u, 32u));

    // Output is created before enumeration so it can be excluded by file
    // ID (exact, case/rename-proof) instead of path comparison.
    HANDLE hOut = CreateFileW(
        output_abs.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);

    if (hOut == INVALID_HANDLE_VALUE) {
        std::fputs("Error: cannot create output file.\n", stderr);
        return 1;
    }

    HANDLE root_dir = CreateFileW(
        root_abs.c_str(),
        FILE_LIST_DIRECTORY | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);

    if (root_dir == INVALID_HANDLE_VALUE) {
        std::fputs("Error: cannot open root directory.\n", stderr);
        CloseHandle(hOut);
        return 1;
    }

    uint64_t exclude_id = 0; // 0 = inactive
    {
        BY_HANDLE_FILE_INFORMATION oi{}, ri{};
        if (GetFileInformationByHandle(hOut, &oi) &&
            GetFileInformationByHandle(root_dir, &ri) &&
            oi.dwVolumeSerialNumber == ri.dwVolumeSerialNumber) {
            exclude_id = (static_cast<uint64_t>(oi.nFileIndexHigh) << 32) | oi.nFileIndexLow;
        }
    }

    // Fallback exclusion by relative path (ASCII case-insensitive) for
    // volumes that do not report file IDs during enumeration.
    std::string out_rel_lower;
    {
        size_t root_len = root_abs.size();
        bool root_has_sep = root_len > 0 &&
                            (root_abs[root_len - 1] == L'\\' || root_abs[root_len - 1] == L'/');
        size_t rel_start = root_len + (root_has_sep ? 0 : 1);
        if (output_abs.size() > rel_start &&
            _wcsnicmp(output_abs.c_str(), root_abs.c_str(), root_len) == 0 &&
            (root_has_sep || output_abs[root_len] == L'\\' || output_abs[root_len] == L'/')) {
            out_rel_lower = wstring_to_utf8(output_abs.c_str() + rel_start,
                                            output_abs.size() - rel_start);
            normalize_slashes(out_rel_lower);
            ascii_lower_inplace(out_rel_lower.data(), out_rel_lower.size());
        }
    }

    Directory root{root_dir, nullptr, "", 0, 0, {}, {}};
    std::vector<EnumScratch> enum_scratch(enum_threads);

    // A flat tree or single-child chain never needs a thread pool. Start
    // parallel traversal at the first branch, keeping the caller as a worker.
    Directory* branch = &root;
    for (;;) {
        scan_directory(*branch, enum_scratch[0], exclude_id, out_rel_lower);
        if (branch->children.size() != 1) break;
        branch = &branch->children.front();
    }
    if (!branch->children.empty()) {
        DirQueue queue;
        for (auto& child : branch->children) queue.pending.push_back(&child);
        queue.outstanding = queue.pending.size();

        auto consume = [&](unsigned tid) {
            while (Directory* dir = queue.pop()) {
                scan_directory(*dir, enum_scratch[tid], exclude_id, out_rel_lower);
                queue.finish(*dir);
            }
        };
        std::vector<std::thread> workers;
        for (unsigned tid = 1; tid < enum_threads; ++tid) workers.emplace_back(consume, tid);
        consume(0);
        for (auto& worker : workers) worker.join();
    }
    QueryPerformanceCounter(&p1);

    size_t total_files = 0;
    for (const auto& scratch : enum_scratch) total_files += scratch.file_count;
    std::vector<FileEntry> files = collect_files(root, total_files);

    std::string header = build_repo_header(root_abs, files, file_list_mode);
    if (!write_all(hOut, header.data(), header.size())) {
        std::fputs("Error: failed to write header.\n", stderr);
        CloseHandle(hOut);
        return 1;
    }

    QueryPerformanceCounter(&p2);

    const size_t nfiles = files.size();
    std::vector<ResultSlot> slots(nfiles);

    alignas(64) std::atomic<size_t> next_index{0};
    alignas(64) std::atomic<size_t> write_index{0};

    const size_t max_ahead = std::max<size_t>(proc_threads * WORK_CHUNK * 8, 512);
    MemoryBudget budget(inflight_limit_mb * 1024ull * 1024ull);

    std::vector<HANDLE> proc_heaps(proc_threads);
    for (unsigned i = 0; i < proc_threads; ++i) {
        proc_heaps[i] = create_private_lfh_heap();
        if (!proc_heaps[i]) {
            std::fputs("Error: HeapCreate failed.\n", stderr);
            CloseHandle(hOut);
            return 1;
        }
    }

    std::thread writer([&] {
        HANDLE writer_heap = create_private_lfh_heap();
        if (!writer_heap) std::abort();

        char* write_buf = heap_alloc_or_abort(writer_heap, WRITE_BUFFER_LIMIT);
        char* stream_buf = static_cast<char*>(VirtualAlloc(nullptr, 2 * STREAM_IO_CHUNK, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (!stream_buf) std::abort();
        HANDLE stream_ev_a = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE stream_ev_b = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!stream_ev_a || !stream_ev_b) std::abort();

        size_t write_pos = 0;

        auto flush = [&]() {
            if (write_pos > 0) {
                if (!write_all(hOut, write_buf, write_pos)) {
                    std::fputs("Error: failed to write output.\n", stderr);
                    std::abort();
                }
                write_pos = 0;
            }
        };

        size_t i = 0;
        while (i < nfiles) {
            int spin = 0;
            while (slots[i].ready.load(std::memory_order_acquire) == 0) {
                if (spin < HOT_SPIN_LIMIT) {
                    _mm_pause();
                    ++spin;
                } else {
                    slots[i].ready.wait(0, std::memory_order_acquire);
                    spin = 0;
                }
            }

            size_t run_begin = i;
            do {
                ResultSlot& s = slots[i];

                if (s.kind == SLOT_BUFFER) {
                    if (s.data && s.size > 0) {
                        if (s.size <= SMALL_WRITE_COALESCE_LIMIT) {
                            if (write_pos + s.size > WRITE_BUFFER_LIMIT)
                                flush();

                            if (s.size <= WRITE_BUFFER_LIMIT) {
                                std::memcpy(write_buf + write_pos, s.data, s.size);
                                write_pos += s.size;
                            } else {
                                flush();
                                if (!write_all(hOut, s.data, s.size)) {
                                    std::fputs("Error: failed to write file content.\n", stderr);
                                    std::abort();
                                }
                            }
                        } else {
                            flush();
                            if (!write_all(hOut, s.data, s.size)) {
                                std::fputs("Error: failed to write file content.\n", stderr);
                                std::abort();
                            }
                        }

                        payload_free(s.heap, s.data, static_cast<AllocKind>(s.alloc_kind), s.budget);
                        if (s.budget) budget.release(s.budget);
                    }
                } else if (s.kind == SLOT_STREAM) {
                    flush();
                    if (!write_streamed_file(hOut, files[i],
                                             stream_buf, stream_buf + STREAM_IO_CHUNK, STREAM_IO_CHUNK,
                                             stream_ev_a, stream_ev_b)) {
                        std::fputs("Error: failed to stream large file.\n", stderr);
                        std::abort();
                    }
                }

                s.data = nullptr;
                s.size = 0;
                s.budget = 0;
                s.heap = nullptr;
                s.alloc_kind = ALLOC_NONE;
                s.kind = SLOT_EMPTY;

                ++i;
                write_index.store(i, std::memory_order_release);

            } while (i < nfiles && slots[i].ready.load(std::memory_order_acquire) != 0);

            size_t advanced = i - run_begin;
            if (advanced >= WORK_CHUNK * 2) write_index.notify_all();
            else if (advanced)             write_index.notify_one();
            budget.poke(); // head-of-line advanced: let budget waiters re-check bypass
        }

        flush();
        CloseHandle(stream_ev_a);
        CloseHandle(stream_ev_b);
        VirtualFree(stream_buf, 0, MEM_RELEASE);
        heap_free(writer_heap, write_buf);
        HeapDestroy(writer_heap);
    });

    auto claim_chunk = [&]() -> std::pair<size_t, size_t> {
        int spin = 0;
        for (;;) {
            size_t ni = next_index.load(std::memory_order_relaxed);
            if (ni >= nfiles) return { nfiles, nfiles };

            size_t wi = write_index.load(std::memory_order_acquire);
            size_t allowed = std::min(nfiles, wi + max_ahead);

            if (ni < allowed) {
                size_t end = std::min(nfiles, std::min(ni + WORK_CHUNK, allowed));
                if (next_index.compare_exchange_weak(
                        ni, end,
                        std::memory_order_acq_rel,
                        std::memory_order_relaxed)) {
                    return { ni, end };
                }
                spin = 0;
                continue;
            }

            if (spin < HOT_SPIN_LIMIT) {
                _mm_pause();
                ++spin;
            } else {
                write_index.wait(wi, std::memory_order_relaxed);
                spin = 0;
            }
        }
    };

    const size_t stream_large_threshold_bytes = stream_large_mb * 1024ull * 1024ull;

    {
        std::vector<std::thread> workers;
        workers.reserve(proc_threads);
        for (unsigned tid = 0; tid < proc_threads; ++tid) {
            workers.emplace_back([&, tid]() {
                HANDLE local_heap = proc_heaps[tid];
                Scratch scratch(local_heap);

                for (;;) {
                    auto [base, end] = claim_chunk();
                    if (base >= end) break;
                    for (size_t i = base; i < end; ++i)
                        process_file(files[i], scratch, slots[i], budget, local_heap,
                                     stream_large_threshold_bytes, i, write_index);
                }
            });
        }
        for (auto& t : workers) t.join();
    }

    writer.join();
    CloseHandle(hOut);

    if (profile) {
        QueryPerformanceCounter(&p3);
        std::fprintf(stderr,
                     "[profile] enum=%.1fms sort+header=%.1fms process+write=%.1fms total=%.1fms files=%zu\n",
                     qpc_ms(p0, p1, pf), qpc_ms(p1, p2, pf), qpc_ms(p2, p3, pf), qpc_ms(p0, p3, pf), nfiles);
    }

    std::string out_utf8 = wstring_to_utf8(output_abs.c_str(), output_abs.size());
    normalize_slashes(out_utf8);
    std::printf("Wrote: %s\n", out_utf8.c_str());

    // Skip user-mode teardown (thousands of directory handles, worker
    // heaps, metadata arenas): process rundown reclaims everything in
    // the kernel far faster than freeing it piecemeal here would.
    std::fflush(stdout);
    ExitProcess(0);
}

#if !defined(_MSC_VER)
#include <shellapi.h>
int main() {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    int ret = wmain(argc, argv);
    LocalFree(argv);
    return ret;
}
#endif
